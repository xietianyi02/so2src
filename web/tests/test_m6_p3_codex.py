"""Recount synthetic request ledgers. No transport or model sessions."""

import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_metrics
from evals import s3_codex
from stage_runtime import read_json, write_json
from synthesis import model_budget


class Accounting(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory()))
        self.policy = read_json(s3_codex.P3 / "protocol.json")
        self.log = self.work / "model-calls.jsonl"
        self.schedule = self.work / "schedule.jsonl"
        self.schedule.touch()
        run_metrics.begin(self.work)
        model_budget.begin(self.work)
        for i in range(2):
            key = model_budget.reserve(self.work, input_bound=100, output_bound=200, joint=True)
            context = {
                "model": self.policy["model"],
                "provider": self.policy["provider"],
                "phase": "interface",
                "action": "interface",
                "attempt": 1,
                "lookupRound": i + 1,
                "timeoutSeconds": self.policy["limits"]["requestTimeoutSeconds"],
            }
            run_metrics.request_id(self.log, reserved_id=key, **context)
            run_metrics.schedule(self.work, "request", requestId=key, inputBytes=60, **context)
            reply = {
                **context,
                "requestId": key,
                "exitCode": 0,
                "inputBytes": 60,
                "usage": run_metrics.token_counts(48, 8, 35 * i),
            }
            run_metrics.append(self.log, reply)
            model_budget.settle(self.work, reply)
        self.events = s3_codex.lines(self.schedule)
        self.metrics = run_metrics.snapshot(self.work, finish=True)

    def audit(self):
        return s3_codex.account(self.work, self.policy, self.events, self.metrics)

    def test_atlas_and_cached_input_are_fully_charged(self):
        report = self.audit()
        self.assertEqual(report["modelCalls"], 2)
        self.assertEqual(report["atlasCalls"], 1)
        self.assertEqual(report["cachedInputTokens"], 35)
        self.assertEqual(report["totalTokens"], 112)
        self.assertEqual(report["uncachedInputTokens"], 61)
        self.assertEqual([r["rawTokens"] for r in report["requests"]], [56, 56])

    def test_conflicting_request_cannot_be_deduplicated(self):
        reply = s3_codex.lines(self.log)[0]
        run_metrics.append(self.log, {**reply, "lookupRound": 2})
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.audit()

    def test_reject_mismatched_usage_or_missing_settlement(self):
        self.metrics["totalTokens"] -= self.metrics["cachedInputTokens"]
        with self.assertRaisesRegex(ValueError, "aggregate"):
            self.audit()
        self.events.pop()
        with self.assertRaisesRegex(ValueError, "settlement"):
            self.audit()

    def test_check_full_reservation_not_just_final_total(self):
        # Recorded final usage fits. Preflight for the second call would not fit.
        path = self.work / model_budget.FILE
        budget = read_json(path)
        budget["limits"]["maxRawTokens"] = self.policy["limits"]["maxRawTokens"] = 250
        write_json(path, budget)
        with self.assertRaisesRegex(ValueError, "allocation"):
            self.audit()

    def test_no_second_send_after_a_stop(self):
        first = next(e for e in self.events if e["event"] == "model-settled")
        first["stop"] = "unknown-usage"
        with self.assertRaisesRegex(ValueError, "after cutoff"):
            self.audit()

    def test_no_restart_after_explicit_cutoff(self):
        self.events.insert(3, {"event": "model-stop", "time": 0, "reason": "insufficient-raw-tokens"})
        with self.assertRaisesRegex(ValueError, "after cutoff"):
            self.audit()

    def test_reject_mismatched_dispatch(self):
        first = next(e for e in self.events if e["event"] == "request")
        first["inputBytes"] += 1
        with self.assertRaisesRegex(ValueError, "dispatch"):
            self.audit()


class Generation(unittest.TestCase):
    def test_only_unambiguous_empty_answers_are_counted(self):
        def rejection(text):
            return {
                "event": "response-rejected",
                "action": "definitions",
                "proposalSha256": run_metrics.identity(
                    [{"symbol": "private", "source": text}]
                ),
            }

        events = [rejection(""), rejection(""), rejection("not empty")]
        for count in (1, 2):
            units = [{"name": "private"}] * count
            base = {"functions": [{"id": str(i)} for i in range(count)]}
            ledger = {"functions": [{}] * count, "memory": {}}
            diagnosis = s3_codex.codegen_diagnostics(events, units, base, ledger)
            self.assertEqual(
                diagnosis["emptyDefinitionRejections"], {"0": 2} if count == 1 else {}
            )
            self.assertNotIn("private", str(diagnosis))

    def test_coincident_layout_withdrawals_preserve_each_anonymous_path(self):
        units = [{"name": "alpha"}, {"name": "beta"}]
        baseline = {"functions": [{"id": "A"}, {"id": "B"}]}
        rows = []
        for unit in units:
            edge = {"from": "owner", "to": unit["name"], "kind": "member-access"}
            inherited = {
                "record": "private",
                "uses": [
                    {"from": "private", "to": "owner", "kind": "base-class"},
                    edge,
                ],
            }
            issue = {
                "record": "owner",
                "uses": [edge],
                "blocker": "UNPROVEN_RECORD_LAYOUT",
                "otherLayouts": [inherited],
            }
            rows.append(
                {
                    "status": "UNRECOVERED",
                    "blocker": issue["blocker"],
                    "evidence": issue,
                }
            )
        ledger = {
            "functions": rows,
            "memory": {"unprovenRecords": [{"record": "owner", "observedSize": 20}]},
        }
        result = s3_codex.codegen_diagnostics([], units, baseline, ledger)[
            "layoutWithdrawals"
        ]
        self.assertEqual([g["observedSize"] for g in result], [20, None])
        self.assertEqual(
            [sorted(g["consumers"]) for g in result], [["A", "B"], ["A", "B"]]
        )
        self.assertTrue(result[1]["consumers"]["B"]["throughBase"])
        self.assertNotIn("private", str(result))
        self.assertNotIn("alpha", str(result))
        rows[0]["evidence"]["otherLayouts"][0]["uses"][0]["to"] = "different"
        with self.assertRaisesRegex(ValueError, "broken record"):
            s3_codex.codegen_diagnostics([], units, baseline, ledger)

    def test_direct_diagnostic_and_unfinished_scope_are_distinct(self):
        units = [{"name": "a"}, {"name": "b", "key": "b-local"}]
        baseline = {"functions": [{"id": "F001"}, {"id": "F002"}]}
        events = [
            {
                "event": "skeleton-rejected",
                "action": "interface",
                "diagnostic": {
                    "primary": {"reason": "interface-identity", "message": "private details"},
                    "missingDeclarations": ["b-local"],
                },
            },
            {"event": "generation-complete", "functions": [], "missing": ["b-local", "a"]},
        ]
        report = s3_codex.generation(events, units, baseline)
        self.assertFalse(report["skeletonPassed"])
        self.assertEqual(report["missing"], 2)
        self.assertEqual(report["skeletonRejections"][0]["missingDeclarationIds"], ["F002"])
        self.assertNotIn("private", str(report))
        self.assertNotIn("b-local", str(report))
        events[-1]["missing"].pop()
        with self.assertRaisesRegex(ValueError, "full inventory"):
            s3_codex.generation(events, units, baseline)
        events[-1]["functions"] = ["a", "b-local"]
        with self.assertRaisesRegex(ValueError, "full inventory"):
            s3_codex.generation(events, units, baseline)
        report = s3_codex.generation(events, units, baseline, unissued={"b-local"})
        self.assertEqual(report["selected"], 1)
        self.assertEqual(report["submittedButAbsent"], ["F002"])
        self.assertEqual(report["missing"], 1)
