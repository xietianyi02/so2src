"""Fresh C++ generation and job-wide admission. Synthetic ELF, loopback and mock transports only."""

import json
import os
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dependency_graph
import elf_verify
import graph_fixture
import model_agent
import run_metrics
import source_batches
import test_m6_p1_graph as p1
import verify_boundaries
from evals import s3_smoke
from source_safety import safe_source
from stage_runtime import read_json, write_json
from synthesis import completeness, model_budget


class Admission(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory()))
        self.log = self.work / "model-calls.jsonl"
        self.enterContext(
            patch.dict(
                os.environ,
                SO2SRC_MODEL_PROVIDER="http",
                SO2SRC_MODEL_NAME="fixture",
                SO2SRC_MODEL_BASE_URL="http://127.0.0.1:1/v1",
                SO2SRC_MODEL_API_KEY="",
                SO2SRC_CODEX_RETRIES="1",
                CODEX_HOME=str(self.work),
            )
        )
        self.sent = []
        self.replies = []

        def transport(request):
            self.sent.append(json.loads(request.content))
            self.assertIsNone(
                list(read_json(self.work / model_budget.FILE)["requests"].values())[-1]["rawTokens"]
            )
            reply = self.replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply

        client = httpx.Client
        self.enterContext(
            patch(
                "httpx.Client",
                side_effect=lambda **kw: client(transport=httpx.MockTransport(transport), **kw),
            )
        )
        run_metrics.begin(self.work)

    def start(self, calls=64, raw=1_800_000):
        os.environ.update(SO2SRC_MAX_MODEL_CALLS=str(calls), SO2SRC_MAX_RAW_TOKENS=str(raw))
        model_budget.begin(self.work)

    def ask(self):
        return model_agent.generate(
            {"phase": "interface"}, lambda *_: {"text": "evidence"}, log_path=self.log
        )

    @staticmethod
    def answer(page=False, known=True):
        value = (
            {"source": "", "queries": [{"table": "facts", "offset": 0, "limit": 1}]}
            if page
            else {"source": "int f();", "queries": []}
        )
        usage = {"prompt_tokens": 50, "completion_tokens": 9, "prompt_tokens_details": {"cached_tokens": 48}}
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(value)}}],
                "usage": usage if known else None,
            },
        )

    @staticmethod
    def batch(field, entries, *, paging):
        value = {
            field: entries,
            "queries": [{"table": "facts", "offset": 0, "limit": 1}] if paging else [],
        }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(value)}}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 9},
            },
        )

    def test_all_blank_slots_with_queries_request_a_page_instead_of_a_definition(self):
        self.start()
        for phase, field, key in (("definitions", "definitions", "symbol"), ("cluster", "edits", "id")):
            with self.subTest(phase=phase):
                blank = [{key: "entry", "source": ""}, {key: "next", "source": "   "}]
                body = [
                    {key: "entry", "source": "int entry() { return 3; }"},
                    {key: "next", "source": "int next() { return 4; }"},
                ]
                self.replies.extend([self.batch(field, blank, paging=True), self.batch(field, body, paging=False)])
                answer, meta = model_agent.generate(
                    {"phase": phase}, lambda *_: {"text": "private-page"}, log_path=self.log
                )
                self.assertEqual(answer, body)
                self.assertEqual([r["lookupRound"] for r in meta["requests"]], [1, 2])
                self.assertEqual(len(meta["evidenceQueries"]), 1)
                self.assertNotIn("private-page", self.log.read_text())
        self.assertEqual(model_budget.summary(self.work)["rawTokens"], 236)

    def test_paging_cannot_hide_empty_or_partial_source_from_validation(self):
        self.start()
        blank = {"symbol": "one", "source": ""}
        real = {"symbol": "two", "source": "int two() { return 2; }"}
        for entries, paging in (([blank], False), ([real, blank], True)):
            self.replies.append(self.batch("definitions", entries, paging=paging))
            answer, _ = model_agent.generate(
                {"phase": "definitions"}, lambda *_: self.fail("unexpected lookup"), log_path=self.log
            )
            self.assertEqual(answer, entries)
            with self.assertRaises(ValueError):
                source_batches.accept_bodies(
                    answer, {"one", "two"}, set(), "c", set(), safe_source
                )
        self.assertEqual(len(self.sent), 2)

    def test_blank_slot_lookup_obeys_the_existing_hard_stop(self):
        self.start(calls=1)
        self.replies.append(self.batch("definitions", [{"symbol": "entry", "source": ""}], paging=True))
        with self.assertRaisesRegex(model_budget.Stop, "maxModelCalls"):
            model_agent.generate({"phase": "definitions"}, lambda *_: {}, log_path=self.log)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(model_budget.summary(self.work)["rawTokens"], 59)

    def test_protocol_caps_and_atlas_charged_before_send(self):
        limits = read_json(Path(__file__).resolve().parents[2] / "results/m6-p3/protocol.json")["limits"]
        self.assertEqual(model_budget.CEILINGS, {k: limits[k] for k in model_budget.CEILINGS})
        for ceiling in ({"calls": 65}, {"raw": 1_800_001}, {"calls": -1}):
            with self.assertRaises(ValueError):
                self.start(**ceiling)
        self.start(calls=1)
        self.replies.extend([self.answer(page=True), self.answer()])
        with self.assertRaisesRegex(model_budget.Stop, "maxModelCalls"):
            self.ask()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0]["max_tokens"], model_budget.HTTP_OUTPUT)
        self.assertEqual(model_budget.summary(self.work)["rawTokens"], 59)
        self.assertEqual(run_metrics.snapshot(self.work)["W"], 38)
        self.start()
        with self.assertRaises(model_budget.Stop):
            self.ask()
        self.assertEqual(len(self.sent), 1)

    def test_preflight_counts_envelope_schema_and_output(self):
        self.start(raw=model_budget.HTTP_OUTPUT + 1)
        with self.assertRaisesRegex(model_budget.Stop, "insufficient-raw-tokens"):
            self.ask()
        self.assertFalse(self.sent)
        self.assertEqual(run_metrics.snapshot(self.work)["modelCalls"], 0)

    def test_parallel_repair_workers_share_one_serial_allowance(self):
        self.start(calls=2)
        self.replies.extend([self.answer(), self.answer()])
        waiting = Event()

        def queued():
            waiting.set()
            self.ask()

        with ThreadPoolExecutor(max_workers=2) as pool:
            with model_budget.dispatch(self.log):
                first = pool.submit(queued)
                self.assertTrue(waiting.wait(timeout=3))
                self.assertFalse(first.done())
                second = pool.submit(self.ask)
            first.result(timeout=5)
            second.result(timeout=5)
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(model_budget.summary(self.work)["rawTokens"], 118)
        self.assertEqual(run_metrics.snapshot(self.work)["unknownUsageCalls"], 0)
        with self.assertRaisesRegex(model_budget.Stop, "maxModelCalls"):
            self.ask()

    def test_raw_limit_after_known_receipt_and_resume(self):
        self.start(raw=50_000)
        self.replies.append(self.answer())
        self.ask()
        (row,) = read_json(self.work / model_budget.FILE)["requests"].values()
        self.assertGreater(row["inputBound"], len(self.sent[0]["messages"][1]["content"].encode()))
        self.assertEqual(row["reserved"], row["inputBound"] + model_budget.HTTP_OUTPUT)
        run_metrics.begin(self.work)
        self.start(raw=row["reserved"] + 58)
        with self.assertRaisesRegex(model_budget.Stop, "insufficient-raw-tokens"):
            self.ask()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(model_budget.summary(self.work)["rawTokens"], 59)

    def test_unknown_usage_stops_retries_and_restart(self):
        self.start()
        self.replies.extend([httpx.ReadTimeout("no receipt"), self.answer()])
        with self.assertRaisesRegex(model_budget.Stop, "unknown-usage"):
            self.ask()
        self.start()
        with self.assertRaises(model_budget.Stop):
            self.ask()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(run_metrics.snapshot(self.work)["unknownUsageCalls"], 1)
        report = model_budget.summary(self.work)
        self.assertIsNone(report["rawTokens"])
        self.assertGreater(report["unconfirmedReserved"], 0)

    def test_even_valid_reply_without_usage_cannot_be_reused(self):
        self.start()
        self.replies.append(self.answer(known=False))
        with self.assertRaisesRegex(model_budget.Stop, "unknown-usage"):
            self.ask()
        self.assertEqual(len(self.sent), 1)

    def test_unfinished_reservation_and_missing_cli_bound(self):
        self.start()
        self.assertIsNone(model_budget.cli_ceiling("absent"))
        with self.assertRaisesRegex(model_budget.Stop, "unbounded-request"):
            model_budget.reserve(self.work, input_bound=1, output_bound=None, joint=True)
        self.assertEqual(model_budget.summary(self.work)["modelCalls"], 0)

    def test_contradictory_total_cannot_buy_more_calls(self):
        self.start()
        reply = self.answer().json()
        reply["usage"]["total_tokens"] = 8
        self.replies.append(httpx.Response(200, json=reply))
        with self.assertRaisesRegex(model_budget.Stop, "unknown-usage"):
            self.ask()
        self.assertIsNone(model_budget.summary(self.work)["rawTokens"])

    def test_damaged_budget_stops_admission_without_erasing_the_record(self):
        self.start()
        path = self.work / model_budget.FILE
        path.write_bytes(b"{")
        self.start()
        with self.assertRaisesRegex(model_budget.Stop, "invalid-budget-ledger"):
            self.ask()
        self.assertFalse(self.sent)
        self.assertEqual(path.read_bytes(), b"{")
        self.assertEqual(model_budget.summary(self.work)["stop"], "invalid-budget-ledger")

    def test_joint_context_is_one_turn_only(self):
        event = json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 20}})
        self.assertIsNone(run_metrics.usage(event + "\n" + event, single_turn=True))

    def test_interrupted_reservation(self):
        self.start()
        model_budget.reserve(self.work, input_bound=50, output_bound=10)
        run_metrics.begin(self.work)
        self.start()
        with self.assertRaisesRegex(model_budget.Stop, "unknown-usage"):
            self.ask()
        self.assertFalse(self.sent)

    def test_conflicting_receipt_disallows_restart(self):
        self.start()
        self.replies.append(self.answer())
        self.ask()
        (row,) = run_metrics._rows(self.log)
        run_metrics.append(self.log, dict(row, attempt=4))
        self.start()
        with self.assertRaisesRegex(model_budget.Stop, "inconsistent-request-history"):
            self.ask()

    def test_mock_cli_known_timeout_retry_reserves_again(self):
        self.start(calls=2)
        model = "fixture"
        write_json(
            self.work / "models_cache.json",
            {"models": [{"slug": model, "context_window": 1000, "max_context_window": 1200}]},
        )
        output = self.work / "answer"
        command = ["test-double", "--model", model, "--output-last-message", str(output)]
        receipt = json.dumps(
            {
                "type": "turn.completed",
                "usage": {"input_tokens": 42, "cached_input_tokens": 12, "output_tokens": 7},
            }
        )

        def cli(args, **options):
            self.assertEqual(len(read_json(self.work / model_budget.FILE)["requests"]), 2)
            output.write_text("ok")
            return subprocess.CompletedProcess(args, 0, receipt, "")

        with patch("subprocess.run") as run:

            def reply(cmd, **kwargs):
                if run.call_count == 1:
                    raise subprocess.TimeoutExpired(command, 1, output=receipt.encode())
                return cli(cmd, **kwargs)

            run.side_effect = reply
            model_agent.invoke(command, {}, "payload", {}, 0, [], 1, 1, self.log)
            with self.assertRaisesRegex(model_budget.Stop, "maxModelCalls"):
                model_agent.invoke(command, {}, "payload", {}, 0, [], 1, 1, self.log)
            self.assertEqual(run.call_count, 2)
        rows = list(read_json(self.work / model_budget.FILE)["requests"].values())
        self.assertEqual([r["reserved"] for r in rows], [1200, 1200])
        self.assertEqual(model_budget.summary(self.work)["rawTokens"], 98)
        self.assertEqual(run_metrics.snapshot(self.work)["retryCalls"], 1)


class Generation(graph_fixture.Loopback, unittest.TestCase):
    def test_member_compile_diagnostic_correction_and_independent_link(self):
        for alias, arg, noise in [
            ("int", "x", ""),
            ("Count", "x", ""),
            ("int", "value", ""),
            ("int", "x", "int unrelated;"),
        ]:
            with self.subTest(alias=alias, arg=arg, noise=noise):
                job = Generation()
                job.setUp()
                self.addCleanup(job.doCleanups)
                source = f"struct Box {{ int data; int add({alias}) const; }};"
                body = (
                    f"int Box::add(int {arg}) const {{ using Count=int; {noise} "
                    f"{alias} adjusted = {arg}; return data + adjusted; }}"
                )
                job.compile("using Count=int;" + source + body)
                job.pin()

                def reply(request, body=body):
                    self.assertEqual(request["phase"], "definitions")
                    (unit,) = request["functions"]
                    candidate = body
                    if not request.get("feedback"):
                        candidate = candidate.replace("data +", "data + unknown +")
                    return {"definitions": [{"symbol": unit["name"], "source": candidate}]}

                job.serve(reply)
                work, events = job.execute()
                self.assertEqual(len(job.sent), 2)
                rejected = job.sent[-1]
                self.assertIn("unknown", rejected["previous"])
                self.assertIn("unknown", rejected["feedback"]["primary"]["expression"])
                self.assertEqual(rejected["inputVersion"], job.sent[0]["inputVersion"])
                self.assertTrue(any(r["event"] == "retry-definition" for r in events))
                m = run_metrics.read(work)
                for key in ("firstBlocker", "firstObjectProven", "firstFullTU", "firstNonPlaceholderLink"):
                    self.assertIn(key, m["milestones"])
                self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 1)
                self.assertEqual(read_json(work / "report.json")["modelBudget"]["rawTokens"], 214)

    def test_original_member_evidence_before_provider(self):
        body = "int Cell::get() const {return data+1;}"
        self.compile("struct Cell{int data; int get() const;};" + body)
        self.pin()
        self.serve(lambda r: self.fail("unnecessary request"))
        (key,) = elf_verify.inspect(self.path)["units"]
        work, events = self.execute(evidence={key["name"]: body})
        self.assertFalse(self.sent)
        self.assertTrue(any(r["event"] == "evidence-definitions" for r in events))
        self.assertEqual(run_metrics.read(work)["modelCalls"], 0)

    def partial_members(self, *, cutoff):
        self.compile("""
            struct Part{int value; int inc() const; int dec() const;};
            int Part::inc() const {return value+3;}
            int Part::dec() const {return value-2;}
        """)
        self.pin()
        if cutoff:
            os.environ["SO2SRC_MAX_MODEL_CALLS"] = "1"

        def reply(request):
            self.assertEqual(request["phase"], "definitions")
            (key,) = request["signatures"]
            method = request["signatures"][key]["qualified"]
            delta = "+3" if method.endswith("inc") else "-2"
            body = f"int {method}() const {{return value{delta};}}"
            if not cutoff and method.endswith("dec"):
                body = f"int {method}() const {{return missing;}}"
            return {"definitions": [{"symbol": request["functions"][0]["name"], "source": body}]}

        self.serve(reply)
        work, events = self.execute(passed=False)
        report = read_json(work / "report.json")
        self.assertEqual(report["status"], "partial", report["reason"])
        self.assertEqual(len(report["partialGraph"]["missing"]), 1)
        self.assertNotIn("firstNonPlaceholderLink", report["metrics"]["milestones"])
        self.assertEqual(report["boundaries"]["exact"], 1)
        self.assertFalse((work / "candidate.zip").exists())
        if cutoff:
            self.assertEqual(len(self.sent), 1)
            self.assertEqual(report["modelBudget"]["stop"], "maxModelCalls")
            self.assertEqual(report["cutoffReplay"]["exactObjects"], 1)
            self.assertFalse(report["cutoffReplay"]["network"])
        else:
            self.assertEqual(len(self.sent), 3)
            self.assertTrue(
                any(e["event"] == "blocked" and e["reason"] == "repeated-definition" for e in events)
            )
            self.assertEqual(
                verify_boundaries.verify(
                    self.path, work / "delivery", dict(os.environ, ZIG=str(p1.toolchains.ZIG))
                )["exactObjects"],
                1,
            )

    def test_cutoff_keeps_proved_sibling(self):
        self.partial_members(cutoff=True)

    def test_repeated_failure_keeps_proved_sibling(self):
        self.partial_members(cutoff=False)

    def recursive(self, *, hidden, lines=False, bad=False):
        prefix = 'extern "C" '
        if hidden:
            prefix += '__attribute__((visibility("hidden"))) '
        signatures = {key: prefix + f"int {key}(int n)" for key in ("left", "right")}
        header = ";\n".join(signatures.values()) + ";\n"
        definitions = {
            key: signatures[key] + f" {{return n>0 ? {other}(n-1)+n : n;}}"
            for key, other in (("left", "right"), ("right", "left"))
        }
        objects = []
        for key, source in definitions.items():
            file = key + ".cpp"
            (self.root / file).write_text(header + source)
            objects.append(file + ".o")
            subprocess.run(
                [
                    p1.toolchains.host_clang(),
                    "--target=x86_64-linux-gnu",
                    "-O2",
                    "-fPIC",
                    "-fno-inline",
                    "-gline-tables-only" if lines else "-g",
                    "-c",
                    file,
                    "-o",
                    objects[-1],
                ],
                cwd=self.root,
                check=True,
            )
        subprocess.run(
            [p1.toolchains.ZIG, "ld.lld", "-shared", *objects, "-o", self.path], cwd=self.root, check=True
        )
        self.pin(("-O2", "-fPIC", "-fno-inline"))

        def reply(request):
            (unit,) = request["functions"]
            key = unit["name"]
            if request["phase"] == "interface":
                return {"source": header if lines else signatures[key] + ";"}
            source = definitions[key]
            if bad and key == "right":
                source = source.replace("n-1", "missing")
            return {"definitions": [{"symbol": key, "source": source}]}

        self.serve(reply)
        work, events = self.execute(passed=not bad)
        facts = dependency_graph.read(work)
        proposals = [r for r in self.sent if r["phase"] == "definitions"]
        commits = [r for r in p1.lines(work / "cluster-ledger.jsonl") if r["functions"]]
        self.assertTrue(proposals)
        evidence = proposals[0]["functions"][0]["callEvidence"]
        self.assertTrue(any("fallthrough" in row for row in evidence["branches"]))
        if lines:
            self.assertEqual(len(facts["generationEdges"]), 2)
            self.assertEqual(len({r["inputVersion"] for r in proposals}), 1)
            if bad:
                self.assertEqual(commits, [])
                self.assertNotIn("firstNonPlaceholderLink", run_metrics.read(work)["milestones"])
                self.assertTrue(
                    any(e["event"] == "retry-definition" and e["locked"] == ["left"] for e in events)
                )
                self.assertTrue(any(e["event"] == "blocked" and len(e["functions"]) == 2 for e in events))
                return
            self.assertEqual(len(commits), 1)
            self.assertEqual(commits[0]["action"], "joint-definitions")
            self.assertEqual(len(commits[0]["translationUnits"]), 2)
        else:
            self.assertFalse(facts["generationEdges"])
            self.assertEqual(len(commits), 2)
            for state in facts["declarationStates"].values():
                (proof,) = state["consumers"].values()
                self.assertEqual(proof["status"], "confirmed")
                self.assertEqual(proof["identity"], state["identity"])
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 2)
        self.assertIn("firstNonPlaceholderLink", run_metrics.read(work)["milestones"])

    def test_cross_unit_recursion_split_by_shared_prototypes(self):
        self.recursive(hidden=False)

    def test_direct_recursion_split_by_validated_declarations(self):
        self.recursive(hidden=True)

    def test_joint_trial_on_unproved_recursive_signatures(self):
        self.recursive(hidden=True, lines=True)

    def test_failed_joint_trial_has_no_half_commit(self):
        self.recursive(hidden=True, lines=True, bad=True)

    def test_link_milestone_requires_definition_storage_and_startup_coverage(self):
        self.compile(
            'extern "C" int f(){return 1;} volatile int global; __attribute__((constructor)) void setup(){global=3;}'
        )
        info = elf_verify.inspect(self.path)
        selected = [u.get("key", u["name"]) for u in info["units"]]
        work = self.root
        (work / "original.so").write_bytes(self.path.read_bytes())
        (work / "candidate.so").write_bytes(self.path.read_bytes())
        write_json(work / "dependency-graph.json", {"pendingFunctions": {"pending": {}}})
        self.assertIn("pending-functions", completeness.check(work, work, selected, info))
        write_json(work / "dependency-graph.json", {"pendingFunctions": {}})
        self.assertFalse(completeness.check(work, work, selected, info))
        self.assertIn("incomplete-source", completeness.check(work, work, [], info))
        self.compile('extern "C" int added(); extern "C" int f(){return added();} int other(){return 4;}')
        (work / "candidate.so").write_bytes(self.path.read_bytes())
        self.assertEqual(
            set(completeness.check(work, work, selected, info)),
            {
                "undeclared-imports",
                "initialization-coverage",
                "missing-definitions",
                "extra-definitions",
                "function-coverage",
            },
        )

    def test_distinct_calls_repair_one_declaration_without_body_changes(self):
        header = 'extern "C" int read_item(int); extern "C" int pair(int);'
        body = 'extern "C" int pair(int v) { return read_item(v)+read_item(v+1); }'
        self.compile(header + body)
        self.pin()

        def reply(request):
            if request["action"] == "interface":
                return {"source": header.replace("read_item(int)", "read_item(int,int)")}
            if request["action"] == "repair-interface":
                return {"source": header}
            return {"definitions": [{"symbol": "pair", "source": body}]}

        self.serve(reply)
        work, _ = self.execute()
        self.assertEqual([r["action"] for r in self.sent], ["interface", "definitions", "repair-interface"])
        issue = self.sent[-1]["feedback"]
        self.assertEqual(issue["sharedDeclaration"]["symbol"], "read_item")
        self.assertEqual(len(issue["sharedDeclaration"]["callSpans"]), 2)
        self.assertIn("read_item", issue["primary"]["related"][0]["excerpt"])
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 1)

    def test_link_milestone_distinguishes_equal_length_initializer_arrays(self):
        source = "volatile int state; void a(){state=1;} void b(){state=2;}"
        for name, method in [("original", "a"), ("candidate", "b")]:
            self.compile(f"__attribute__((constructor)) void {method}();" + source)
            (self.root / (name + ".so")).write_bytes(self.path.read_bytes())
        info = elf_verify.inspect(self.root / "original.so")
        selected = [u.get("key", u["name"]) for u in info["units"]]
        write_json(self.root / "dependency-graph.json", {"pendingFunctions": {}})
        self.assertEqual(
            completeness.check(self.root, self.root, selected, info), ["initialization-coverage"]
        )

    def test_compiling_another_symbol_is_not_the_requested_definition(self):
        body = "int Scale::apply(int value) const {return value*3;}"
        self.compile("struct Scale{int apply(int) const;};" + body)
        self.pin()

        def reply(request):
            (unit,) = request["functions"]
            wrong = "int unrelated(int v){return v*3;}"
            return {
                "definitions": [
                    {"symbol": unit["name"], "source": body if request.get("feedback") else wrong}
                ]
            }

        self.serve(reply)
        work, _ = self.execute()
        self.assertEqual(self.sent[-1]["feedback"]["primary"]["reason"], "definition-identity")
        self.assertIn("unrelated", self.sent[-1]["previous"])
        self.assertEqual([e["action"] for e in self.sent], ["definitions", "definitions"])
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 1)

    def test_cutoff_with_failed_external_replay_withholds_package(self):
        self.compile("struct Key {int get() const;}; int Key::get() const {return 7;}")
        self.pin()
        os.environ["SO2SRC_MAX_MODEL_CALLS"] = "1"

        def reply(request):
            return {
                "definitions": [
                    {"symbol": request["functions"][0]["name"], "source": "int Key::get() const {return 7;}"}
                ]
            }

        self.serve(reply)
        with patch("verifier.stages._cutoff_replay", side_effect=ValueError("replay refused")) as replay:
            work, _ = self.execute(passed=False)
        replay.assert_called_once()
        report = read_json(work / "report.json")
        self.assertEqual(report["status"], "partial")
        self.assertNotIn("boundaries", report)
        self.assertFalse((work / "project.zip").exists())
        self.assertFalse((work / "delivery").exists())

    def test_cutoff_after_last_permitted_request_rechecks_whole_library(self):
        self.compile("struct Key {int get() const;}; int Key::get() const {return 7;}")
        self.pin()
        os.environ["SO2SRC_MAX_MODEL_CALLS"] = "1"

        def reply(request):
            return {
                "definitions": [
                    {"symbol": request["functions"][0]["name"], "source": "int Key::get() const {return 7;}"}
                ]
            }

        self.serve(reply)
        work, _ = self.execute()
        report = read_json(work / "report.json")
        self.assertTrue(report["boundaries"]["wholeLibrary"])
        self.assertEqual(report["modelBudget"]["stop"], "maxModelCalls")
        self.assertEqual(report["cutoffReplay"]["exactObjects"], 1)
        self.assertFalse(report["cutoffReplay"]["network"])


class Measurement(unittest.TestCase):
    def test_public_total_deduplicates_overlaps_and_excludes_library_only(self):
        def row(lo, size, status="EXACT_OBJECT"):
            return {"address": hex(lo), "size": size, "status": status}

        rows = [
            row(20, 10),
            row(25, 10),
            row(20, 10),
            row(1, 4),
            row(5, 15, "EXACT_LIBRARY"),
            row(8, 9, "UNRECOVERED"),
        ]
        self.assertEqual(s3_smoke.union_bytes(rows), 19)

    def test_recount_rejects_unreported_activity_and_initialization_only_links(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        pin = {"originalSha256": "ab" * 32, "functions": 1}
        limits = model_budget.CEILINGS
        write_json(
            root / "protocol.json",
            {
                "inputs": [pin["originalSha256"]],
                "sourceMode": "evidence",
                "scheduler": "graph",
                "model": None,
                "modules": {},
                "modelLimits": limits,
            },
        )
        job = root / "case"
        (job / "src").mkdir(parents=True)
        model_budget.begin(job)
        run_metrics.begin(job)
        write_json(
            job / "src/boundaries.json",
            {
                "originalSha256": pin["originalSha256"],
                "wholeLibrary": False,
                "total": 1,
                "exact": 0,
                "functions": [{"key": "key", "status": "UNRECOVERED"}],
            },
        )
        metrics = {
            "modelCalls": 0,
            "pendingCalls": 0,
            "totalTokens": 0,
            "unknownUsageCalls": 0,
            "milestones": {"initializerOnlyFallback": {}},
        }

        def save():
            write_json(
                root / "summary.json",
                {
                    "cases": [
                        {
                            "directory": "case",
                            "inputSha256": pin["originalSha256"],
                            "metrics": metrics,
                            "status": "partial",
                        }
                    ]
                },
            )
            write_json(job / "metrics.json", metrics)
            write_json(
                job / "report.json",
                {
                    "status": "partial",
                    "metrics": metrics,
                    "events": [{"stage": "initializer-candidate"}],
                    "modelBudget": model_budget.summary(job),
                    "boundaries": {"exact": 0},
                },
            )

        save()
        self.assertEqual(s3_smoke.receipt(root, pin, limits, {})["verifiedExactObjects"], 0)
        metrics["milestones"]["firstNonPlaceholderLink"] = {}
        save()
        with self.assertRaisesRegex(ValueError, "milestones"):
            s3_smoke.receipt(root, pin, limits, {})
        metrics["milestones"].pop("firstNonPlaceholderLink")
        save()
        run_metrics.record(job, "model", requestId="interrupted")
        with self.assertRaisesRegex(ValueError, "model activity"):
            s3_smoke.receipt(root, pin, limits, {})
