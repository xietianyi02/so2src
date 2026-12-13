"""Fresh C++ generation and job-wide admission. Synthetic ELF, loopback and mock transports only."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import graph_fixture
import model_agent
import run_metrics
import test_m6_p1_graph as p1
import verify_boundaries
from stage_runtime import read_json, write_json
from synthesis import model_budget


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
    def answer(page=False):
        value = (
            {"source": "", "queries": [{"table": "facts", "offset": 0, "limit": 1}]}
            if page
            else {"source": "int f();", "queries": []}
        )
        usage = {"prompt_tokens": 50, "completion_tokens": 9, "prompt_tokens_details": {"cached_tokens": 48}}
        return httpx.Response(200, json={
            "choices": [{"message": {"content": json.dumps(value)}}], "usage": usage,
        })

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

    def test_mock_cli_known_timeout_retry_reserves_again(self):
        self.start(calls=2)
        model = "fixture"
        write_json(
            self.work / "models_cache.json",
            {"models": [{"slug": model, "context_window": 100000, "max_context_window": 200000}]},
        )
        output = self.work / "answer"
        command = ["test-double", "--model", model, "--output-last-message", str(output)]
        receipt = json.dumps(
            {
                "type": "turn.completed",
                "usage": {"input_tokens": 42, "cached_input_tokens": 12, "output_tokens": 7},
            }
        )

        with patch("subprocess.run") as run:
            def reply(cmd, **kwargs):
                if run.call_count == 1:
                    raise subprocess.TimeoutExpired(command, 1, output=receipt.encode())
                self.assertEqual(len(read_json(self.work / model_budget.FILE)["requests"]), 2)
                output.write_text("ok")
                return subprocess.CompletedProcess(cmd, 0, receipt, "")

            run.side_effect = reply
            model_agent.invoke(command, {}, "payload", {}, 0, [], 1, 1, self.log)
            with self.assertRaisesRegex(model_budget.Stop, "maxModelCalls"):
                model_agent.invoke(command, {}, "payload", {}, 0, [], 1, 1, self.log)
            self.assertEqual(run.call_count, 2)
        self.assertEqual(model_budget.summary(self.work)["rawTokens"], 98)
        self.assertEqual(run_metrics.snapshot(self.work)["retryCalls"], 1)


class Generation(graph_fixture.Loopback, unittest.TestCase):
    def test_member_compile_diagnostic_correction_and_independent_link(self):
        body = "int Box::add(int x) const {return data + x;}"
        self.compile("struct Box { int data; int add(int) const; };" + body)
        self.pin()

        def reply(request):
            self.assertEqual(request["phase"], "definitions")
            (unit,) = request["functions"]
            candidate = body
            if not request.get("feedback"):
                candidate = candidate.replace("data +", "data + unknown +")
            return {"definitions": [{"symbol": unit["name"], "source": candidate}]}

        self.serve(reply)
        work, events = self.execute()
        self.assertEqual(len(self.sent), 2)
        rejected = self.sent[-1]
        self.assertIn("unknown", rejected["previous"])
        self.assertIn("unknown", rejected["feedback"]["primary"]["expression"])
        self.assertEqual(rejected["inputVersion"], self.sent[0]["inputVersion"])
        self.assertTrue(any(r["event"] == "retry-definition" for r in events))
        m = run_metrics.read(work)
        for key in ("firstBlocker", "firstObjectProven", "firstFullTU", "firstNonPlaceholderLink"):
            self.assertIn(key, m["milestones"])
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 1)
        self.assertEqual(read_json(work / "report.json")["modelBudget"]["rawTokens"], 214)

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
