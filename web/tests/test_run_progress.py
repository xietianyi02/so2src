"""Progress and usage regressions. No inference or external services."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_metrics
import run_progress
from run_store import RunStore
from source_batches import assemble
from source_safety import safe_source
from synthesis.providers import _start, _finish


class RunProgress(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.log = self.work / "model-calls.jsonl"
        run_metrics.begin(self.work)

    def test_pending_missing_and_resumed_are_distinct(self):
        first = _start(
            "codex",
            "gpt-6.2-sol",
            dict(phase="definitions", file="lib.cpp"),
            2,
            0,
            "payload must stay private",
            1200,
            [],
            self.log,
        )
        second = run_metrics.request_id(self.log)
        first["usage"] = run_metrics.token_counts(67, 14, 34)
        first["error"] = "sensitive details"
        _finish(first, 1, self.log)
        data = run_metrics.read(self.work, details=True)
        self.assertEqual([r["state"] for r in data["requests"]], ["error", "pending"])
        self.assertEqual((data["pendingCalls"], data["missingUsageCalls"]), (1, 0))
        self.assertEqual((data["reportedTokens"], data["uncachedInputTokens"]), (81, 33))
        self.assertIsNone(data["totalTokens"])
        self.assertNotIn("payload", (self.work / "activity.jsonl").read_text())
        self.assertNotIn("sensitive", json.dumps(data))
        run_metrics.begin(self.work)
        run_metrics.request_id(self.log)
        data = run_metrics.read(self.work, details=True)
        self.assertEqual([r["state"] for r in data["requests"]], ["error", "interrupted", "pending"])
        self.assertEqual((data["pendingCalls"], data["missingUsageCalls"]), (1, 1))
        run_metrics.append(self.log, dict(requestId=second, error="TimeoutExpired"))
        data = run_metrics.snapshot(self.work, finish=True)
        self.assertEqual((data["missingUsageCalls"], data["pendingCalls"], data["modelCalls"]), (2, 0, 3))
        self.assertNotIn("requests", data)
        self.assertEqual(run_metrics.read(self.work, details=True)["requests"][-1]["state"], "interrupted")

    def test_pricing_tier_is_per_request_and_per_provider(self):
        for size, provider in [(272000, "codex"), (1, "codex"), (272001, "codex"), (31, "http")]:
            key = run_metrics.request_id(self.log, provider=provider, model="gpt-6.2-sol")
            row = dict(requestId=key, usage=run_metrics.token_counts(size, 5, 1))
            run_metrics.append(self.log, row)
            run_metrics.append(self.log, row)
        m = run_metrics.snapshot(self.work, finish=True)
        self.assertEqual(m["modelCalls"], 4)
        groups = m["billingGroups"]
        self.assertEqual(
            [(g["provider"], g["longContext"], g["calls"], g["uncachedInputTokens"]) for g in groups],
            [("codex", False, 2, 271999), ("codex", True, 1, 272000), ("http", False, 1, 30)],
        )
        self.assertEqual(m["totalTokens"], 544053)
        both = run_metrics.aggregate([dict(metrics=m), dict(metrics=m)])
        self.assertEqual(sum(g["calls"] for g in both["billingGroups"]), 8)
        self.assertEqual(both["totalTokens"], 2 * m["totalTokens"])

    def test_source_progress_follows_validation_including_reuse(self):
        units = [dict(name="f", address="0x1", code="int f(){}", asm="ret")]

        def generate(request, lookup):
            if request["phase"] == "interface":
                return "int f(void);", {}
            if "validationError" not in request:
                return [], {}
            return [dict(symbol="f", source="int f(void) {return 1;}")], {}

        checkpoint = self.work / "source-checkpoints"
        params = ([units], {"toolchain": {}, "translationUnit": {"file": "x.c"}}, None, generate, safe_source)
        for _ in range(2):
            assemble(*params, checkpoint_dir=checkpoint)
        steps = list(run_metrics._rows(self.work / "activity.jsonl"))
        self.assertEqual([r["completed"] for r in steps if r["kind"] == "sourceProgress"], [0, 1, 2, 0, 1, 2])
        plan = run_progress._source_plan(self.work, 0, [])
        self.assertGreater(plan.pop("since"), 0)
        self.assertEqual(plan, dict(completed=2, sizes=[1], file="x.c"))
        self.assertIsNone(run_progress.source_forecast(plan, [], 0))

    def test_file_forecast_excludes_failed_requests_and_already_elapsed_time(self):
        plan = dict(sizes=[4, 5], completed=0)
        rows = [dict(phase="interface", state="done", elapsedSeconds=600)]
        self.assertIsNone(run_progress.source_forecast(plan, rows, 0))
        plan["completed"] = 1
        rows += [
            dict(phase="definitions", state="done", elapsedSeconds=30),
            dict(phase="definitions", state="error", elapsedSeconds=500),
            dict(time=100, state="pending", lookupRound=2),
        ]
        eta = run_progress.source_forecast(plan, rows, 111)
        self.assertEqual(
            (eta["scope"], eta["samples"], eta["lowSeconds"], eta["highSeconds"]), ("file", 1, 49, 259)
        )

    def test_job_estimate_uses_comparable_runs_only(self):
        store = RunStore(self.work / "db.sqlite")
        evidence = {"selected": 20, "toolchain": {"kind": "host"}}
        calls = [dict(model="same", provider="codex")]

        def predict():
            return run_progress.historical_forecast(store, "source", 1, 10, evidence, calls)

        self.assertIsNone(predict())
        for i, (model, n) in enumerate([("other", 20), ("same", 80), ("same", 18), ("same", 22)]):
            name = str(i)
            folder = self.work / "runs" / name
            folder.mkdir(parents=True)
            (folder / "metrics.json").write_text("{}")
            run_metrics.append(folder / "model-calls.jsonl", dict(model=model, provider="codex"))
            with store.connect() as db:
                db.execute(
                    "INSERT INTO jobs(id,state,changed) VALUES(?, 'partial', ?)",
                    (name, f"2026-12-12T10:0{i + 1}:00+00:00"),
                )
                db.execute(
                    "INSERT INTO events(job,stage,turn,payload) VALUES(?,'evidence',0,?)",
                    (name, json.dumps(dict(evidence, selected=n))),
                )
                db.execute(
                    "INSERT INTO events(job,stage,turn,started,finished) VALUES(?, 'source',1,?,?)",
                    (name, "2026-12-12T10:00:00+00:00", "2026-12-12T10:00:10+00:00"),
                )
            db.close()
            if i < 3:
                self.assertIsNone(predict())
        self.assertEqual(predict(), dict(scope="job", samples=2, lowSeconds=170, highSeconds=230))

    def test_existing_first_turn_uses_only_saved_checkpoints(self):
        (self.work / "index.json").write_text(
            json.dumps(dict(translationUnits=[dict(source="x.cpp", addresses=[1, 2, 3])]))
        )
        units = [dict(name="f", address=hex(i), code="x", asm="ret") for i in (1, 2, 3)]
        (self.work / "evidence.json").write_text(json.dumps(units))
        directory = self.work / "source-checkpoints"
        directory.mkdir()
        (directory / "a.json").write_text("{}")
        (directory / "b.new").write_text("")
        calls = [dict(phase="definitions")]
        with patch("source_batches.MAX_FUNCTIONS", 2):
            p = run_progress._source_plan(self.work, 0, calls)
        self.assertEqual((p["sizes"], p["completed"]), ([2, 1], 1))
        next_start = (directory / "a.json").stat().st_mtime + 1
        self.assertEqual(run_progress._source_plan(self.work, next_start, calls)["completed"], 0)

    def test_previous_round_uses_remaining_steps_and_deduplicates_retries(self):
        r = dict(phase="definitions", started="2026-12-12T20:05:00+08:00", addresses=["0x1"])
        call = dict(file="x.c", batches=1, requests=[r, r])
        previous = dict(
            turn=1,
            started="2026-12-12T20:00:00+08:00",
            finished="2026-12-12T20:06:00+08:00",
            payload=dict(modelCall=dict(translationUnits=[call])),
        )
        plan = dict(file="x.c", completed=1, sizes=[1], since=10)
        result = run_progress.previous_pace(plan, previous, 20)
        self.assertEqual(result, dict(scope="previous", turn=1, lowSeconds=50, highSeconds=50))
        self.assertIsNone(run_progress.previous_pace(dict(plan, file="y.c"), previous, 20))

    def test_parallel_work_counts_only_current_plan(self):
        log = self.work / "activity.jsonl"
        run_metrics.append(log, dict(time=1, kind="workPlan", scope="flags", total=20))
        run_metrics.append(log, dict(time=2, kind="workDone"))
        run_metrics.append(log, dict(time=3, kind="workPlan", scope="links", total=4))
        for t in [5, 9]:
            run_metrics.append(log, dict(time=t, kind="workDone"))
        result = run_progress.measured_work(self.work, 0, 9)
        self.assertEqual(result, dict(scope="links", completed=2, total=4, seconds=6))
        self.assertIsNone(run_progress.measured_work(self.work, 10, 20))
