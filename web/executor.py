"""Local LangGraph reconstruction worker. Only the toolchain executes on the host."""

import fcntl
import os
import shutil
import sqlite3
import threading
import traceback
from contextlib import closing
from functools import partial
from typing import TypedDict

import dependency_graph
import run_metrics
from run_store import UNFINISHED
from synthesis import model_budget, slices, trace
from forensics.stages import EvidenceStages
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from permuter.stages import ProbeStages
from source_safety import safe_source as safe_source
from stage_runtime import KUNA as KUNA
from stage_runtime import LIMIT, execute, read_json, write_json
from stage_runtime import ZIG as ZIG
from synthesis.stages import SourceStages
from synthesis.stages import compact_comparison as compact_comparison
from toolchains.build import BuildStages
from verifier.stages import VerificationStages


class State(TypedDict, total=False):
    profile: dict
    job: str
    lib: str
    turn: int
    status: str
    reason: str
    feedback: str
    best: int
    score: list
    rejectedAttempts: dict
    functionRounds: dict
    layoutTrials: list
    built: bool
    opt: str
    recipe: str
    scheduler: str
    partialGraph: dict
    ordinaryProposal: dict | None
    diagnosis: dict
    language: str
    framePointer: bool
    halt: bool
    linked: list
    deferredDependencies: list[str]


class Runner(EvidenceStages, SourceStages, BuildStages, ProbeStages, VerificationStages):
    @staticmethod
    def _execute(*args, **kwargs):
        return execute(*args, **kwargs)

    recipe_name = "generic"
    limit = LIMIT
    source_files = ("candidate.c", "build.sh")

    def __init__(self, workspace):
        self.ws = workspace
        self.store = workspace.store
        self.root = workspace.data / "runs"
        self.root.mkdir(exist_ok=True)
        self.lock = (self.root / "worker.lock").open("a")
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.wake = threading.Event()
        self.store.recover_jobs()
        with closing(sqlite3.connect(self.root / "checkpoints.sqlite")) as db:
            SqliteSaver(db).setup()
        self.relink_lock = threading.Lock()
        self.workers = max(1, int(os.environ.get("SO2SRC_WORKERS", "2")))

    def evidence(self, state):
        if getattr(self, "isolate_evidence", False):
            from forensics.worker import isolated
            return isolated(self, state)
        return super().evidence(state)

    def start(self):
        self.isolate_evidence = True
        for i in range(self.workers):
            threading.Thread(
                target=self.work, name=f"so2src-worker-{i}", daemon=True
            ).start()

    def folder(self, s):
        return self.root / s["job"]

    def attempt(self, s, turn=None):
        return self.folder(s) / f"attempt-{turn or s['turn']}"

    def node(self, stage, fn, s):
        turn = s.get("turn", 0) + (1 if stage == "source" else 0)
        self.store.event(s["job"], stage, turn, "正在" + LABELS[stage])
        try:
            changes, payload = fn(s)
            if (stage == "publish" and changes.get("status") == "partial" and s.get("ordinaryProposal")
                    and s.get("scheduler") == "graph" and not s.get("partialGraph")
                    and (payload.get("boundaries") or {}).get("exact") == 0):
                from scheduler import ordinary_recovery
                try:
                    changes = ordinary_recovery(self, s, payload)
                except (ValueError, OSError, KeyError) as exc:
                    run_metrics.schedule(self.folder(s), "ordinary-unavailable", reason=str(exc)[:400])
        except slices.Pause:
            raise
        except model_budget.Stop as exc:
            if stage == "source" and self.store.latest_slice(s["job"]) and exc.reason in model_budget.REFILLABLE:
                raise slices.Pause(str(exc)) from exc
            changes = dict(status="partial" if s.get("best") else "blocked", halt=True, reason=str(exc))
            payload = dict(modelStop=exc.reason)
        except Exception as e:
            changes = {"status": "blocked", "reason": f"{type(e).__name__} · {e}"}
            payload = {"error": str(e)}
            if stage == "publish":
                payload["metrics"] = run_metrics.snapshot(self.folder(s), finish=True)
        trace.stage(self.folder(s), stage, turn, changes, payload)
        self.store.event(
            s["job"],
            stage,
            turn,
            changes.get("reason") or LABELS[stage] + "完成",
            payload,
        )
        return changes

    def graph(self, saver):
        g = StateGraph(State)
        for stage in LABELS:
            g.add_node(stage, partial(self.node, stage, getattr(self, stage)))
        g.add_edge(START, "input")
        for stage, following in [
            ("input", "evidence"),
            ("evidence", "source"),
            ("source", "compile"),
        ]:
            g.add_conditional_edges(
                stage,
                lambda s, n=following: (
                    "publish" if s.get("status") == "blocked" or s.get("halt") else n
                ),
            )

        def after_compile(s):
            if s.get("status") == "blocked" or s.get("halt"):
                return "publish"
            if s["built"]:
                return "verify"
            return (
                "source"
                if s["turn"] < self.limit
                else "publish"
            )

        def after_verify(s):
            if s.get("status") == "blocked" or s.get("halt"):
                return "publish"
            if s["status"] == "matched":
                return "clean"
            if s.get("diagnosis", {}).get("action") in ("repair-functions", "repair-layout"):
                return "source"
            return (
                "source"
                if s["turn"] < self.limit
                else "publish"
            )

        g.add_conditional_edges("compile", after_compile)
        g.add_conditional_edges("verify", after_verify)
        g.add_edge("clean", "publish")
        g.add_conditional_edges("publish", lambda s: "compile" if s["status"] == "running" else END)
        return g.compile(checkpointer=saver)

    def work(self, until_empty=False):
        with closing(
            sqlite3.connect(
                self.root / "checkpoints.sqlite", timeout=30, check_same_thread=False
            )
        ) as db:
            saver = SqliteSaver(db)
            saver.setup()
            graph = self.graph(saver)
            while True:
                job = self.store.next_job()
                if not job:
                    self.relink_batches()
                    if until_empty:
                        return
                    self.wake.wait(2)
                    self.wake.clear()
                    continue
                key = job["id"]
                try:
                    config = {
                        "configurable": {"thread_id": key},
                        "recursion_limit": 16 + 4 * (self.limit + max(1, int(os.environ.get("SO2SRC_FUNCTION_ROUNDS", 8))) + 8),
                    }
                    snap = graph.get_state(config)
                    release = job.get("evidenceReleased")
                    if release == 1 and (not snap.values or {"input", "evidence"}.intersection(snap.next)):
                        raise ValueError("取证完成后的检查点丢失，已停止续跑")
                    prior_mode = snap.values.get("scheduler", "legacy") if snap.next and snap.values else "graph"
                    mode = dependency_graph.scheduler(default=prior_mode)
                    if snap.next and snap.values and snap.values.get("scheduler", "legacy") != mode:
                        raise ValueError("检查点属于另一调度模式")
                    if snap.next and snap.values and snap.values.get("recipe", "generic") != self.recipe_name:
                        raise ValueError("检查点属于其他还原配方，请从对应回归入口继续")
                    # A restart can fall between persisting the graph checkpoint
                    # and marking the queue paused. Never resume that node implicitly.
                    pause = release == 0
                    if pause and snap.next == ("source",):
                        self.pause_after_evidence(key)
                        continue
                    if not snap.values or snap.next:
                        run_metrics.begin(self.root / key)
                        grant = self.store.latest_slice(key)
                        if grant and mode != "graph":
                            raise ValueError("分片仅支持在线图调度")
                        model_budget.begin(self.root / key, grant)
                        if mode == "graph":
                            trace.begin(self.root / key, resumed=bool(snap.values), historical=hasattr(self, "draft"),
                                        offline=os.environ.get("SO2SRC_SOURCE_MODE") == "evidence")
                        initial = None
                        if not snap.values:
                            initial = dict(
                                job=key,
                                lib=job["lib"],
                                recipe=self.recipe_name,
                                scheduler=mode,
                                turn=0,
                                status="running",
                                best=0,
                                score=[],
                            )
                        options = dict(interrupt_before=["source"], durability="sync") if pause else {}
                        if grant:
                            options["durability"] = "sync"
                        result = graph.invoke(initial, config, **options)
                        if pause and graph.get_state(config).next == ("source",):
                            self.pause_after_evidence(key)
                            continue
                    else:
                        result = snap.values
                    self.store.finish(key, result["status"], result["reason"])
                except slices.Pause as exc:
                    work = self.root / key
                    run_metrics.record(work, "pauseAfterSlice")
                    budget = model_budget.summary(work)
                    run_metrics.schedule(work, "slice-paused", reason=str(exc), budget=budget)
                    turn = graph.get_state(config).values.get("turn", 0) + 1
                    self.store.event(key, "source", turn, str(exc),
                                     dict(slicePaused=True, budget=budget))
                    self.store.finish(key, "paused", str(exc))
                except Exception as exc:
                    traceback.print_exc()
                    run_metrics.snapshot(self.root / key, finish=True)
                    self.store.finish(
                        key, "failed", f"执行器异常 · {type(exc).__name__}: {exc}"
                    )

    def pause_after_evidence(self, key):
        run_metrics.record(self.root / key, "pauseAfterEvidence")
        self.store.finish(key, "paused", "ELF 取证已完成。点击「继续还原」后，从本次取证结果开始生成源码。")

    def relink_batches(self):
        # Worker threads share the process lock. A batch is eligible only after its
        # initial jobs finish; dependency receipts make repeat calls crash-recoverable.
        with self.relink_lock:
            jobs = self.store.summaries()
            active = {j["batch"] for j in jobs if j["state"] in UNFINISHED}
            for job in jobs:
                if job["batch"] in active:
                    continue
                work = self.root / job["id"]
                receipt, report = work/"dependency-provenance.json", work/"report.json"
                if not receipt.exists() or not report.exists():
                    continue
                published = read_json(report)
                inputs = published.get("dependencyInputs", {})
                batch_inputs = {k:r for k,r in inputs.items() if "provider" in r}
                if not batch_inputs:
                    continue
                hashes = {}
                for name, entry in batch_inputs.items():
                    provider = self.root/entry["provider"]/"clean"
                    verdict, candidate = provider/"independent.json", provider/"candidate.so"
                    if verdict.exists() and candidate.exists() and read_json(verdict)["exact"]:
                        hashes[name] = read_json(verdict)["rebuiltSha256"]
                if hashes.keys() != batch_inputs.keys() or hashes == published.get("relinkAttempt"):
                    continue
                if all(e["origin"] == "rebuilt" and e["sha256"] == hashes[n] for n,e in batch_inputs.items()):
                    continue
                prior_turn = published.get("selectedAttempt")
                prior = work / f"attempt-{prior_turn}"
                if not (prior/"candidate.so").exists():
                    continue
                turn = max(int(p.name.split("-")[-1]) for p in work.glob("attempt-[0-9]*")) + 1
                out = work / f"attempt-{turn}"
                profile = read_json(prior/"toolchain.json")
                state = dict(job=job["id"], lib=job["lib"], turn=turn, best=turn, profile=profile,
                             language=profile.get("language", "c"),
                             scheduler="graph" if (work / "schedule.jsonl").exists() else "legacy")
                try:
                    index = read_json(work/"index.json")
                    linked = self.dependencies(state, index["dependencies"])
                    run_metrics.schedule(work, "dependency-relink", turn=turn, previous=inputs,
                                         dependencies=read_json(receipt), revalidate=True)
                    out.mkdir()
                    for n in [*self.export_files(prior), "units.json"]:
                        (out/n).parent.mkdir(exist_ok=True, parents=True)
                        shutil.copyfile(prior/n, out/n)
                    logs = self.build_files(out,index["soname"],"-O2",state["language"],linked=linked,
                        flags=profile["selectedFlags"],profile=profile,libraries=self.library_dir(out),
                        needed=index["dependencies"], project=index["translationUnits"], metrics_dir=work,
                        measurement_phase="repair")
                    if logs[-1]["code"]:
                        raise ValueError(logs[-1]["stderr"][-400:])
                    trace.stage(work, "compile", turn, dict(built=True), {})
                    checked, comparison = self.verify(state)
                    trace.stage(work, "verify", turn, checked, comparison)
                    if checked["status"] != "matched":
                        raise ValueError(checked["reason"])
                    checked, details = self.clean(state)
                    trace.stage(work, "clean", turn, checked, details)
                    self.store.event(job["id"], "dependency-relink", turn, checked["reason"], details)
                    changes, payload = self.publish(dict(state, **checked))
                    trace.stage(work, "publish", turn, changes, payload)
                    self.store.finish(job["id"], changes["status"], changes["reason"])
                except (ValueError, KeyError, OSError) as error:
                    reason = "批内重链失败 · " + str(error)
                    run_metrics.schedule(work, "rollback", turn=turn, action="dependency-relink", reason=reason)
                    published.update(relinkAttempt=hashes, status="partial", reason=reason,
                                     metrics=run_metrics.snapshot(work, finish=True))
                    write_json(report, published)
                    self.store.finish(job["id"], "partial", reason)


LABELS = dict(
    input="固化输入",
    evidence="提取函数证据",
    source="生成候选源码",
    compile="编译与链接",
    verify="比对机器指令",
    clean="清洁重建复验",
    publish="发布结果",
)
