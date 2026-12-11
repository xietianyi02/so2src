"""Local LangGraph reconstruction worker. Only the toolchain executes on the host."""

from contextlib import closing
import difflib
import fcntl
from functools import lru_cache, partial
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import threading
import traceback
from typing import TypedDict
from zipfile import ZipFile, ZIP_DEFLATED

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
import ziglang

from elf_verify import compare, compare_units, digest, inspect

ROOT = Path(__file__).resolve().parent
TOOLS = Path.home() / "Library/Application Support/so2src-workbench/tools"
KUNA = Path(os.environ.get("SO2SRC_KUNA", TOOLS / "kuna-v1.1017-macos-arm64/kuna"))
MODEL = Path(os.environ.get("SO2SRC_MODEL", TOOLS / "qwen-coder-1.5b-4bit"))
MODEL_PYTHON = Path(
    os.environ.get("SO2SRC_MODEL_PYTHON", TOOLS / "model-env/bin/python")
)
ZIG = Path(ziglang.__file__).with_name("zig")
LIMIT = 3


class State(TypedDict, total=False):
    job: str
    lib: str
    turn: int
    status: str
    reason: str
    feedback: str
    best: int
    score: int
    built: bool
    opt: str
    layoutRetry: bool


def write(path, value):
    tmp = path.with_suffix(path.suffix + ".new")
    tmp.write_text(value)
    tmp.replace(path)


def write_json(path, value):
    write(path, json.dumps(value, ensure_ascii=False, indent=2))


def read_json(path):
    return json.loads(path.read_text())


def execute(argv, cwd, stdin=None, timeout=60):
    argv = list(map(str, argv))
    try:
        p = subprocess.run(
            argv,
            cwd=cwd,
            input=stdin,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=dict(os.environ, HF_HUB_OFFLINE="1", TOKENIZERS_PARALLELISM="false"),
        )
        return dict(
            command=shlex.join(argv),
            code=p.returncode,
            stdout=p.stdout[-36000:],
            stderr=p.stderr[-8000:],
        )
    except subprocess.TimeoutExpired:
        return dict(
            command=shlex.join(argv),
            code=124,
            stdout="",
            stderr=f"超过 {timeout} 秒上限",
        )
    except OSError as exc:
        return dict(command=shlex.join(argv), code=127, stdout="", stderr=str(exc))


@lru_cache(maxsize=1)
def tool_versions():
    versions = {}
    for name, argv in (
        ("Clang", ["/usr/bin/xcrun", "clang", "--version"]),
        ("LLD", [ZIG, "ld.lld", "--version"]),
        ("Kuna", [KUNA, "--version"]),
    ):
        output = execute(argv, ROOT, timeout=10)
        versions[name] = (
            output["stdout"] or output["stderr"] or "无版本输出"
        ).splitlines()[0]
    return versions


def safe_source(text):
    text = text.strip()
    if text.startswith("```"):
        block = re.fullmatch(r"```(?:c|cpp)?\s*\n(.*?)\n```", text, re.S | re.I)
        text = block[1] if block else ""
    if not text or len(text) > 64000 or "{" not in text:
        raise ValueError("没有取得完整的 C 函数定义")
    # Clang supplies these standard headers from its own resource directory.
    # Check other directives against the remaining text, then compile the original proposal.
    body = re.sub(
        r"^[ \t]*#[ \t]*include[ \t]*<(?:stdint|stdbool|stddef|limits)\.h>[ \t]*$",
        "",
        text,
        flags=re.M,
    )

    if re.search(
        r'[#"\\]|%:|\?\?|\b(?:asm|__asm(?:__)?|__attribute(?:__)?|_Pragma|__pragma|__builtin_\w*)\b',
        body,
        re.I,
    ):
        raise ValueError("候选包含不受支持的编译指令、汇编或外部输入")
    return text.strip() + "\n"


class Runner:
    def __init__(self, workspace):
        self.ws = workspace
        self.store = workspace.store
        self.root = workspace.data / "runs"
        self.root.mkdir(exist_ok=True)
        self.lock = (self.root / "worker.lock").open("a")
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.wake = threading.Event()
        self.thread = threading.Thread(
            target=self.work, name="so2src-langgraph", daemon=True
        )

    def start(self):
        self.thread.start()

    def folder(self, s):
        return self.root / s["job"]

    def attempt(self, s, turn=None):
        return self.folder(s) / f"attempt-{turn or s['turn']}"

    def node(self, stage, fn, s):
        turn = s.get("turn", 0) + (1 if stage == "source" else 0)
        self.store.event(s["job"], stage, turn, "正在" + LABELS[stage])
        try:
            changes, payload = fn(s)
        except Exception as e:
            changes = {"status": "blocked", "reason": f"{type(e).__name__} · {e}"}
            payload = {"error": str(e)}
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
                lambda s, n=following: "publish" if s.get("status") == "blocked" else n,
            )

        def after_compile(s):
            if s.get("status") == "blocked":
                return "publish"
            if s["built"]:
                return "verify"
            return "source" if s["turn"] < LIMIT else "publish"

        def after_verify(s):
            if s.get("status") == "blocked":
                return "publish"
            if s["status"] == "matched":
                return "clean"
            return "source" if s["turn"] < LIMIT else "publish"

        g.add_conditional_edges("compile", after_compile)
        g.add_conditional_edges("verify", after_verify)
        g.add_edge("clean", "publish")
        g.add_edge("publish", END)
        return g.compile(checkpointer=saver)

    def work(self):
        with closing(
            sqlite3.connect(self.root / "checkpoints.sqlite", check_same_thread=False)
        ) as db:
            graph = self.graph(SqliteSaver(db))
            while True:
                job = self.store.next_job()
                if not job:
                    self.wake.wait(2)
                    self.wake.clear()
                    continue
                key = job["id"]
                try:
                    config = {"configurable": {"thread_id": key}, "recursion_limit": 32}
                    snap = graph.get_state(config)
                    if not snap.values:
                        result = graph.invoke(
                            dict(
                                job=key,
                                lib=job["lib"],
                                turn=0,
                                status="running",
                                best=0,
                                score=-1,
                            ),
                            config,
                        )
                    elif snap.next:
                        result = graph.invoke(None, config)
                    else:
                        result = snap.values
                    self.store.finish(key, result["status"], result["reason"])
                except Exception as exc:
                    traceback.print_exc()
                    self.store.finish(
                        key, "failed", f"执行器异常 · {type(exc).__name__}: {exc}"
                    )

    def input(self, s):
        work = self.folder(s)
        work.mkdir(exist_ok=True)
        path = self.ws.library.paths.get(s["lib"])
        if path is None:
            raise ValueError("登记的输入文件已不可用")
        snapshot = work / "original.so"
        if not snapshot.exists():
            tmp = work / "original.new"
            shutil.copyfile(path, tmp)
            tmp.replace(snapshot)
        return {}, dict(sha256=digest(snapshot), bytes=snapshot.stat().st_size)

    def evidence(self, s):
        work = self.folder(s)
        original = work / "original.so"
        info = inspect(original)
        write_json(work / "index.json", info)
        recovered = []
        notes = []
        for u in info["units"]:
            log = execute(
                [
                    KUNA,
                    "decompile",
                    original,
                    hex(u["address"]),
                    "--addr",
                    "--json",
                    "--omit",
                    "aliases,ranges,line_mappings,variables,types",
                    "--max-fn-seconds",
                    "6",
                    "--max-fn-memory",
                    "640",
                ],
                work,
                timeout=14,
            )
            try:
                if log["code"]:
                    raise ValueError(log["stderr"] or f"工具退出 {log['code']}")
                fn = json.loads(log["stdout"])["functions"][0]
                if fn["address"] != u["address"] or fn.get("error"):
                    raise ValueError("反编译结果缺失或地址不符")
                recovered.append(
                    dict(
                        name=u["name"],
                        address=hex(u["address"]),
                        asm=u["asm"],
                        code=safe_source(fn["code"]),
                    )
                )
            except (KeyError, IndexError, TypeError, ValueError) as exc:
                notes.append(f"{u['name']}: {str(exc)[:200]}")
        write_json(work / "evidence.json", recovered)
        payload = dict(
            provider=tool_versions()["Kuna"],
            inputSha=info["sha256"],
            functions=info["eligible"],
            selected=len(info["units"]),
            recovered=len(recovered),
            dependencies=info["dependencies"],
            notes=notes,
            units=[{"name": u["name"], "address": u["address"]} for u in recovered],
        )
        if not recovered:
            return dict(status="blocked", reason="没有可生成 C 的函数证据"), payload
        return {}, payload

    def compilable_units(self, units, out):
        kept = []
        omitted = []
        for unit in units:
            source = unit["code"]
            # An unused C++ receiver on a verified void-return leaf can use the C ABI
            # symbol spelling without importing the unavailable class declaration.
            if (
                "::" in source
                and re.search(r"\{\s*return;\s*\}\s*$", source)
                and re.fullmatch(r"0x[0-9a-f]+\s+ret\s*", unit["asm"])
            ):
                source = f"void {unit['name']}(void *self) {{ return; }}\n"
            checked = execute(
                [
                    "/usr/bin/xcrun",
                    "clang",
                    "--target=x86_64-unknown-linux-gnu",
                    "-nostdlibinc",
                    "-fsyntax-only",
                    "-x",
                    "c",
                    "-",
                ],
                out,
                source,
            )
            if checked["code"] == 0:
                kept.append(dict(unit, code=source))
            else:
                omitted.append(unit["name"])
        return kept, omitted

    def source(self, s):
        work = self.folder(s)
        units = read_json(work / "evidence.json")
        turn = s.get("turn", 0) + 1
        out = self.attempt(s, turn)
        out.mkdir(exist_ok=True)
        previous = (
            (self.attempt(s) / "candidate.c").read_text() if s.get("turn") else ""
        )
        baseline = "\n".join(u["code"] for u in units)
        agent = "Kuna 原生 C"
        note = ""
        opt = s.get("opt", "-O2")
        if s.get("layoutRetry"):
            opt = "-Os" if opt == "-O2" else "-O2"
            baseline = previous
            agent = "本机诊断规则 · 构建布局"
            note = (
                "逐函数编码相同，可执行映射布局不同。保留源码，切换优化配置后重新链接。"
            )
        elif (
            turn < LIMIT
            and MODEL_PYTHON.is_file()
            and (MODEL / "model.safetensors").is_file()
        ):
            req = dict(
                functions=units, previous=previous, feedback=s.get("feedback", "")
            )
            # Retain the complete evidence on disk; bound inputs to the local model window.
            if len(json.dumps(req)) < 22000:
                reply = execute(
                    [MODEL_PYTHON, ROOT / "model_agent.py", MODEL],
                    work,
                    json.dumps(req),
                    timeout=150,
                )
                try:
                    if reply["code"]:
                        raise ValueError(reply["stderr"][-500:])
                    proposal = safe_source(reply["stdout"])
                    if any(
                        not re.search(r"\b" + re.escape(u["name"]) + r"\s*\(", proposal)
                        for u in units
                    ):
                        raise ValueError("模型候选缺少已选函数")
                    baseline = proposal
                    agent = "Qwen2.5-Coder-1.5B · 本机 MLX"
                except ValueError as exc:
                    note = "模型候选未采用，使用 Kuna 导出。" + str(exc)
            else:
                note = "证据超过单轮模型窗口，使用 Kuna 导出"
        elif turn < LIMIT:
            note = "当前无可用本机模型，使用 Kuna 导出"
        omitted = []
        if turn == LIMIT and not s.get("built", True):
            subset, omitted = self.compilable_units(units, out)
            if subset:
                units = subset
                baseline = "\n".join(u["code"] for u in units)
                agent = "本机修复规则 · 隔离可编译函数"
                note = "上一轮构建失败。逐函数检查通过的定义进入此候选，未解函数保留在报告中。"
            else:
                omitted = []
        write_json(out / "units.json", [u["name"] for u in units])
        source = safe_source(baseline)
        write(out / "candidate.c", source)
        diff = "".join(
            difflib.unified_diff(
                previous.splitlines(True),
                source.splitlines(True),
                fromfile=f"r{turn-1}/candidate.c",
                tofile=f"r{turn}/candidate.c",
            )
        )
        changes = dict(
            turn=turn,
            opt=opt,
            layoutRetry=False,
            status="running",
            reason="候选源码已保存",
        )
        return changes, dict(
            agent=agent,
            profile=opt,
            oldProfile=s.get("opt"),
            feedback=s.get("feedback", "首次根据反编译和反汇编证据生成"),
            note=note,
            diff=diff,
            omitted=omitted,
            sha256=digest(out / "candidate.c"),
            functions=[u["name"] for u in units],
        )

    def build_files(self, directory, soname, opt):
        clang = [
            "/usr/bin/xcrun",
            "clang",
            "--target=x86_64-unknown-linux-gnu",
            opt,
            "-fPIC",
            "-nostdlibinc",
            "-c",
            "candidate.c",
            "-o",
            "candidate.o",
        ]
        lld = ["ld.lld", "-shared", "--no-undefined"]
        if soname:
            lld.append("--soname=" + soname)
        lld += ["candidate.o", "-o", "candidate.so"]
        write(
            directory / "build.sh",
            '#!/bin/sh\nset -eu\ncd "$(dirname "$0")"\n'
            + shlex.join(clang)
            + '\n"${ZIG:-zig}" '
            + shlex.join(lld)
            + "\n",
        )
        logs = [execute(clang, directory)]
        if logs[-1]["code"] == 0:
            logs.append(execute([ZIG, *lld], directory))
        return logs

    def compile(self, s):
        out = self.attempt(s)
        opt = s.get("opt", "-O2")
        logs = self.build_files(
            out, read_json(self.folder(s) / "index.json")["soname"], opt
        )
        ok = logs[-1]["code"] == 0
        reason = "编译与链接成功" if ok else "构建失败"
        changes = dict(
            built=ok, reason=reason, feedback=logs[-1]["stderr"][-2000:] or reason
        )
        if not ok and s["turn"] >= LIMIT:
            changes["status"] = "partial"
        return changes, dict(
            commands=logs, ok=ok, optimization=opt, tools=tool_versions()
        )

    def verify(self, s):
        out = self.attempt(s)
        work = self.folder(s)
        report = compare(work / "original.so", out / "candidate.so")
        index = read_json(work / "index.json")
        report["units"] = compare_units(
            work / "original.so", out / "candidate.so", index["units"]
        )
        report["sourceUnitsComplete"] = (
            len(read_json(out / "units.json")) == index["eligible"]
            and not index["dependencies"]
            and all(u["encodingEqual"] for u in report["units"])
        )
        match = report["exact"] and report["sourceUnitsComplete"]
        write_json(out / "verify.json", report)
        score = (
            (1000000 if match else 0)
            + sum(r["decoded"] for r in report["ranges"])
            + sum(u["originalBytes"] for u in report["units"] if u["encodingEqual"])
        )
        better = score > s.get("score", -1)
        reason = "可执行映射与已分配节一致" if match else "存在未匹配范围或未恢复的依赖"
        feedback = reason + " · " + json.dumps(report["ranges"][:3], ensure_ascii=False)
        changes = dict(
            status="matched" if match else "partial", reason=reason, feedback=feedback
        )
        changes["layoutRetry"] = (
            not report["instructionExact"]
            and bool(report["units"])
            and all(u["encodingEqual"] for u in report["units"])
        )
        if changes["layoutRetry"]:
            changes["feedback"] = (
                "已恢复函数的指令编码全部相同，可执行映射的地址或填充不同。" + feedback
            )
        if better:
            changes.update(best=s["turn"], score=score)
        return changes, report

    def clean(self, s):
        work = self.folder(s)
        out = self.attempt(s)
        clean = work / "clean"
        if clean.exists():
            shutil.rmtree(clean)
        clean.mkdir()
        shutil.copyfile(out / "candidate.c", clean / "candidate.c")
        logs = self.build_files(
            clean,
            read_json(work / "index.json")["soname"],
            s.get("opt", "-O2"),
        )
        result = (
            compare(work / "original.so", clean / "candidate.so")
            if logs[-1]["code"] == 0
            else {}
        )
        ok = result.get("exact", False)
        return dict(
            status="passed" if ok else "partial",
            reason="清洁重建复验通过" if ok else "清洁重建复验失败",
        ), dict(commands=logs, comparison=result, ok=ok)

    def publish(self, s):
        work = self.folder(s)
        work.mkdir(exist_ok=True)
        turn = s.get("best") or s.get("turn")
        state = s["status"] if s["status"] in {"blocked", "passed"} else "partial"
        report = dict(
            status=state,
            reason=s["reason"],
            selectedAttempt=turn,
            job=s["job"],
            events=self.store.detail(s["job"])["events"][:-1],
        )
        write_json(work / "report.json", report)
        files = ["report.json"]
        if turn and (self.attempt(s, turn) / "candidate.c").exists():
            path = work / "clean" if state == "passed" else self.attempt(s, turn)
            tmp = work / "project.zip.new"
            with ZipFile(tmp, "w", ZIP_DEFLATED) as z:
                for name in ["candidate.c", "build.sh", "candidate.so"]:
                    if (path / name).is_file():
                        z.write(path / name, name)
                z.write(work / "report.json", "report.json")
            tmp.replace(work / "project.zip")
            files.append("project.zip")
        return dict(status=state, reason=s["reason"]), dict(
            files=files, selectedAttempt=turn, status=state
        )


LABELS = dict(
    input="固化输入",
    evidence="提取函数证据",
    source="生成候选源码",
    compile="编译与链接",
    verify="比对机器指令",
    clean="清洁重建复验",
    publish="发布结果",
)
