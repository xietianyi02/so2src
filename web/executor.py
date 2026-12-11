"""Local LangGraph reconstruction worker. Only the toolchain executes on the host."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from tempfile import TemporaryDirectory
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
import toolchains

from elf_verify import (
    compare,
    compare_units,
    digest,
    inspect,
    runtime_units,
    dynamic_contract,
    load_data_checks,
)
import flash_recovery as flash
import diagnostics
import model_agent
import rebuild as package
from independent_verify import mappings, verify as independent_verify

ROOT = Path(__file__).resolve().parent
TOOLS = toolchains.default_data() / "tools"
KUNA = Path(
    os.environ.get(
        "SO2SRC_KUNA", shutil.which("kuna") or TOOLS / "kuna-v1.1017-macos-arm64/kuna"
    )
)
ZIG = toolchains.ZIG
LIMIT = max(1, int(os.environ.get("SO2SRC_MAX_TURNS", "8")))


class State(TypedDict, total=False):
    profile: dict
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
    recipe: str
    diagnosis: dict
    language: str
    framePointer: bool
    halt: bool
    linked: list


def write(path, value):
    tmp = path.with_suffix(path.suffix + ".new")
    tmp.write_text(value)
    tmp.replace(path)


def write_json(path, value):
    write(path, json.dumps(value, ensure_ascii=False, indent=2))


def read_json(path):
    return json.loads(path.read_text())


def execute(argv, cwd, stdin=None, timeout=60, env=None):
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
            env=dict(
                os.environ,
                HF_HUB_OFFLINE="1",
                TOKENIZERS_PARALLELISM="false",
                **(env or {}),
            ),
        )
        return dict(
            command=shlex.join(argv),
            code=p.returncode,
            stdout=p.stdout,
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
        ("Clang", [toolchains.host_clang(), "--version"]),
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
    if not text or "{" not in text:
        raise ValueError("没有取得完整的 C 函数定义")
    # Clang supplies these standard headers from its own resource directory.
    # Check other directives against the remaining text, then compile the original proposal.
    body = re.sub(
        r"^[ \t]*#[ \t]*include[ \t]*<(?:stdint|stdbool|stddef|limits|string|stdlib|stdio|math|pthread|unistd|time|errno|wchar|float|inttypes|stdatomic|stdarg|sys/types)\.h>[ \t]*$",
        "",
        text,
        flags=re.M,
    )

    # Permit common source-level ABI attributes and arithmetic/compiler intrinsics.
    body = re.sub(
        r'__attribute__\s*\(\(\s*(?:visibility\("(?:default|hidden|protected)"\)|packed|noinline|used|aligned\(\d+\))\s*\)\)',
        "",
        body,
    )
    body = re.sub(
        r"\b__builtin_(?:bswap(?:16|32|64)|(?:clz|ctz|popcount)(?:l|ll)?|expect|memcpy|memset|offsetof)\b",
        "intrinsic",
        body,
    )
    if chr(92) + "\n" in body or "??" in body:
        raise ValueError("候选包含不受支持的预处理续行")
    body = re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', body)
    if re.search(
        r"[#\\]|%:|\?\?|\b(?:asm|__asm(?:__)?|__attribute(?:__)?|_Pragma|__pragma|__builtin_\w*)\b",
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
        self.store.recover_jobs()
        with closing(sqlite3.connect(self.root / "checkpoints.sqlite")) as db:
            SqliteSaver(db).setup()
        self.workers = max(1, int(os.environ.get("SO2SRC_WORKERS", "2")))

    def start(self):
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
                if s["turn"] < (flash.LIMIT if s.get("recipe") else LIMIT)
                else "publish"
            )

        def after_verify(s):
            if s.get("status") == "blocked" or s.get("halt"):
                return "publish"
            if s["status"] == "matched":
                return "clean"
            return (
                "source"
                if s["turn"] < (flash.LIMIT if s.get("recipe") else LIMIT)
                else "publish"
            )

        g.add_conditional_edges("compile", after_compile)
        g.add_conditional_edges("verify", after_verify)
        g.add_edge("clean", "publish")
        g.add_edge("publish", END)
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
                    if until_empty:
                        return
                    self.wake.wait(2)
                    self.wake.clear()
                    continue
                key = job["id"]
                try:
                    config = {
                        "configurable": {"thread_id": key},
                        "recursion_limit": 8 + 4 * max(flash.LIMIT, LIMIT),
                    }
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
        if info["sha256"] == flash.FINGERPRINT:
            extra = runtime_units(original)
            facts = (
                flash.dwarf_layouts(original)
                + read_json(flash.TEMPLATE / "host-dwarf.json")["types"]
            )
            write_json(work / "types.json", facts)
            return dict(recipe="flash"), dict(
                provider="pyelftools DWARF · Capstone x86-64 · C++ 恢复规则",
                inputSha=info["sha256"],
                functions=info["eligible"],
                selected=len(info["units"]),
                recovered=len(info["units"]),
                dependencies=info["dependencies"],
                notes=[f"{len(extra)} 个 CRT / PLT 区间另由链接器、运行库提供"],
                types=facts,
                units=[
                    dict(name=u["name"], address=hex(u["address"]), size=u["size"])
                    for u in info["units"] + extra
                ],
            )
        profile = toolchains.select(info)
        profile["allowUndefined"] = bool(dynamic_contract(original)["imports"])
        recovered = []
        notes = []
        kuna = KUNA.is_file()

        for u in info["units"]:
            log = (
                execute(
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
                if kuna
                else {"code": 127, "stderr": "Kuna 未安装，使用 Capstone 反汇编"}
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
                        hidden=u.get("hidden", False),
                    )
                )
            except (KeyError, IndexError, TypeError, ValueError) as exc:
                notes.append(f"{u['name']}: {str(exc)[:200]}")
                if u["asm"]:
                    recovered.append(
                        dict(
                            name=u["name"],
                            address=hex(u["address"]),
                            asm=u["asm"],
                            code="",
                            hidden=u.get("hidden", False),
                        )
                    )
        write_json(work / "evidence.json", recovered)
        payload = dict(
            provider=toolchains.version([KUNA, "--version"]) if kuna else "Capstone",
            toolchain=profile,
            compilerEvidence={
                k: info[k]
                for k in ("commandLines", "versionRequirements", "endbrFunctions")
            },
            producers=info["producers"],
            comments=info["comments"],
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
        return dict(profile=profile), payload

    def compilable_units(self, units, out, language):
        """Diagnose individual decompiler drafts. Keep the full input set for generation."""
        kept, omitted = [], []
        frame_pointer = False
        for unit in units:
            code = unit["code"]
            if language == "c++":
                code = diagnostics.namespace_declaration(code)
            log = execute(
                [
                    toolchains.host_clang(),
                    "--target=x86_64-unknown-linux-gnu",
                    "-nostdlibinc",
                    "-fsyntax-only",
                    "-ferror-limit=1",
                    "-x",
                    language,
                    "-",
                ],
                out,
                code,
            )
            if log["code"] == 0:
                kept.append(dict(unit, code=code))
            else:
                line = next(
                    (l for l in log["stderr"].splitlines() if "error:" in l),
                    log["stderr"][:300],
                )
                omitted.append(
                    dict(
                        name=unit["name"],
                        address=unit["address"],
                        declaration=code.partition("\n")[0],
                        error=line,
                    )
                )
        return kept, omitted, frame_pointer

    def generate_source(self, work, units, previous, feedback, profile):
        from native_fields import inspect_file

        elf = work / "original.so"
        tables = inspect_file(elf)["tables"]
        catalog = {
            t["id"]: dict(
                name=t["name"], address=t.get("virtualAddress"), size=t["size"]
            )
            for t in tables
            if t["id"].startswith("s")
        }
        excerpts = {}
        if len(previous) > 16000:
            excerpts["previous-source"] = previous
            previous = previous[:8000]
        for unit in units:
            for field in ("code", "asm"):
                if len(unit[field]) > 16000:
                    key = unit["address"] + "-" + field
                    excerpts[key] = unit[field]
        catalog.update(
            {
                key: dict(name=key, characters=len(value))
                for key, value in excerpts.items()
            }
        )

        def lookup(table, offset, limit):
            if (
                table not in catalog
                or type(offset) is not int
                or offset < 0
                or type(limit) is not int
                or not 1 <= limit <= 12
            ):
                raise ValueError("请求的表、偏移或记录数无效")
            if table in excerpts:
                end = offset + limit * 512
                return dict(
                    text=excerpts[table][offset:end],
                    next=end if end < len(excerpts[table]) else None,
                )
            return inspect_file(elf, table, offset, limit)

        model_profile = {
            k: profile[k]
            for k in ("name", "compiler", "cflags", "language")
            if k in profile
        }
        context = dict(
            contract=dynamic_contract(elf),
            toolchain=model_profile,
            tables=catalog,
            previous=previous,
            feedback=feedback,
        )
        groups = []
        group = []
        size = 0
        for unit in units:
            unit = dict(unit)
            for field in ("asm", "code"):
                key = unit["address"] + "-" + field
                if key in excerpts:
                    unit[field] = excerpts[key][:8000]
                    unit[field + "Table"] = key
            cost = len(unit["asm"]) + len(unit["code"])
            if group and size + cost > 48000:
                groups.append(group)
                group, size = [], 0
            group.append(unit)
            size += cost
        if group:
            groups.append(group)
        parts, calls = [], []
        for group in groups:
            proposal, call = model_agent.generate(
                dict(context, functions=group), lookup
            )
            parts.append(safe_source(proposal))
            calls.append(call)
        return "\n".join(parts), dict(
            calls[0],
            batches=len(calls),
            evidenceQueries=[q for c in calls for q in c.get("evidenceQueries", [])],
        )

    def source(self, s):
        work = self.folder(s)
        if s.get("recipe"):
            return self.cpp_source(s)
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
        model_call = None
        opt = s.get("opt", "-O2")
        language = s.get("language", s.get("profile", {}).get("language", "c"))
        frame_pointer = s.get("framePointer", False)
        plan = s.get("diagnosis", {})
        unresolved = []
        if s.get("profile", toolchains.HOST)["kind"] == "host" and plan.get(
            "action"
        ) in ("isolate-functions", "check-cxx-declarations"):
            _, unresolved, _ = self.compilable_units(
                units,
                out,
                "c++" if plan["action"] == "check-cxx-declarations" else language,
            )
            write_json(out / "unresolved.json", unresolved)
        requested = units
        span = None
        if plan.get("action") == "check-cxx-declarations":
            language = "c++"
        if plan.get("action") == "repair-function":
            prior = self.attempt(s) / "candidate.c"
            span = diagnostics.function_span(execute, prior, language, plan["name"])
            requested = [u for u in units if u["name"] == plan["name"]]
            if not span or not requested:
                # The diagnostic AST may be unavailable with a target-specific sysroot.
                # Retain the entire translation unit and use the original compiler to validate it.
                span, requested = None, units
            baseline = previous
        if plan.get("action") == "resolve-imports":
            baseline = previous
            agent = "链接诊断 · 按 DT_NEEDED 重链"
            note = "保留源码，按原顺序链接已定位的目标依赖。"
        elif os.environ.get("SO2SRC_SOURCE_MODE") == "evidence":
            if any(not u["code"] for u in requested):
                return (
                    dict(
                        status="blocked", halt=True, reason="离线模式需要完整反编译源码"
                    ),
                    plan,
                )
            if previous:
                return (
                    dict(status="partial", halt=True, reason="已用尽离线源码证据"),
                    plan,
                )
            baseline = "\n".join(
                ('__attribute__((visibility("hidden"))) ' if u.get("hidden") else "")
                + u["code"]
                for u in requested
            )
        else:
            try:
                generated, model_call = self.generate_source(
                    work,
                    requested,
                    previous.encode()[slice(*span)].decode() if span else previous,
                    s.get("feedback", ""),
                    s.get("profile", {}),
                )
            except model_agent.CodexUnavailable as exc:
                return dict(
                    status="partial" if s.get("best") else "blocked",
                    halt=True,
                    reason=str(exc),
                ), dict(agent="OpenAI Codex", error=str(exc))
            try:
                proposal = safe_source(generated)
                if language == "c" and any(
                    not re.search(r"\b" + re.escape(u["name"]) + r"\s*\(", proposal)
                    for u in requested
                ):
                    raise ValueError("Codex 候选缺少已选函数")
                if span:
                    raw = previous.encode()
                    baseline = (
                        raw[: span[0]] + proposal.encode() + raw[span[1] :]
                    ).decode()
                else:
                    baseline = proposal
                model_call["accepted"] = True
                agent = "OpenAI Codex · " + model_call["model"] + " · ChatGPT"
            except ValueError as exc:
                model_call["accepted"] = False
                note = "Codex 候选未通过源码检查，使用反编译证据。" + str(exc)
                if not all(u["code"] for u in requested):
                    return dict(status="partial", halt=True, reason=note), dict(
                        modelCall=model_call
                    )
        names = [u["name"] for u in units]
        if previous and (span or plan.get("action") == "resolve-imports"):
            names = read_json(self.attempt(s) / "units.json")
        if span and previous == baseline and requested[0]["code"]:
            native = safe_source(requested[0]["code"])
            raw = previous.encode()
            baseline = (raw[: span[0]] + native.encode() + raw[span[1] :]).decode()
            agent = "函数诊断 · 比较反编译定义"
        if (
            turn > 1
            and previous.strip() == baseline.strip()
            and language == s.get("language", "c")
            and plan.get("action") != "resolve-imports"
        ):
            return (
                dict(status="partial", halt=True, reason="相同源码及配置已测试"),
                plan,
            )
        write_json(out / "units.json", names)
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
            diagnosis={},
            language=language,
            framePointer=frame_pointer,
            status="running",
            reason="候选源码已保存",
        )
        return changes, dict(
            agent=agent,
            modelCall=model_call,
            profile=opt,
            oldProfile=s.get("opt"),
            feedback=s.get("feedback", "首次根据反编译和反汇编证据生成"),
            note=note,
            diff=diff,
            plan=plan,
            unresolved=unresolved,
            language=language,
            omitted=[],
            sha256=digest(out / "candidate.c"),
            functions=[u["name"] for u in units],
        )

    def cpp_source(self, s):
        work = self.folder(s)
        turn = s.get("turn", 0) + 1
        out = self.attempt(s, turn)
        out.mkdir(exist_ok=True)
        prior = self.attempt(s) if turn > 1 else None
        stats = flash.recover(work / "original.so", out)
        note = flash.configure(out, work / "original.so", prior)
        index = read_json(work / "index.json")
        names = [u["name"] for u in index["units"]]
        write_json(out / "units.json", names)
        chunks = []
        for filename in flash.FILES:
            prev = (
                (prior / filename).read_text()
                if prior and (prior / filename).exists()
                else ""
            )
            cur = (out / filename).read_text() if (out / filename).exists() else ""
            chunks.extend(
                difflib.unified_diff(
                    prev.splitlines(True),
                    cur.splitlines(True),
                    fromfile=f"r{turn-1}/{filename}",
                    tofile=f"r{turn}/{filename}",
                )
            )
        opt = (out / "profile.sh").read_text().strip()
        return dict(
            turn=turn, opt=opt, status="running", reason="C++ 整库候选已生成"
        ), dict(
            agent="本机 C++ 规则 Agent · FlashModulesAddressAgent",
            profile=opt,
            oldProfile=s.get("opt"),
            note=note,
            feedback=s.get("feedback", "DWARF 字段布局、构造调用、重定位和 ELF 符号"),
            diff="".join(chunks),
            functions=names,
            sha256=digest(out / "flash_modules_address_agent.cpp"),
            initializers=stats,
        )

    def build_cpp(self, out):
        sysroot = os.environ.get(
            "SO2SRC_SYSROOT", str(ROOT.parent / "935553.probe.files")
        )
        return [
            execute(
                ["/bin/sh", "build.sh"],
                out,
                timeout=180,
                env={"SO2SRC_SYSROOT": sysroot},
            )
        ]

    def library_dir(self, out=None):
        if out is not None and (out.parent / "dependencies").is_dir():
            return out.parent / "dependencies"
        root = Path(
            os.environ.get("SO2SRC_SYSROOT", ROOT.parent / "935553.probe.files")
        )
        return Path(os.environ.get("SO2SRC_LIBDIR", root / "usr/lib64")).resolve()

    def dependencies(self, s, needed):
        work = self.folder(s)
        folder = work / "dependencies"
        linked = []
        # Inputs imported via HTTP are stored under hashes. Preserve the ELF dependency name.
        with self.ws.library.lock:
            entries = {e["id"]: e["name"] for e in self.ws.library.entries}
            paths = dict(self.ws.library.paths)
        for name in needed:
            if not re.fullmatch(r"[\w.+-]+", name) or name in (".", ".."):
                raise ValueError("无效的动态库名称")
            # OCI and native compilers own their default sysroot. Only use an external
            # library from the workspace or a directory explicitly selected for this run.
            use_host_dir = s.get("profile", toolchains.HOST)[
                "kind"
            ] == "host" or os.environ.get("SO2SRC_LIBDIR")
            path = self.library_dir() / name if use_host_dir else None
            if path is None or not path.is_file():
                matches = {
                    p
                    for key, p in paths.items()
                    if key != s["lib"] and Path(entries.get(key, "")).name == name
                }
                if len(matches) > 1:
                    raise ValueError(
                        "工作区同名依赖不唯一，请用 SO2SRC_LIBDIR 指定 " + name
                    )
                if not matches:
                    continue
                path = matches.pop()
            folder.mkdir(exist_ok=True)
            if not (folder / name).exists():
                tmp = folder / (name + ".new")
                shutil.copyfile(path, tmp)
                tmp.replace(folder / name)
            linked.append(name)
        return linked

    def build_files(
        self,
        directory,
        soname,
        opt,
        language="c",
        frame_pointer=False,
        linked=(),
        profile=None,
        flags=None,
        libraries=None,
        needed=None,
    ):
        profile = profile or toolchains.HOST
        oci = profile["kind"] == "oci"
        flags = flags if flags is not None else [opt]
        libraries = libraries or self.library_dir(directory)
        system = profile["kind"] in ("oci", "native")
        compiler = (
            shlex.quote(profile.get("cc", "gcc")) if system else '"${CLANG:-clang}"'
        )
        linker = (
            shlex.quote(profile.get("ld", profile.get("cc", "gcc")))
            if system
            else '"${ZIG:-zig}" ld.lld'
        )
        driver = system and profile.get("linkDriver", "ld" not in profile)
        target = [] if system else ["--target=x86_64-unknown-linux-gnu", "-nostdlibinc"]
        ccflags = [
            *target,
            *(
                ["-fPIC"]
                if not profile.get("flagsKnown") and "-fPIC" not in flags
                else []
            ),
            *flags,
            *(["-fno-omit-frame-pointer"] if frame_pointer else []),
            "-x",
            language,
            "-c",
            "candidate.c",
            "-o",
            "candidate.o",
        ]
        if profile["kind"] == "native":
            ccflags += ["-MD", "-MF", "headers.d"]
        ld = ["-shared"]
        if not profile.get("allowUndefined"):
            ld.append("-Wl,--no-undefined" if driver else "--no-undefined")
        ld.extend(profile.get("ldflags", []))
        if profile["kind"] == "native":
            ld.append("-Wl,-t" if driver else "-t")
        if soname:
            ld += (
                ["-Xlinker", "-soname", "-Xlinker", soname]
                if driver
                else ["-soname", soname]
            )
        ld += ["candidate.o"]
        deps = list(needed if system and needed is not None else linked)
        if deps:
            ld += ["-Wl,--no-as-needed" if driver else "--no-as-needed"]
        args = [
            (
                '"${SO2SRC_LIBDIR:?}"/' + shlex.quote(n)
                if n in linked
                else shlex.quote("-l:" + n)
            )
            for n in deps
        ]
        script = (
            '#!/bin/sh\nset -eu\ncd "$(dirname "$0")"\n'
            + compiler
            + " "
            + shlex.join(ccflags)
            + "\n"
            + linker
            + " "
            + " ".join([shlex.join(ld), *args, "-o candidate.so"])
            + "\n"
        )
        write(directory / "build.sh", script)
        write_json(directory / "linked.json", list(linked))
        write_json(directory / "toolchain.json", dict(profile, selectedFlags=flags))
        if oci:
            return [package.container_build(profile, directory, libraries, linked)]
        env = dict(ZIG=str(ZIG), SO2SRC_LIBDIR=str(libraries))
        if profile["kind"] == "host":
            env["CLANG"] = toolchains.host_clang()
        log = execute(["/bin/sh", "-x", "build.sh"], directory, env=env)
        if profile["kind"] == "native" and not log["code"]:
            files = package.native_inputs(
                directory, profile, log["stdout"], language, libraries, linked
            )
            write_json(
                directory / "toolchain.json",
                dict(profile, selectedFlags=flags, nativeInputs=files),
            )
        return [log]

    def sweep_flags(self, out, profile, flags, logs, build):
        original = mappings(out.parent / "original.so")

        def score(candidate):
            mapping = mappings(candidate)
            if mapping == original:
                return True, sum(len(region[2]) for region in original.values())
            count = 0
            for address in original.keys() & mapping.keys():
                left = original[address][2]
                right = mapping[address][2]
                count += (
                    len(left)
                    if left == right
                    else sum(x == y for x, y in zip(left, right))
                )
            return False, count

        best = score(out / "candidate.so")
        trials = []
        if best[0]:
            return logs, trials
        variants = [v for v in toolchains.variants(profile) if v != flags]
        with TemporaryDirectory(dir=out) as temp:

            def trial(item):
                number, options = item
                folder = Path(temp) / str(number)
                folder.mkdir()
                shutil.copyfile(out / "candidate.c", folder / "candidate.c")
                log = build(folder, options)
                rank = (
                    score(folder / "candidate.so")
                    if log[-1]["code"] == 0
                    else (False, -1)
                )
                return folder, options, rank, log

            with ThreadPoolExecutor(max_workers=3) as pool:
                for i in range(0, len(variants), 3):
                    for folder, options, rank, log in pool.map(
                        trial, enumerate(variants[i : i + 3], i)
                    ):
                        trials.append(
                            dict(
                                flags=options,
                                matchedBytes=rank[1],
                                mappingsEqual=rank[0],
                            )
                        )
                        if rank > best:
                            best, logs = rank, log
                            for n in (
                                "build.sh",
                                "candidate.o",
                                "candidate.so",
                                "toolchain.json",
                            ):
                                shutil.copyfile(folder / n, out / n)
                    if best[0]:
                        break
        return logs, trials

    def compile(self, s):
        out = self.attempt(s)
        opt = s.get("opt", "-O2")
        profile = s.get("profile", toolchains.HOST)
        index = read_json(self.folder(s) / "index.json")
        trials = []
        if s.get("recipe"):
            logs = self.build_cpp(out)
        else:
            linked = self.dependencies(s, index["dependencies"])
            missing = [n for n in index["dependencies"] if n not in linked]
            if profile["kind"] == "host" and missing:
                message = "缺少目标动态依赖 · " + ", ".join(missing)
                return dict(
                    built=False, status="partial", halt=True, reason=message
                ), dict(ok=False, missingLibraries=missing)
            libraries = self.library_dir(out)

            def build(folder, flags):
                return self.build_files(
                    folder,
                    index["soname"],
                    opt,
                    s.get("language", "c"),
                    s.get("framePointer", False),
                    linked,
                    profile,
                    flags,
                    libraries,
                    index["dependencies"],
                )

            flags = list(profile.get("cflags", []))
            if not profile.get("flagsKnown") and not any(
                f.startswith("-O") for f in flags
            ):
                flags.append(opt)
            logs = build(out, flags)
            if logs[-1]["code"] == 0 and not profile.get("flagsKnown"):
                logs, trials = self.sweep_flags(out, profile, flags, logs, build)
        ok = logs[-1]["code"] == 0
        reason = "编译与链接成功" if ok else "构建失败"
        changes = dict(
            built=ok, reason=reason, feedback=logs[-1]["stderr"][-2000:] or reason
        )
        if not ok and not s.get("recipe"):
            index = read_json(self.folder(s) / "index.json")
            diagnosis = diagnostics.build_failure(
                logs,
                (out / "candidate.c").read_text(),
                s.get("language", "c"),
                index["dependencies"],
            )
            changes.update(
                diagnosis=diagnosis, feedback=json.dumps(diagnosis, ensure_ascii=False)
            )
            if diagnosis["action"] == "resolve-imports":
                needed = index["dependencies"]
                missing = [
                    n
                    for n in needed
                    if not re.fullmatch(r"[\w.+-]+", n)
                    or n in (".", "..")
                    or not (self.library_dir(out) / n).is_file()
                ]
                diagnosis["missingLibraries"] = missing
                if needed and not missing and not s.get("linked"):
                    changes["linked"] = needed
                else:
                    changes.update(
                        halt=True,
                        status="partial",
                        reason=diagnosis["error"] + " · " + ", ".join(missing),
                    )
            if diagnosis["action"] == "inspect-toolchain":
                changes.update(halt=True, status="partial", reason=diagnosis["error"])
        if not ok and s["turn"] >= LIMIT:
            changes["status"] = "partial"
        return changes, dict(
            commands=logs,
            diagnosis=changes.get("diagnosis"),
            ok=ok,
            optimization=opt,
            trials=trials,
            toolchain=(
                read_json(out / "toolchain.json") if not s.get("recipe") else None
            ),
            tools=(
                dict(Clang="Clang 10.0.0 · conda-forge Linux x86-64", LLD="LLD 10.0.0")
                if s.get("recipe")
                else (
                    {
                        "compiler": profile.get("compiler", profile.get("cc", "gcc")),
                        "linker": profile.get("ld", "driver"),
                    }
                    if profile["kind"] in ("native", "oci")
                    else tool_versions()
                )
            ),
        )

    def verify(self, s):
        out = self.attempt(s)
        work = self.folder(s)
        report = compare(
            work / "original.so", out / "candidate.so", out / "instructions.jsonl"
        )
        index = read_json(work / "index.json")
        extra = runtime_units(work / "original.so")
        report["units"] = compare_units(
            work / "original.so", out / "candidate.so", index["units"] + extra
        )
        original_abi = dynamic_contract(work / "original.so")
        candidate_abi = dynamic_contract(out / "candidate.so")
        report["abiEqual"] = original_abi == candidate_abi
        report["abiDifferences"] = {
            k: dict(original=original_abi[k], candidate=candidate_abi[k])
            for k in original_abi
            if original_abi[k] != candidate_abi[k]
        }
        report["sourceUnitsComplete"] = (
            set(read_json(out / "units.json")) == {u["name"] for u in index["units"]}
            and report["abiEqual"]
            and all(u["encodingEqual"] for u in report["units"])
        )
        report["ledgerTurn"] = s["turn"]
        report["dataChecks"] = load_data_checks(
            work / "original.so", out / "candidate.so"
        )
        match = (
            report["exact"]
            and report["sourceUnitsComplete"]
            and report["dataChecks"]["compatible"]
        )
        write_json(out / "verify.json", report)
        score = (
            (1000000 if match else 0)
            + report["matchedBytes"]
            + sum(u["originalBytes"] for u in report["units"] if u["encodingEqual"])
        )
        better = match or score > s.get("score", -1)
        reason = (
            "整库指令地址与编码一致"
            if match
            else f"原库 {report['originalInstructions']} 条中有 {report['unmatchedOriginal']} 条指令待匹配"
        )
        feedback = reason + " · " + json.dumps(report["ranges"][:3], ensure_ascii=False)
        changes = dict(
            status="matched" if match else "partial", reason=reason, feedback=feedback
        )
        if not match and not s.get("recipe"):
            selected = set(read_json(out / "units.json"))
            failed = next(
                (
                    u
                    for u in report["units"]
                    if not u["encodingEqual"] and u["name"] in selected
                ),
                None,
            )
            if failed:
                plan = dict(
                    action="repair-function",
                    name=failed["name"],
                    address=failed["address"],
                )
                with (out / "instructions.jsonl").open() as ledger:
                    start = int(failed["address"], 16)
                    stop = start + failed["originalBytes"]
                    plan["difference"] = next(
                        (
                            row
                            for row in map(json.loads, ledger)
                            if start <= int(row["address"], 16) < stop
                            and not row["equal"]
                        ),
                        {},
                    )
                changes.update(
                    diagnosis=plan, feedback=json.dumps(plan, ensure_ascii=False)
                )
            else:
                changes.update(
                    halt=True,
                    reason=(
                        "映射字节相同，指令边界待确认"
                        if report["executableMappingsEqual"]
                        and not report["boundariesConfirmed"]
                        else "剩余差异见 ABI、缺失声明及布局记录"
                    ),
                )
        if better:
            changes.update(best=s["turn"], score=score)
        return changes, report

    def package_inputs(self, s, out):
        kind = "flash" if s.get("recipe") else "generic"
        names = [
            n
            for n in (flash.FILES if kind == "flash" else ("candidate.c", "build.sh"))
            if (out / n).is_file()
        ]
        env = dict(os.environ, ZIG=str(ZIG))
        env.setdefault("SO2SRC_SYSROOT", str(ROOT.parent / "935553.probe.files"))
        versions = (
            dict(Clang="10.0.0", LLD="10.0.0", Blink="3747a3a")
            if kind == "flash"
            else {}
        )
        linked = (
            read_json(out / "linked.json") if (out / "linked.json").exists() else []
        )
        env["SO2SRC_LIBDIR"] = str(self.library_dir(out))
        profile = (
            read_json(out / "toolchain.json")
            if (out / "toolchain.json").exists()
            else {}
        )
        if profile.get("kind") == "native":
            kind, versions = "native", {
                "compiler": profile["compiler"],
                "linker": profile["ld"],
            }
        elif profile.get("kind") == "oci":
            kind, versions = "oci", {
                "image": profile["imageId"],
                "compiler": profile.get("cc", "gcc"),
            }
        else:
            versions = versions or dict(toolchains.host_versions(), Zig="0.14.1")
        spec = package.manifest(
            out, names, kind, versions, env, linked, profile=profile
        )
        write_json(out / "build-manifest.json", spec)
        return env

    def clean(self, s):
        work, out = self.folder(s), self.attempt(s)
        clean = work / "clean"
        if clean.exists():
            shutil.rmtree(clean)
        env = self.package_inputs(s, out)
        log = execute(
            [sys.executable, ROOT / "rebuild.py", "--source", out, "--out", clean],
            work,
            timeout=240,
            env={k: env[k] for k in ("ZIG", "SO2SRC_SYSROOT", "SO2SRC_LIBDIR")},
        )
        result = (
            compare(work / "original.so", clean / "candidate.so")
            if log["code"] == 0
            else {}
        )
        ok = result.get("exact", False) and digest(clean / "candidate.so") == digest(
            out / "candidate.so"
        )
        audit = {}
        if result:
            audit = independent_verify(
                work / "original.so",
                clean / "candidate.so",
                clean / "independent-instructions.jsonl",
            )
            write_json(clean / "independent.json", audit)
            ok = ok and audit["exact"]
        return dict(
            status="passed" if ok else "partial",
            reason=(
                "隔离源码复建通过"
                if ok
                else "隔离源码复建失败 · " + log["stderr"][-400:]
            ),
        ), dict(commands=[log], comparison=result, independent=audit, ok=ok)

    def publish(self, s):
        work = self.folder(s)
        work.mkdir(exist_ok=True)
        turn = s.get("best") or s.get("turn")
        state = s["status"] if s["status"] in {"blocked", "passed"} else "partial"
        if state == "passed" and not (work / "clean/independent.json").is_file():
            # A checkpoint created before independent replay may resume at publish.
            checked, _ = self.clean(dict(s, turn=turn))
            state = checked["status"]
            s = {**s, "reason": checked["reason"]}
        report = dict(
            status=state,
            reason=s["reason"],
            selectedAttempt=turn,
            job=s["job"],
            events=self.store.detail(s["job"])["events"][:-1],
        )
        if turn and (self.attempt(s, turn) / "verify.json").exists():
            report["comparison"] = read_json(self.attempt(s, turn) / "verify.json")
            if state == "partial" and not s["reason"].startswith(
                ("隔离源码复建失败", "映射字节相同")
            ):
                v = report["comparison"]
                report["reason"] = (
                    f"最佳第 {turn} 轮 · {v['instructions']} / {v['originalInstructions']} 条同址同编码，{v['unmatchedOriginal']} 条待匹配"
                )
        write_json(work / "report.json", report)
        files = ["report.json"]
        if turn and any(
            (self.attempt(s, turn) / name).exists()
            for name in ("candidate.c", "flash_modules_address_agent.cpp")
        ):
            path = self.attempt(s, turn)
            manifest_error = None
            if not (path / "build-manifest.json").exists():
                try:
                    self.package_inputs(s, path)
                except (OSError, KeyError, ValueError) as exc:
                    manifest_error = str(exc)
                    report["missingBuildDependency"] = manifest_error
                    write_json(work / "report.json", report)
            tmp = work / "project.zip.new"
            with ZipFile(tmp, "w", ZIP_DEFLATED) as z:
                for name in (
                    (*flash.FILES, "candidate.so")
                    if s.get("recipe")
                    else ("candidate.c", "build.sh", "candidate.so")
                ):
                    base = (
                        work / "clean"
                        if state == "passed" and name == "candidate.so"
                        else path
                    )
                    if (base / name).is_file():
                        z.write(base / name, name)
                if state == "passed":
                    for name in ("independent.json", "independent-instructions.jsonl"):
                        z.write(work / "clean" / name, name)
                if not manifest_error:
                    z.write(path / "build-manifest.json", "build-manifest.json")
                    z.write(ROOT / "rebuild.py", "rebuild.py")
                if s.get("recipe"):
                    for name in (
                        "README.md",
                        "install_toolchain.sh",
                        "host-dwarf.json",
                    ):
                        z.write(flash.TEMPLATE / name, name)
                for filename, base in (
                    ("types.json", work),
                    ("instructions.jsonl", self.attempt(s, turn)),
                ):
                    if (base / filename).exists():
                        z.write(base / filename, filename)
                z.write(work / "report.json", "report.json")
            tmp.replace(work / "project.zip")
            files.append("project.zip")
        return dict(status=state, reason=report["reason"]), dict(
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
