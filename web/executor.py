"""Local LangGraph reconstruction worker. Only the toolchain executes on the host."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from tempfile import TemporaryDirectory
from time import monotonic
import difflib
import fcntl
from hashlib import sha256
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
    compare_with_functions,
    digest,
    inspect,
    runtime_units,
    dynamic_contract,
    load_data_checks,
)
import leaf_probe
import obj_verify
import source_batches
import project_layout
from source_safety import check_expanded, safe_source
import diagnostics
import model_agent
import rebuild as package
from independent_verify import verify as independent_verify

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "elf-inspector"))
from native_fields import inspect_file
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
    score: list
    rejectedAttempts: dict
    functionRounds: dict
    layoutTrials: list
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


class Runner:
    recipe_name = "generic"
    limit = LIMIT
    source_files = ("candidate.c", "build.sh")
    package_extras = ()
    recipe_versions = {}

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
                        "recursion_limit": 16 + 4 * (self.limit + max(1, int(os.environ.get("SO2SRC_FUNCTION_ROUNDS", 8))) + 8),
                    }
                    snap = graph.get_state(config)
                    if not snap.values:
                        result = graph.invoke(
                            dict(
                                job=key,
                                lib=job["lib"],
                                recipe=self.recipe_name,
                                turn=0,
                                status="running",
                                best=0,
                                score=[],
                            ),
                            config,
                        )
                    elif snap.next and snap.values.get("recipe", "generic") != self.recipe_name:
                        raise ValueError("检查点属于其他还原配方，请从对应回归入口继续")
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
        profile = toolchains.select(info)
        if info["dependencies"]:
            linked = self.dependencies(dict(s, profile=profile), info["dependencies"])
            project_layout.dependency_types(info["translationUnits"], [work / "dependencies" / n for n in linked])
        write_json(work / "index.json", info)
        profile["allowUndefined"] = bool(dynamic_contract(original)["imports"])
        by_address = {a: tu for tu in info["translationUnits"] for a in tu["addresses"]}
        recovered = []
        notes = []
        kuna = KUNA.is_file()

        for u in info["units"]:
            owner = by_address[u["address"]]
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
                        name=u["name"], key=u.get("key", u["name"]),
                        address=hex(u["address"]),
                        asm=u["asm"],
                        code=safe_source(fn["code"], language=owner["language"]),
                        hidden=u.get("hidden", False), local=u.get("local", False),
                    )
                )
            except (KeyError, IndexError, TypeError, ValueError) as exc:
                notes.append(f"{u['name']}: {str(exc)[:200]}")
                if u["asm"]:
                    recovered.append(
                        dict(
                            name=u["name"], key=u.get("key", u["name"]),
                            address=hex(u["address"]),
                            asm=u["asm"],
                            code="",
                            hidden=u.get("hidden", False), local=u.get("local", False),
                        )
                    )
        write_json(work / "evidence.json", recovered)
        payload = dict(
            provider=toolchains.version([KUNA, "--version"]) if kuna else "Capstone",
            toolchain=profile,
            compilerEvidence={
                k: info[k]
                for k in ("commandLines", "versionRequirements", "endbrFunctions", "compilerHints", "cxxEvidence")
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

    def generate_source(self, work, units, previous, feedback, profile, interface=None):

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
        if "translationUnit" in profile:
            context["translationUnit"] = profile["translationUnit"]
        if interface is not None:
            context.update(interface=interface, phase="repair")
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
            if group and (size + cost > source_batches.MAX_CHARACTERS or len(group) >= source_batches.MAX_FUNCTIONS):
                groups.append(group)
                group, size = [], 0
            group.append(unit)
            size += cost
        if group:
            groups.append(group)
        needs_symbol_map = profile.get("translationUnit") and any(u["name"].startswith("_Z") for u in units)
        if len(groups) > 1 or (needs_symbol_map and interface is None):
            return source_batches.assemble(groups, context, lookup, model_agent.generate, safe_source)
        proposal, call = model_agent.generate(dict(context, functions=groups[0]), lookup)
        return safe_source(proposal, language=profile.get("language", "c")), dict(call, batches=1)

    def generate_project(self, work, units, previous, feedback, profile, plan):
        parts = project_layout.parts(previous, plan) if previous else [""] * len(plan)
        dependencies = "".join(text for tu in plan for text in tu.get("extraHeaders", {}).values())
        drafts, calls = [], []
        index = {int(u["address"], 16): u for u in units}
        for tu, prior in zip(plan, parts, strict=True):
            own = [index[a] for a in tu["addresses"] if a in index]
            context = dict(file=tu["source"], typeDeclarations=tu["headerText"] + dependencies,
                           otherFunctions=[dict(name=u["name"], signature=u["code"].partition("{")[0][:300])
                                           for u in units if int(u["address"], 16) not in tu["addresses"]])
            body, call = self.generate_source(work, own, prior, feedback,
                                              dict(profile, language=tu["language"], translationUnit=context))
            if project_layout.SEPARATOR in body:
                raise ValueError("候选含有保留的单元分隔符")
            if tu["language"] == "c" and any(not re.search(r"\b"+re.escape(u["name"])+r"\s*\(", body) for u in own):
                raise ValueError("候选缺少编译单元中的函数 " + tu["source"])
            drafts.append(body.strip() + "\n")
            calls.append(dict(call, file=tu["source"]))
        return project_layout.SEPARATOR.join(drafts), dict(calls[0], translationUnits=calls,
                                                            batches=sum(c["batches"] for c in calls))

    def source(self, s):
        if s.get("diagnosis", {}).get("action") in ("repair-functions", "repair-layout"):
            from function_repair import repair_round
            return repair_round(self, s)
        work = self.folder(s)
        units = read_json(work / "evidence.json")
        turn = s.get("turn", 0) + 1
        out = self.attempt(s, turn)
        out.mkdir(exist_ok=True)
        previous = (
            project_layout.draft(self.attempt(s)).decode() if s.get("turn") else ""
        )
        layout = read_json(work / "index.json").get("translationUnits", [])
        def validate(text):
            if len(layout) <= 1:
                return safe_source(text, language=language)
            return project_layout.SEPARATOR.join(
                safe_source(part, language=tu["language"]) for part, tu in
                zip(project_layout.parts(text, layout), layout, strict=True))
        by_address = {int(u["address"], 16): u for u in units}
        groups = [[by_address[a] for a in tu["addresses"] if a in by_address] for tu in layout] or [units]
        def evidence_draft(visibility):
            return project_layout.SEPARATOR.join("\n".join(
                ("static " if visibility and u.get("local") and not u["code"].lstrip().startswith("static ") else
                 '__attribute__((visibility("hidden"))) ' if visibility and u.get("hidden") else "") + u["code"]
                for u in group) for group in groups)
        baseline = evidence_draft(False)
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
        source_map = None
        interface = None
        if plan.get("action") == "check-cxx-declarations":
            language = "c++"
        if plan.get("action") == "repair-function":
            prior = self.attempt(s) / "candidate.c"
            map_path = prior.with_name("source-map.json")
            if map_path.is_file():
                saved = read_json(map_path)
                if saved["sha256"] == sha256(previous.encode()).hexdigest():
                    source_map = saved
                    span = saved["functions"].get(plan["name"])
                    interface = previous.encode()[:saved["sharedBytes"]].decode()
            if not span and prior.is_file():
                span = diagnostics.function_span(execute, prior, language, plan["name"],
                                                 s.get("profile"))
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
            baseline = evidence_draft(True)
        else:
            try:
                if layout and not span and (len(layout) > 1 or layout[0]["headerText"] != "#pragma once\n"):
                    generated, model_call = self.generate_project(work, requested, previous, s.get("feedback", ""),
                                                                  s.get("profile", {}), layout)
                else:
                    generated, model_call = self.generate_source(
                        work, requested, previous.encode()[slice(*span)].decode() if span else previous,
                        s.get("feedback", ""), dict(s.get("profile", {}), language=language), interface)
            except model_agent.CodexUnavailable as exc:
                return dict(
                    status="partial" if s.get("best") else "blocked",
                    halt=True,
                    reason=str(exc),
                ), dict(agent="OpenAI Codex", error=str(exc))
            try:
                proposal = safe_source(generated, language=language) if span else validate(generated)
                if span and interface is not None:
                    shared = source_batches.shared_declarations(interface, language, ())
                    proposal = source_batches.definition(proposal, plan["name"], language, shared)
                elif not span:
                    source_map = model_call.pop("sourceMap", None) if len(layout) <= 1 else None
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
        names = [u.get("key", u["name"]) for u in units]
        if previous and (span or plan.get("action") == "resolve-imports"):
            names = read_json(self.attempt(s) / "units.json")
        if span and not source_map and previous == baseline and requested[0]["code"]:
            native = safe_source(requested[0]["code"], language=language)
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
        source = validate(baseline)
        project_layout.materialize(out, source, layout)
        if len(layout) > 1 and model_call and model_call.get("accepted") and not span:
            from function_repair import source_map as index_definitions
            source_map = index_definitions(out, read_json(work / "index.json")["units"], language)
            offset = 0
            parts = project_layout.parts(source, layout)
            for tu, call, part in zip(layout, model_call["translationUnits"], parts, strict=True):
                local = call.get("sourceMap", {})
                for addr in tu["addresses"]:
                    u = by_address[addr]
                    key = u.get("key", u["name"])
                    if u["name"] in local.get("functions", {}):
                        lo, hi = local["functions"][u["name"]]
                        source_map["functions"][key] = [offset+lo, offset+hi]
                        source_map["interfaces"][key] = [offset, offset+local["sharedBytes"]]
                offset += len(part.encode()) + len(project_layout.SEPARATOR.encode())
        fingerprint = sha256(source.encode()).hexdigest()
        if source_map and (not span or model_call and model_call.get("accepted")):
            if span:
                delta = len(source.encode()) - len(previous.encode())
                for bounds in source_map["functions"].values():
                    if bounds[0] >= span[1]:
                        bounds[0] += delta
                        bounds[1] += delta
                source_map["functions"][plan["name"]][1] = span[1] + delta
            source_map["sha256"] = fingerprint
            write_json(out / "source-map.json", source_map)
        if layout:
            before = project_layout.parts(previous, layout) if previous else [""] * len(layout)
            after = project_layout.parts(source, layout)
            changesets = zip((u["source"] for u in layout), before, after, strict=True)
        else:
            changesets = [("candidate.c", previous, source)]
        diff = "".join(line for name, old, new in changesets for line in difflib.unified_diff(
            old.splitlines(True), new.splitlines(True), fromfile=f"r{turn-1}/{name}", tofile=f"r{turn}/{name}"))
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
            sha256=fingerprint,
            functions=[u["name"] for u in units],
        )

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
            path = self.library_dir() / name
            if not (os.environ.get("SO2SRC_LIBDIR") and path.is_file()):
                matches = {
                    p for key, p in paths.items()
                    if key != s["lib"] and Path(entries.get(key, "")).name == name
                }
                if len(matches) > 1:
                    raise ValueError("工作区同名依赖不唯一，请用 SO2SRC_LIBDIR 指定 " + name)
                if matches:
                    path = matches.pop()
                elif s.get("profile", toolchains.HOST)["kind"] != "host" or not path.is_file():
                    continue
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
        *, stage="full", project=(),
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
        ]
        units = project or [dict(source="candidate.c", object="candidate.o", language=language, flags=[])]
        if project:
            if not (directory / "project.json").exists():
                project_layout.materialize(directory, project_layout.draft(directory).decode(), project)
            write(directory / "CMakeLists.txt", project_layout.cmake(project))
        compile_lines, preprocess_lines = [], []
        for tu in units:
            obj, src = tu["object"], tu["source"]
            local_flags = tu["flags"] if not profile.get("flagsKnown") else []
            args = [*ccflags, *local_flags, *(["-Iinclude"] if project else []), "-x", tu["language"]]
            command = [*args, "-c", src, "-o", obj]
            if profile["kind"] == "native":
                command.extend(["-MD", "-MF", str(Path(obj).with_suffix(".d")) if project else "headers.d"])
            compile_lines.append(compiler + " " + shlex.join(command))
            preprocess_lines.append(compiler + " " + shlex.join([*args, "-E", src, "-o", str(Path(obj).with_suffix(".i"))]))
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
        ld.extend(tu["object"] for tu in units)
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
        preamble = ('#!/bin/sh\nset -eu\ncd "$(dirname "$0")"\n'
                    'unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH\n')
        compile_line = "\n".join(compile_lines) + "\n"
        link_line = linker + " " + " ".join([shlex.join(ld), *args, "-o candidate.so"]) + "\n"
        script_body = compile_line + link_line
        if project:
            actions = [f'  {tu["object"]}) {line} ;;' for tu, line in zip(units, compile_lines, strict=True)]
            script_body = "\n".join(['case "${1:-all}" in', *actions, '  link) ' + link_line.rstrip() + ' ;;',
                                     '  all)', compile_line + link_line + '    ;;', '  *) exit 2 ;;', 'esac', ''])
        write(directory / "build.sh", preamble + script_body)
        script = "build.sh"
        if stage in ("object", "link"):
            script = "probe.sh"
        write_json(directory / "linked.json", list(linked))
        write_json(directory / "toolchain.json", dict(profile, selectedFlags=flags))
        env = dict(ZIG=str(ZIG), SO2SRC_LIBDIR=str(libraries))
        if profile["kind"] == "host":
            env["CLANG"] = toolchains.host_clang()

        def run_script(name, phase):
            if oci:
                return package.container_build(profile, directory, libraries, linked, stage=phase)
            return execute(["/bin/sh", "-x", name], directory, env=env)

        if stage != "link":
            try:
                preprocess = False
                for tu in units:
                    headers = [Path(tu["header"]).name] if project else []
                    source = safe_source((directory / tu["source"]).read_text(), language=tu["language"],
                                         controlled_headers=headers)
                    preprocess |= "#" in source
                if preprocess:
                    write(directory / "probe.sh", preamble + "\n".join(preprocess_lines) + "\n")
                    log = run_script("probe.sh", "preprocess")
                    if log["code"]:
                        return [log]
                    for tu in units:
                        owned = {tu["source"]}
                        if project:
                            owned.add(tu["header"])
                            owned.update(name for group in project for name in group.get("extraHeaders", ()))
                        check_expanded(directory / Path(tu["object"]).with_suffix(".i"), tu["language"], owned)
            except ValueError as exc:
                return [dict(command="source_safety", code=1, stdout="", stderr=str(exc))]
        if stage in ("object", "link"):
            write(directory / script, preamble + (compile_line if stage == "object" else link_line))
        log = run_script(script, stage)
        if stage != "object" and profile["kind"] == "native" and not log["code"]:
            files = package.native_inputs(
                directory, profile, log["stdout"], language, libraries, linked
            )
            write_json(
                directory / "toolchain.json",
                dict(profile, selectedFlags=flags, nativeInputs=files),
            )
        return [log]

    def sweep_flags(self, out, profile, flags, build, units, project=()):
        from function_repair import rank as snapshot_rank
        original = out.parent / "original.so"
        leaves = leaf_probe.representatives(units)
        selected = {u.get("key", u["name"]) for u in leaves}
        full_source = project_layout.draft(out)
        if len(project) > 1:
            micro_source = full_source
        else:
            micro_source = leaf_probe.translation_unit(full_source, selected, profile.get("language", "c"))
        candidates = list(toolchains.variants(profile))
        # If a strong signal is only visible in a caller outside the leaf set,
        # the observed option remains first among otherwise equal leaf scores.
        if any(profile.get("compilerHints", {}).values()):
            candidates = [*candidates[:1], flags, *candidates[1:]]
        else:
            candidates.insert(0, flags)
        variants = list(dict.fromkeys(tuple(v) for v in candidates))
        trials = []
        with TemporaryDirectory(dir=out) as temp:
            def probe(item):
                number, options = item
                folder = Path(temp) / str(number)
                folder.mkdir()
                start = monotonic()
                project_layout.materialize(folder, micro_source.decode(), project)
                logs = build(folder, list(options), stage="object")
                narrowed = micro_source != full_source
                if narrowed and logs[-1]["code"]:
                    # An omitted body can be required by a compiler attribute or macro.
                    project_layout.materialize(folder, full_source.decode(), project)
                    logs = build(folder, list(options), stage="object")
                    narrowed = False
                record = dict(flags=list(options), stage="object", reducedSource=narrowed,
                              functions=[u["name"] for u in leaves])
                if logs[-1]["code"]:
                    record["error"] = logs[-1]["stderr"][-1500:]
                else:
                    bodies = obj_verify.probe(original, folder / "candidate.o", units, selected)
                    record["objectScore"] = leaf_probe.score(bodies, leaves)
                record["objectSeconds"] = round(monotonic() - start, 4)
                return folder, record, logs

            with ThreadPoolExecutor(max_workers=3) as pool:
                measured = list(pool.map(probe, enumerate(variants)))
            trials.extend(record for _, record, _ in measured)
            best = None
            failure = measured[0]
            for folder, record in leaf_probe.finalists(measured):
                record["stage"] = "link"
                start = monotonic()
                if record["reducedSource"]:
                    project_layout.materialize(folder, full_source.decode(), project)
                    logs = build(folder, record["flags"], stage="full")
                else:
                    logs = build(folder, record["flags"], stage="link")
                record["linkSeconds"] = round(monotonic() - start, 4)
                if logs[-1]["code"]:
                    record["error"] = logs[-1]["stderr"][-1500:]
                    failure = folder, record, logs
                else:
                    comparison = compare_with_functions(original, folder / "candidate.so", units,
                                                        object_path=folder / "candidate.o")
                    score = snapshot_rank(comparison, comparison["exact"])
                    record.update(linkScore=score, matchedBytes=comparison["matchedBytes"])
                    if best is None or score > best[0]:
                        best = score, folder, logs
            if best:
                _, folder, logs = best
            else:
                folder, _, logs = failure
            generated = ["build.sh", "linked.json", "toolchain.json", "candidate.o", "candidate.so", "headers.d"]
            if project:
                generated.extend(["project.json", "CMakeLists.txt"])
                project_layout.materialize(out, full_source.decode(), project)
                generated.extend(tu["object"] for tu in project)
            for name in generated:
                if (folder / name).is_file():
                    (out / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(folder / name, out / name)
        return logs, trials

    def compile_attempt(self, s, out, index, opt, linked):
        profile = s.get("profile", toolchains.HOST)
        trials = []
        libraries = self.library_dir(out)

        def build(folder, flags, *, stage="full"):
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
                stage=stage, project=index.get("translationUnits", []),
            )

        flags = list(profile.get("cflags", []))
        if not profile.get("flagsKnown") and not any(
            f.startswith("-O") for f in flags
        ):
            flags.append(opt)
        pinned = out / "repair-build.json"
        if pinned.exists():
            configuration = read_json(pinned)
            profile = dict(profile, ldflags=configuration["ldflags"])
            flags = configuration["flags"]
        if not profile.get("flagsKnown") and not pinned.exists():
            return self.sweep_flags(out, dict(profile, language=s.get("language", profile.get("language", "c"))),
                                    flags, build, index["units"], index.get("translationUnits", []))
        return build(out, flags), trials

    def compile(self, s):
        out = self.attempt(s)
        opt = s.get("opt", "-O2")
        profile = s.get("profile", toolchains.HOST)
        index = read_json(self.folder(s) / "index.json")
        linked = self.dependencies(s, index["dependencies"]) if self.recipe_name == "generic" else []
        missing = [n for n in index["dependencies"] if n not in linked]
        if self.recipe_name == "generic" and profile["kind"] == "host" and missing:
            message = "缺少目标动态依赖 · " + ", ".join(missing)
            return dict(
                built=False, status="partial", halt=True, reason=message
            ), dict(ok=False, missingLibraries=missing)
        logs, trials = self.compile_attempt(s, out, index, opt, linked)
        ok = logs[-1]["code"] == 0
        reason = "编译与链接成功" if ok else "构建失败"
        changes = dict(
            built=ok, reason=reason, feedback=logs[-1]["stderr"][-2000:] or reason
        )
        if not ok and self.recipe_name == "generic":
            if (out / "repair-build.json").is_file():
                # Trials used this exact source and configuration. A failed
                # rebuild must not trigger a whole-TU rewrite of frozen bodies.
                changes.update(status="partial", halt=True, reason="已试编的修复快照复编失败")
                return changes, dict(ok=False, commands=logs, trials=trials)
            index = read_json(self.folder(s) / "index.json")
            diagnosis = diagnostics.build_failure(
                logs,
                project_layout.draft(out).decode(),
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
                read_json(out / "toolchain.json") if self.recipe_name == "generic" else None
            ),
            tools=(
                self.recipe_versions
                if self.recipe_name != "generic"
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
        index = read_json(work / "index.json")
        report = compare_with_functions(
            work / "original.so", out / "candidate.so", index["units"], out / "instructions.jsonl",
            out / "candidate.o" if self.recipe_name == "generic" else None,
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
            set(read_json(out / "units.json")) == {u.get("key", u["name"]) for u in index["units"]}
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
        from function_repair import FUNCTION_ROUNDS, rank, store_verdict
        if self.recipe_name == "generic":
            store_verdict(out, index["units"], s.get("language", "c"), report)
        if report["executableMappingsEqual"] and not report["boundariesConfirmed"]:
            report["boundaryAudit"] = independent_verify(
                work / "original.so", out / "candidate.so", out / "independent-instructions.jsonl"
            )
        score = rank(report, match)
        report["score"] = score
        write_json(out / "verify.json", report)
        previous_score = s.get("score", [])
        if not isinstance(previous_score, list):
            previous_score = []
            if s.get("best"):
                best_path = self.attempt(s, s["best"]) / "verify.json"
                if best_path.is_file():
                    historical = read_json(best_path)
                    if "functionSummary" in historical:
                        previous_score = rank(historical, historical["exact"] and historical["sourceUnitsComplete"]
                                              and historical["dataChecks"]["compatible"])
        better = score > previous_score or (score == previous_score and report["executableMappingsEqual"])
        reason = (
            "整库指令地址与编码一致"
            if match
            else f"原库 {report['originalInstructions']} 条中有 {report['unmatchedOriginal']} 条指令待匹配"
        )
        feedback = reason + " · " + json.dumps(report["ranges"][:3], ensure_ascii=False)
        changes = dict(
            status="matched" if match else "partial", reason=reason, feedback=feedback
        )
        if not match and self.recipe_name == "generic":
            selected = set(read_json(out / "units.json"))
            source_rows = [u for u in report["units"][:len(index["units"])] if u["key"] in selected]
            active = [u for u in source_rows if not u.get("object_exact")
                      and ("object" in u or u["classification"] in
                           ("body-difference", "reference-unresolved", "unpaired"))]
            names = [u["key"] for u in active if s.get("functionRounds", {}).get(u["key"], 0) < FUNCTION_ROUNDS]
            if "boundaryAudit" in report and not report["boundaryAudit"]["exact"]:
                audit = report["boundaryAudit"]
                changes.update(halt=True, reason=(
                    f"映射字节相同，独立验证器的指令边界待确认 · "
                    f"{audit['matchedBytes']} / {audit['originalBytes']} 字节"
                ))
            elif names:
                changes.update(diagnosis=dict(action="repair-functions", names=names))
            elif not active:
                changes.update(diagnosis=dict(action="repair-layout"))
            else:
                changes.update(halt=True, reason="待修函数已用尽其局部预算")
        if better:
            changes.update(best=s["turn"], score=score)
        return changes, report

    def export_files(self, out):
        plan = package.project_units(out) if self.recipe_name == "generic" else []
        if plan:
            return ["build.sh", "CMakeLists.txt", "project.json", *project_layout.inputs(plan)]
        return self.source_files

    def package_inputs(self, s, out):
        kind = self.recipe_name
        names = [
            n
            for n in self.export_files(out)
            if (out / n).is_file()
        ]
        env = dict(os.environ, ZIG=str(ZIG))
        env.setdefault("SO2SRC_SYSROOT", str(ROOT.parent / "935553.probe.files"))
        versions = self.recipe_versions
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
            for name in self.export_files(self.attempt(s, turn)) if name.endswith((".c", ".cpp"))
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
                for name in (*self.export_files(path), "candidate.so"):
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
                for extra in self.package_extras:
                    z.write(extra, extra.name)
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
