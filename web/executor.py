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
import batch_dependencies
import blink_toolchain
import init_evidence
import layout_align
import provider_types

from elf_verify import (
    compare,
    compare_with_functions,
    digest,
    inspect,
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


def compact_comparison(row, table):
    summary = {k: v for k, v in row.items() if k not in ("assembly", "evidence", "object")}
    obj = row.get("object", {})
    summary["object"] = {k: v for k, v in obj.items() if k != "assembly"}
    summary["fullComparisonTable"] = table
    summary["assemblyColumns"] = ["offset", "original", "candidate"]
    summary["instructionColumns"] = ["encoding", "instruction", "stackDelta"]

    def fields(ins):
        return [ins.get(k) for k in summary["instructionColumns"]] if ins else None

    summary["assembly"] = [
        [pair["offset"], fields(pair.get("original")), fields(pair.get("candidate"))]
        for pair in obj.get("assembly") or row.get("assembly", [])
    ]
    return summary


class Runner:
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

    def relink_batches(self):
        # Worker threads share the process lock. A batch is eligible only after its
        # initial jobs finish; dependency receipts make repeat calls crash-recoverable.
        with self.relink_lock:
            jobs = self.store.summaries()
            active = {j["batch"] for j in jobs if j["state"] in ("queued", "running")}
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
                             language=profile.get("language", "c"))
                try:
                    index = read_json(work/"index.json")
                    linked = self.dependencies(state, index["dependencies"])
                    out.mkdir()
                    for n in [*self.export_files(prior), "units.json"]:
                        (out/n).parent.mkdir(exist_ok=True, parents=True)
                        shutil.copyfile(prior/n, out/n)
                    logs = self.build_files(out,index["soname"],"-O2",state["language"],linked=linked,
                        flags=profile["selectedFlags"],profile=profile,libraries=self.library_dir(out),
                        needed=index["dependencies"], project=index["translationUnits"])
                    if logs[-1]["code"]:
                        raise ValueError(logs[-1]["stderr"][-400:])
                    checked, _ = self.verify(state)
                    if checked["status"] != "matched":
                        raise ValueError(checked["reason"])
                    checked, details = self.clean(state)
                    self.store.event(job["id"], "dependency-relink", turn, checked["reason"], details)
                    changes, _ = self.publish(dict(state, **checked))
                    self.store.finish(job["id"], changes["status"], changes["reason"])
                except (ValueError, KeyError, OSError) as error:
                    reason = "批内重链失败 · " + str(error)
                    published.update(relinkAttempt=hashes, status="partial", reason=reason)
                    write_json(report, published)
                    self.store.finish(job["id"], "partial", reason)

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
        ledger = init_evidence.collect(original, info["units"])
        for tu in info["translationUnits"]:
            for address in tu["addresses"]:
                function = ledger["initializers"].get(hex(address))
                if not function:
                    continue
                for run in init_evidence.factory_runs(function):
                    header = f"init_{address:x}_{run[0]['start']}.hpp"
                    api_name, api, definitions = init_evidence.factory_headers(run)
                    extra = tu.setdefault("extraHeaders", {})
                    extra["include/"+header] = definitions
                    if "include/"+api_name not in extra:
                        extra["include/"+api_name] = api
                        tu["headerText"] = tu["headerText"].replace("#pragma once\n",
                            f'#pragma once\n#include "{api_name}"\n',1)
                    function.setdefault("sourceIncludes", []).append(dict(header=header, rows=[run[0]["start"],run[-1]["end"]],
                            first=function["events"][run[0]["start"]]["pc"], last=function["events"][run[-1]["end"]-1]["pc"],
                            count=len(run), function=run[0]["function"]))
        write_json(work / "init-evidence.json", ledger)
        profile = toolchains.select(info)
        if info["dependencies"]:
            linked = self.dependencies(dict(s, profile=profile), info["dependencies"])
            origins = self.store.providers(s["job"])
            debug_inputs = [self.ws.library.paths[origins[n]["lib"]] if n in origins else work/"dependencies"/n
                            for n in linked]
            project_layout.dependency_types(info["translationUnits"], debug_inputs, original)
        roots = [self.library_dir(), self.ws.library.paths[s["lib"]].parent,
                 *(Path(p) for p in getattr(self.ws, "debug_directories", ()))]
        external = provider_types.collect(original, roots)
        if external:
            write_json(work/"provider-types.json", external)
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
                        "aliases,ranges,line_mappings",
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
            clues = {}
            try:
                if log["code"]:
                    raise ValueError(log["stderr"] or f"工具退出 {log['code']}")
                fn = json.loads(log["stdout"])["functions"][0]
                clues = {k: fn[k] for k in ("types", "variables") if k in fn}
                if fn["address"] != u["address"] or fn.get("error"):
                    raise ValueError("反编译结果缺失或地址不符")
                recovered.append(
                    dict(
                        name=u["name"], key=u.get("key", u["name"]),
                        address=hex(u["address"]),
                        asm=u["asm"],
                        code=safe_source(fn["code"], language=owner["language"], **project_layout.source_policy(info["translationUnits"])),
                        **clues,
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
                            code="", **clues,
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

        index_file = work / "index.json"
        checked = partial(safe_source, **project_layout.source_policy(
            read_json(index_file).get("translationUnits", []) if index_file.exists() else []))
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
        if interface is not None and isinstance(feedback, dict):
            comparison = feedback.get("comparison")
            if comparison and len(json.dumps(comparison, ensure_ascii=False)) > 160000:
                # A linked ledger and an object ledger repeat most of the
                # same instructions. Keep every object row in a compact form
                # and make the complete diagnostics addressable via Atlas.
                key = "repair-comparison"
                excerpts[key] = json.dumps(comparison, ensure_ascii=False, separators=(",", ":"))
                feedback = dict(feedback, comparison=compact_comparison(comparison, key))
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
                or limit < 1
            ):
                raise ValueError("请求的表、偏移或记录数无效")
            limit = min(limit, 12)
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
        if (work / "init-evidence.json").exists():
            data = read_json(work / "init-evidence.json")
            if data["initializers"]:
                context["instructionTargets"] = {u["address"]: data.get("references",{}).get(u["address"],[])
                                                  for u in units if u["address"] not in data["initializers"]}
            starts = [u["address"] for u in units if u["address"] in data["initializers"]]
            if starts:
                includes = []
                for address in starts:
                    fn = data["initializers"][address]
                    for inc in reversed(fn.get("sourceIncludes", ())):
                        lo, hi = inc["rows"]
                        fn["events"][lo:hi] = []
                        includes.append(inc)
                context["initializationLedger"] = init_evidence.compact(data, starts)
                if includes:
                    context["staticDefinitionHeaders"] = includes
        if (work/"provider-types.json").is_file():
            context["providerTypeEvidence"] = read_json(work/"provider-types.json")
        if "translationUnit" in profile:
            context["translationUnit"] = profile["translationUnit"]
        if interface is not None:
            context.update(interface=interface, phase="repair")
        groups = []
        group = []
        size = 0
        def compiler_init(name):
            return name.startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init"))
        for unit in units:
            unit = dict(unit)
            for field in ("asm", "code"):
                key = unit["address"] + "-" + field
                if key in excerpts:
                    # Generated rows have an independent structured ledger. Other
                    # functions need their complete control flow to recover the body.
                    snippet = 8000 if compiler_init(unit["name"]) else 80000
                    unit[field] = excerpts[key][:snippet]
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
        compiler_generated = any(u["name"].startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init")) for u in units)
        if compiler_generated and context.get("staticDefinitionHeaders") and interface is None:
            initializers = [u for group in groups for u in group if compiler_init(u["name"])]
            bodies = [[u for u in group if not compiler_init(u["name"])] for group in groups]
            # C++ emits the startup symbol when compiling these non-local definitions.
            # Keep all calls, object writes and shared definitions in the interface.
            return source_batches.assemble([g for g in bodies if g], dict(context, globalInitializers=initializers),
                                           lookup, model_agent.generate, checked)
        if not compiler_generated and (len(groups) > 1 or (needs_symbol_map and interface is None)):
            return source_batches.assemble(groups, context, lookup, model_agent.generate, checked)
        request = dict(context, functions=[u for group in groups for u in group])
        for attempt in range(3):
            proposal, call = model_agent.generate(request, lookup)
            try:
                valid = checked(proposal, language=profile.get("language", "c"),
                                declarations=all(compiler_init(u["name"]) for u in units))
                return valid, dict(call, batches=1)
            except ValueError as exc:
                if attempt == 2:
                    raise
                request = dict(request, previous=proposal, validationError=str(exc))

    def generate_project(self, work, units, previous, feedback, profile, plan):
        parts = project_layout.parts(previous, plan) if previous else [""] * len(plan)
        dependencies = "".join(text for tu in plan for n,text in tu.get("extraHeaders", {}).items() if Path(n).name.startswith(("dep_", "so2src_factory_")))
        drafts, calls = [], []
        index = {int(u["address"], 16): u for u in units}
        for tu, prior in zip(plan, parts, strict=True):
            own = [index[a] for a in tu["addresses"] if a in index]
            context = dict(file=tu["source"], typeDeclarations=tu["headerText"] + dependencies,
                           otherFunctions=[dict(name=u["name"], signature=u["code"].partition("{")[0][:300],
                                                hidden=u.get("hidden", False), local=u.get("local", False))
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
        checked = partial(safe_source, **project_layout.source_policy(layout))
        def validate(text):
            if len(layout) <= 1:
                return checked(text, language=language, declarations=bool(layout and layout[0].get("initializersOnly")))
            return project_layout.SEPARATOR.join(
                checked(part, language=tu["language"], declarations=tu.get("initializersOnly", False)) for part, tu in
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
                proposal = checked(generated, language=language) if span else validate(generated)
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
            native = checked(requested[0]["code"], language=language)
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
        providers = self.store.providers(s["job"]) if s.get("job") else {}
        provenance = {}
        for name in needed:
            if not re.fullmatch(r"[\w.+-]+", name) or name in (".", ".."):
                raise ValueError("无效的动态库名称")
            if name in providers:
                provider = providers[name]
                folder.mkdir(exist_ok=True)
                clean = self.root / provider["id"] / "clean"
                rebuilt, verdict = clean/"candidate.so", clean/"independent.json"
                if provider["state"] not in ("running", "queued") and rebuilt.is_file() and verdict.is_file() and read_json(verdict)["exact"]:
                    staged = folder/(name + ".new")
                    shutil.copyfile(rebuilt, staged)
                    if digest(staged) != read_json(verdict)["rebuiltSha256"]:
                        staged.unlink()
                        raise ValueError("批内依赖与独立复验记录摘要不符 " + name)
                    staged.replace(folder/name)
                    origin = "rebuilt"
                else:
                    batch_dependencies.stub(paths[provider["lib"]], folder/name, name)
                    origin = "stub"
                provenance[name] = dict(origin=origin, provider=provider["id"], sha256=digest(folder/name))
                linked.append(name)
                continue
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
                elif s.get("profile", toolchains.HOST)["kind"] not in ("host", "blink") or not path.is_file():
                    provenance[name] = dict(origin="toolchain-sysroot")
                    continue
            folder.mkdir(exist_ok=True)
            if not (folder / name).exists():
                tmp = folder / (name + ".new")
                shutil.copyfile(path, tmp)
                tmp.replace(folder / name)
            provenance[name] = dict(origin="original" if path in paths.values() else "sysroot",
                                    sha256=digest(folder/name))
            linked.append(name)
        write_json(work/"dependency-provenance.json", provenance)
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
        *, stage="full", project=(), target_object=None,
    ):
        profile = profile or toolchains.HOST
        oci = profile["kind"] == "oci"
        flags = flags if flags is not None else [opt]
        libraries = libraries or self.library_dir(directory)
        historical = profile["kind"] == "blink"
        system = profile["kind"] in ("oci", "native", "sysroot", "blink")
        compiler = (
            shlex.quote(profile.get("cc", "gcc")) if system else '"${CLANG:-clang}"'
        )
        linker = (
            shlex.quote(profile.get("ld", profile.get("cc", "gcc")))
            if system
            else '"${ZIG:-zig}" ld.lld'
        )
        driver = system and profile.get("linkDriver", "ld" not in profile)
        if profile["kind"] == "sysroot":
            compiler += ' --sysroot="${SO2SRC_SYSROOT:?}"'
            linker += ' --sysroot="${SO2SRC_SYSROOT:?}"'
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
        layout = profile.get("layout", {})
        layout_align.materialize(directory, layout)
        auxiliary = layout_align.auxiliary_files(directory)
        if project:
            if not (directory / "project.json").exists():
                project_layout.materialize(directory, project_layout.draft(directory).decode(), project)
            write(directory / "CMakeLists.txt", project_layout.cmake(project, auxiliary))
        compile_lines, preprocess_lines = [], []
        for tu in units:
            obj, src = tu["object"], tu["source"]
            local_flags = tu["flags"] if not profile.get("flagsKnown") else []
            local_flags = [*local_flags, *layout.get("unitFlags", {}).get(obj, ())]
            if layout.get("pool"):
                local_flags += ["-include", "layout-pool.h"]
                if tu == units[0]:
                    local_flags += ["-DSO2SRC_DEFINE_LITERALS"]
            args = [*ccflags, *local_flags, *(["-Iinclude"] if project else []), "-x", tu["language"]]
            helper = layout_align.helper_name(obj,tu["language"]) if project and historical else None
            helper_line = ""
            effective = [*ccflags, *local_flags]
            if "-fplt" in local_flags:
                effective = [f for f in effective if f != "-fno-plt"]
            if historical:
                args = [*blink_toolchain.compile_flags(effective,tu["language"]),
                        *(["-Iinclude"] if project else []), "-x", tu["language"]]
                compiler = "guest_cc " + shlex.quote(tu["language"]) + " " + shlex.quote(profile["cc"])
                if helper in layout.get("helpers",{}):
                    safe_source((directory/helper).read_text(),language=tu["language"],**project_layout.source_policy(project))
                    mode = layout.get("helperMode",{}).get(helper,"-fno-plt")
                    helper_flags = [f for f in args if f not in ("-fno-plt","-fplt")]
                    if mode == "-fno-plt":
                        helper_flags.append(mode)
                    helper_line = compiler+" "+shlex.join([*helper_flags,"-emit-llvm-bc",helper,"-o",obj+".bc"])+"\n"
                    args.extend(["-mlink-builtin-bitcode",obj+".bc"])
            command = [*args, "-emit-obj" if historical else "-c", src, "-o", obj]
            if historical:
                command.extend(["-dependency-file", str(Path(obj).with_suffix(".d")), "-MT", obj, "-sys-header-deps"])
            if profile["kind"] in ("native", "sysroot"):
                command.extend(["-MD", "-MF", str(Path(obj).with_suffix(".d")) if project else "headers.d"])
            compile_lines.append(helper_line + compiler + " " + shlex.join(command))
            preprocess_lines.append(compiler + " " + shlex.join([*(args[:-2] if helper_line else args), "-E", src, "-o", str(Path(obj).with_suffix(".i"))]))
        ld = ["-shared"]
        if not profile.get("allowUndefined"):
            ld.append("-Wl,--no-undefined" if driver else "--no-undefined")
        ld.extend(profile.get("ldflags", []))
        if profile["kind"] in ("native", "sysroot"):
            ld.append("-Wl,-t" if driver else "-t")
        if soname:
            ld += (
                ["-Xlinker", "-soname", "-Xlinker", soname]
                if driver
                else ["-soname", soname]
            )
        ld.extend(layout.get("objects", [tu["object"] for tu in units]))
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
        if historical:
            preamble += blink_toolchain.shell(profile)
            crt = profile["crt"]
            start = ['"$tools"/'+shlex.quote(crt[n]) for n in blink_toolchain.start_objects(layout) if n in crt]
            end = ['"$tools"/'+shlex.quote(crt[n]) for n in ("crtendS.o","crtn.o") if n in crt]
            link_line = ("guest " + shlex.quote(profile["ld"]) + " --no-threads " +
                         " ".join([*start, shlex.join(ld), *args, *end, "-o - > candidate.so"]) + "\n")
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
        if profile["kind"] == "sysroot":
            env["SO2SRC_SYSROOT"] = profile["sysroot"]
        if historical:
            env.update(SO2SRC_BLINK_ROOT=profile["root"], SO2SRC_SYSROOT=profile["sysroot"])
        if profile["kind"] == "host":
            env["CLANG"] = toolchains.host_clang()

        active = [i for i, tu in enumerate(units) if target_object is None or tu["object"] == target_object]
        if target_object and (stage != "object" or len(active) != 1):
            raise ValueError("未知的局部试编目标")
        policy = project_layout.source_policy(project)

        def run_script(name, phase):
            if oci:
                return package.container_build(profile, directory, libraries, linked, stage=phase, target_object=target_object)
            return execute(["/bin/sh", "-x", name, *([target_object] if target_object and phase == "object" else [])], directory, env=env)

        if stage != "link":
            try:
                preprocess = False
                for i in active:
                    tu = units[i]
                    source = safe_source((directory / tu["source"]).read_text(), language=tu["language"],
                                         declarations=tu.get("initializersOnly", False), **policy)
                    preprocess |= "#" in source
                if preprocess:
                    write(directory / "probe.sh", preamble + "\n".join(preprocess_lines[i] for i in active) + "\n")
                    log = run_script("probe.sh", "preprocess")
                    if log["code"]:
                        return [log]
                    for i in active:
                        tu = units[i]
                        owned = {tu["source"], *("include/"+name for name in policy["controlled_headers"])}
                        owned.update(auxiliary)
                        if project:
                            owned.add(tu["header"])
                            owned.update(name for group in project for name in group.get("extraHeaders", ()))
                        check_expanded(directory / Path(tu["object"]).with_suffix(".i"), tu["language"], owned, **policy)
            except ValueError as exc:
                return [dict(command="source_safety", code=1, stdout="", stderr=str(exc))]
        if stage in ("object", "link"):
            write(directory / script, preamble + (compile_line if stage == "object" else link_line))
        log = run_script("build.sh" if target_object else script, stage)
        if stage != "object" and profile["kind"] in ("native", "sysroot") and not log["code"]:
            files = package.native_inputs(
                directory, profile, log["stdout"], language, libraries, linked
            )
            write_json(
                directory / "toolchain.json",
                dict(profile, selectedFlags=flags, nativeInputs=files),
            )
        if stage != "object" and historical and not log["code"]:
            write_json(directory/"toolchain.json", dict(profile, selectedFlags=flags,
                       lockedInputs=blink_toolchain.lock_headers(profile,directory,units)))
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
                generated.extend(str(Path(tu["object"]).with_suffix(".d")) for tu in project)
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
            profile = dict(profile, ldflags=configuration["ldflags"], layout=configuration.get("layout", {}))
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
        linked = self.dependencies(s, index["dependencies"])
        missing = [n for n in index["dependencies"] if n not in linked]
        if profile["kind"] == "host" and missing:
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
        if not ok:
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
            toolchain=read_json(out / "toolchain.json"),
            tools=(dict(compiler=profile.get("compiler", profile.get("cc","gcc")), linker=profile.get("ld","driver"))
                   if profile["kind"] in ("native", "sysroot", "oci", "blink") else tool_versions()),
        )

    def verify(self, s):
        out = self.attempt(s)
        work = self.folder(s)
        index = read_json(work / "index.json")
        report = compare_with_functions(
            work / "original.so", out / "candidate.so", index["units"], out / "instructions.jsonl",
            out / "candidate.o",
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
        store_verdict(out, index["units"], s.get("language", "c"), report)
        if report["executableMappingsEqual"] and not report["boundariesConfirmed"]:
            report["boundaryAudit"] = independent_verify(
                work / "original.so", out / "candidate.so", out / "independent-instructions.jsonl"
            )
        score = rank(report, match)
        report["score"] = score
        write_json(out / "verify.json", report)
        previous_score = s.get("score", [])
        if not isinstance(previous_score, list) or (previous_score and len(previous_score) != len(score)):
            previous_score = []
            if s.get("best"):
                best_path = self.attempt(s, s["best"]) / "verify.json"
                if best_path.is_file():
                    historical = read_json(best_path)
                    if "functionSummary" in historical:
                        if "bindingDifferences" not in historical and (best_path.parent / "candidate.so").is_file():
                            historical["bindingDifferences"] = layout_align.binding_differences(
                                work / "original.so", best_path.parent / "candidate.so")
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
        if not match:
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
        plan = package.project_units(out)
        if plan:
            return ["build.sh", "CMakeLists.txt", "project.json", *project_layout.inputs(plan),
                    *layout_align.auxiliary_files(out)]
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
        versions = {}
        linked = (
            read_json(out / "linked.json") if (out / "linked.json").exists() else []
        )
        env["SO2SRC_LIBDIR"] = str(self.library_dir(out))
        profile = (
            read_json(out / "toolchain.json")
            if (out / "toolchain.json").exists()
            else {}
        )
        if profile.get("kind") == "blink":
            kind, versions = "blink", {k:profile[k] for k in ("compiler","linker")}
        elif profile.get("kind") in ("native", "sysroot"):
            if profile["kind"] == "sysroot":
                env["SO2SRC_SYSROOT"] = profile["sysroot"]
            kind, versions = profile["kind"], {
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

    def initializer_candidate(self, state):
        """Measure proven static definitions if a complete C++ TU could not be compiled."""
        work = self.folder(state)
        if not (work/"index.json").exists() or not (work/"init-evidence.json").exists():
            return None
        index = read_json(work/"index.json")
        ledger = read_json(work/"init-evidence.json")["initializers"]
        plan, snippets, names = [], [], []
        for tu in index["translationUnits"]:
            bodies = []
            for address in tu["addresses"]:
                initializer = ledger.get(hex(address), {})
                for inc in initializer.get("sourceIncludes", []):
                    bodies.append(f'#include "{inc["header"]}"')
                if initializer.get("sourceIncludes"):
                    names.append(initializer["name"])
            if bodies:
                plan.append(dict(tu, initializersOnly=True))
                snippets.append("\n".join(bodies)+"\n")
        if not plan:
            return None
        turn = 1 + max((int(p.name.split("-")[-1]) for p in work.glob("attempt-[0-9]*")),default=0)
        out = self.attempt(state,turn)
        out.mkdir()
        project_layout.materialize(out,project_layout.SEPARATOR.join(snippets),plan)
        profile = state["profile"]
        flags = list(profile.get("cflags", ()))
        if not any(f.startswith("-O") for f in flags):
            flags.append("-O2")
        if profile.get("compilerHints",{}).get("gotCalls") and "-fplt" not in flags and "-fno-plt" not in flags:
            flags.append("-fno-plt")
        linked = self.dependencies(state,index["dependencies"])
        logs = self.build_files(out,index["soname"],"-O2","c++",linked=linked,profile=profile,
                                flags=flags,needed=index["dependencies"],project=plan)
        if logs[-1]["code"]:
            self.store.event(state["job"],"initializer-candidate",turn,"初始化定义试编失败",dict(commands=logs))
            return None
        write_json(out/"units.json",names)
        trial = dict(state,turn=turn,best=turn,language="c++")
        measured, report = self.verify(trial)
        result, audit = self.clean(trial)
        self.store.event(state["job"],"initializer-candidate",turn,"已独立复建可证明的静态初始化定义",
                         dict(commands=logs, independent=audit["independent"], matchedBytes=report["matchedBytes"],
                              originalStatus=state["status"], originalReason=state["reason"]))
        if measured["status"] == "matched" and result["status"] == "passed":
            return dict(trial, **result)
        return dict(trial, status="partial", partialInitialization=True,
                    reason="部分静态初始化定义已复建 · "+state["reason"])

    def publish(self, s):
        work = self.folder(s)
        work.mkdir(exist_ok=True)
        turn = s.get("best") or s.get("turn")
        if s["status"] != "passed" and s.get("profile") and (not turn or not (self.attempt(s,turn)/"candidate.so").exists()):
            partial = self.initializer_candidate(s)
            if partial:
                s, turn = partial, partial["turn"]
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
            events=[e for e in self.store.detail(s["job"])["events"] if e["stage"] != "publish" or e["finished"]],
        )
        if turn and (self.attempt(s, turn) / "verify.json").exists():
            report["comparison"] = read_json(self.attempt(s, turn) / "verify.json")
            if state == "partial" and not s.get("partialInitialization") and not s["reason"].startswith(
                ("隔离源码复建失败", "映射字节相同")
            ):
                v = report["comparison"]
                report["reason"] = (
                    f"最佳第 {turn} 轮 · {v['instructions']} / {v['originalInstructions']} 条同址同编码，{v['unmatchedOriginal']} 条待匹配"
                )
        receipt = work / "dependency-provenance.json"
        if receipt.exists():
            report["dependencyInputs"] = read_json(receipt)
            provisional = any(r["origin"] == "stub" for r in report["dependencyInputs"].values())
            if provisional and state == "passed":
                state = report["status"] = "partial"
                report["reason"] = "源码复建通过，等待使用批内真实重建依赖复验"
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
                for filename, base in (
                    ("types.json", work),
                    ("init-evidence.json", work),
                    ("provider-types.json", work),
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
