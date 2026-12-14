"""Select evidence, assemble the model context and materialize source attempts."""

import json
import os
import sys
from functools import partial
from hashlib import sha256

import diagnostics
import init_evidence
import model_agent
import project_layout
import run_metrics
import source_batches
import toolchains
from elf_verify import (
    dynamic_contract,
)
from source_safety import safe_source
from stage_runtime import ROOT, execute, read_json, write_json
from synthesis import model_settings

sys.path.insert(0, str(ROOT.parent / "elf-inspector"))
from native_fields import inspect_file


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


class SourceStages:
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

    def generation_context(self, work, units, previous, feedback, profile, interface=None):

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
                    fragments = fn.get("sourceIncludes", ())
                    includes.extend(fragments)
                    # Delete in reverse so event indices stay valid. Present the
                    # includes to the model in original initialization order.
                    for inc in reversed(fragments):
                        lo, hi = inc["rows"]
                        fn["events"][lo:hi] = []
                context["initializationLedger"] = init_evidence.compact(data, starts)
                if includes:
                    context["staticDefinitionHeaders"] = includes
        if (work/"provider-types.json").is_file():
            context["providerTypeEvidence"] = read_json(work/"provider-types.json")
        if "translationUnit" in profile:
            context["translationUnit"] = profile["translationUnit"]
        if interface is not None:
            context.update(interface=interface, phase="repair")
            if "graphContext" in profile:
                context.update(profile["graphContext"])
        return context, lookup, checked

    def generate_source(self, work, units, previous, feedback, profile, interface=None):
        context, lookup, checked = self.generation_context(work, units, previous, feedback, profile, interface)
        compiler_init = source_batches.compiler_init
        groups = source_batches.partition(units)
        needs_symbol_map = profile.get("translationUnit") and any(u["name"].startswith("_Z") for u in units)
        generate = partial(model_agent.generate, log_path=work / "model-calls.jsonl")
        assemble = partial(source_batches.assemble, lookup=lookup, generate=generate,
                           check_source=checked, checkpoint_dir=work / "source-checkpoints")
        compiler_generated = any(u["name"].startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init")) for u in units)
        if compiler_generated and context.get("staticDefinitionHeaders") and interface is None:
            initializers = [u for group in groups for u in group if compiler_init(u["name"])]
            bodies = [[u for u in group if not compiler_init(u["name"])] for group in groups]
            # C++ emits the startup symbol when compiling these non-local definitions.
            # Keep all calls, object writes and shared definitions in the interface.
            return assemble([g for g in bodies if g], dict(context, globalInitializers=initializers))
        if not compiler_generated and (len(groups) > 1 or (needs_symbol_map and interface is None)):
            return assemble(groups, context)
        request = dict(context, functions=[u for group in groups for u in group])
        for attempt in range(3):
            proposal, call = generate(request, lookup)
            try:
                valid = checked(proposal, language=profile.get("language", "c"),
                                declarations=all(compiler_init(u["name"]) for u in units))
                return valid, dict(call, batches=1)
            except ValueError as exc:
                if attempt == 2:
                    raise
                request = dict(request, previous=proposal, validationError=str(exc))

    def generate_project(self, work, units, previous, feedback, profile, plan):
        parts = project_layout.texts(previous, plan) if previous else [""] * len(plan)
        dependencies = "".join(text for tu in plan for n, text in tu.get("extraHeaders", {}).items()
                               if n.startswith(("include/dep_", "include/so2src_factory_")))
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
            drafts.append(body.strip() + "\n")
            calls.append(dict(call, file=tu["source"]))
        return project_layout.snapshot(plan, drafts), dict(calls[0], translationUnits=calls,
                                                            batches=sum(c["batches"] for c in calls))

    def source(self, s):
        if model_settings.workbench is not None and s.get("scheduler") != "graph":
            return dict(status="blocked", halt=True, reason="请从工作台新建在线图调度作业"), {}
        if s.get("scheduler") == "graph":
            import scheduler
            return scheduler.source(self, s)
        if s.get("diagnosis", {}).get("action") in ("repair-functions", "repair-layout"):
            from function_repair import repair_round
            return repair_round(self, s)
        work = self.folder(s)
        units = read_json(work / "evidence.json")
        turn = s.get("turn", 0) + 1
        out = self.attempt(s, turn)
        out.mkdir(exist_ok=True)
        index = read_json(work / "index.json")
        layout = index.get("translationUnits", [])
        previous = project_layout.draft(self.attempt(s), legacy_plan=layout) if s.get("turn") else {}
        checked = partial(safe_source, **project_layout.source_policy(layout))

        def validate(source):
            result = source.copy()
            for tu in layout or [dict(source="candidate.c", language=language)]:
                name = tu["source"]
                result[name] = checked(source[name].decode(), language=tu["language"],
                                       declarations=tu.get("initializersOnly", False)).encode()
            return result

        by_address = {int(u["address"], 16): u for u in units}
        groups = [[by_address[a] for a in tu["addresses"] if a in by_address] for tu in layout] or [units]
        def evidence_draft(visibility):
            return project_layout.snapshot(layout, ("\n".join(
                ("static " if visibility and u.get("local") and not u["code"].lstrip().startswith("static ") else
                 '__attribute__((visibility("hidden"))) ' if visibility and u.get("hidden") else "") + u["code"]
                for u in group) for group in groups))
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
        interface = None
        if plan.get("action") == "check-cxx-declarations":
            language = "c++"
        if plan.get("action") == "repair-function":
            from function_repair import source_map, fragment
            saved = source_map(self.attempt(s), index["units"], language)
            key = plan["name"]
            requested = [u for u in units if u.get("key", u["name"]) == key]
            if saved["files"] == project_layout.versions(previous) and len(requested) == 1:
                span = saved["functions"].get(key)
                if span:
                    interface = fragment(previous, saved["interfaces"][key]).decode()
            if not span:
                requested = units
            baseline = previous
        drafts = None
        if turn == 1 and run_metrics.enabled() and len(layout) > 1:
            drafts = source_batches.dwarf_drafts(work / "original.so", layout, groups)
        if drafts:
            baseline = project_layout.snapshot(layout, drafts)
            agent = "Kuna 函数体与 DWARF 跨文件声明"
        elif plan.get("action") == "resolve-imports":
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
                        work, requested, fragment(previous, span).decode() if span else
                        previous.get(project_layout.paths(layout)[0], b"").decode(),
                        s.get("feedback", ""), dict(s.get("profile", {}), language=language), interface)
            except model_agent.CodexUnavailable as exc:
                return dict(
                    status="partial" if s.get("best") else "blocked",
                    halt=True,
                    reason=str(exc),
                ), dict(agent=model_settings.current().provider, error=str(exc), requests=exc.requests)
            try:
                if span:
                    from function_repair import splice
                    shared = source_batches.shared_declarations(interface, language, ())
                    proposal = source_batches.definition(checked(generated, language=language),
                                                         requested[0]["name"], language, shared)
                    baseline, _ = splice(previous, saved, {key: proposal.encode()})
                else:
                    proposal = validate(generated if isinstance(generated, dict)
                                        else project_layout.snapshot(layout, [generated]))
                    for tu, group in zip(layout or [dict(source="candidate.c", language=language)], groups, strict=True):
                        if tu["language"] == "c":
                            tree = source_batches.parse(proposal[tu["source"]].decode(), "c")
                            declared = {source_batches.declarator_name(n) for n in
                                        source_batches.descendants(tree, "function_definition")}
                            if any(u["name"] not in declared for u in group):
                                raise ValueError("模型候选缺少已选函数 " + tu["source"])
                    baseline = proposal
                model_call["accepted"] = True
                agent = " · ".join(filter(None, [model_call.get("provider", "OpenAI Codex"), model_call["model"], model_call.get("auth")]))
            except ValueError as exc:
                model_call["accepted"] = False
                run_metrics.record(work, "fallback", phase="repair" if previous else "definitions",
                                   reason="source-rejected")
                note = "模型候选未通过源码检查，使用反编译证据。" + str(exc)
                if not all(u["code"] for u in requested):
                    return dict(status="partial", halt=True, reason=note), dict(
                        modelCall=model_call
                    )
        names = [u.get("key", u["name"]) for u in units]
        if previous and (span or plan.get("action") == "resolve-imports"):
            names = read_json(self.attempt(s) / "units.json")
        if (
            turn > 1
            and previous == baseline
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
        fingerprint = project_layout.fingerprint(source)
        if model_call and model_call.get("accepted") and not span:
            from function_repair import location, source_map
            mapped = source_map(out, index["units"], language)
            # Fallback for dialects the host Clang cannot index. Authenticate
            # the exact generated bytes before accepting the explicit spans.
            for file, call, group in zip(project_layout.paths(layout),
                                         model_call.get("translationUnits", [model_call]), groups, strict=True):
                local = call.get("sourceMap")
                if not local or file not in mapped["unresolved"]:
                    continue
                body = source[file]
                prefix = len(body) - local["length"]
                if prefix < 0 or sha256(body[prefix:]).hexdigest() != local["sha256"]:
                    continue
                for unit in group:
                    key = unit.get("key", unit["name"])
                    bounds = local["functions"].get(unit["name"])
                    if bounds:
                        lo, hi = bounds
                        mapped["functions"][key] = location(file, mapped["files"], prefix + lo, prefix + hi)
                        mapped["interfaces"][key] = location(file, mapped["files"], 0, prefix + local["sharedBytes"])
                        mapped["pinned"].append(key)
            write_json(out / "source-map.json", mapped)
        diff = project_layout.diff(previous, source, turn)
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
