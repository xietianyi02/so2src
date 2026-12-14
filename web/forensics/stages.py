"""Collect immutable ELF inputs, DWARF and decompiler evidence."""

import json
import shutil
from pathlib import Path

from elftools.elf.elffile import ELFFile

import dependency_graph
from forensics import ir, minidebug, source_paths, static_objects, target_headers
import function_evidence
import init_evidence
import project_layout
import provider_types
import run_metrics
import toolchains
from elf_verify import (
    digest,
    dynamic_contract,
    inspect,
)
from source_safety import safe_source
from stage_runtime import KUNA, execute, write_json


class EvidenceStages:
    def retained_headers(self, plan):
        """Only an explicit draft replay can supply a historical header contract."""
        return {}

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
        graph_mode = (s.get("scheduler") or dependency_graph.scheduler()) == "graph"
        if graph_mode:
            minidebug.enrich(original, info)
        profile = toolchains.select(info)
        declarations = {}
        retained = self.retained_headers(info["translationUnits"])
        pending = {} if graph_mode and not retained else None
        if graph_mode:
            profile = target_headers.with_roots(profile, info["translationUnits"])
            if not retained:
                declarations = project_layout.target_layout(info["translationUnits"], original, profile,
                                                            pending=pending)
        ledger = init_evidence.collect(original, info["units"])
        typed = {}
        if graph_mode and not retained and ledger["initializers"]:
            with original.open("rb") as stream:
                typed = static_objects.plans(ELFFile(stream), info["translationUnits"], declarations, ledger,
                                             profile=profile)
        names = source_paths.Names()
        for tu in info["translationUnits"]:
            fallback = Path(tu["source"]).stem + "_initializers.hpp"
            for address in tu["addresses"]:
                function = ledger["initializers"].get(hex(address))
                if not function:
                    continue
                if address in typed:
                    for block in typed[address]:
                        start, end = block["start"], block["end"]
                        origin = source_paths.header_origin(block["path"], block["lines"], "initializer")
                        path = names.header(origin, fallback)
                        contents = ["#pragma once", block["declaration"], *block["definitions"], ""]
                        tu.setdefault("extraHeaders", {})[path] = "\n".join(contents)
                        tu["headerOrigins"][path] = origin
                        function.setdefault("sourceIncludes", []).append(dict(
                            header=path.removeprefix("include/"), rows=[start, end], first=function["events"][start]["pc"],
                            last=function["events"][end-1]["pc"], count=len(block["definitions"]),
                            function=block["target"], typed=True))
                    continue
                for run in init_evidence.factory_runs(function):
                    origin = dict(kind="initializer")
                    path = names.header(origin, fallback)
                    api_name, api, definitions = init_evidence.factory_headers(run)
                    extra = tu.setdefault("extraHeaders", {})
                    extra[path] = definitions
                    tu["headerOrigins"][path] = origin
                    if "include/"+api_name not in extra:
                        extra["include/"+api_name] = api
                        tu["headerText"] = tu["headerText"].replace("#pragma once\n",
                            f'#pragma once\n#include "{api_name}"\n',1)
                    start, end = run[0]["start"], run[-1]["end"]
                    function.setdefault("sourceIncludes", []).append(dict(
                        header=path.removeprefix("include/"), rows=[start, end], first=function["events"][start]["pc"],
                        last=function["events"][end-1]["pc"], count=len(run), function=run[0]["function"]))
        write_json(work / "init-evidence.json", ledger)
        if info["dependencies"]:
            linked = self.dependencies(dict(s, profile=profile), info["dependencies"])
            origins = self.store.providers(s["job"])
            debug_inputs = [self.ws.library.paths[origins[n]["lib"]] if n in origins else work/"dependencies"/n
                            for n in linked]
            if not retained:
                project_layout.dependency_types(info["translationUnits"], debug_inputs, original,
                                                profile=profile if graph_mode else None, declarations=declarations,
                                                pending=pending)
        if retained:
            for tu in info["translationUnits"]:
                tu.update(retained[tu["source"]])
                declarations[tu["source"]] = dict(headerContract="snapshot", headers=[], types=[])
        for file, manifest in declarations.items():
            for probe in manifest.get("headerProbes", ()):
                run_metrics.record(work, "headerProbe", phase="interface", file=file, **probe)
            slots = [r["opaqueSlot"] for r in manifest.get("types", ()) if r.get("opaqueSlot")]
            if slots:
                info.setdefault("opaqueSlots", {})[file] = slots
            if manifest.get("unprovenSystemTypes"):
                info.setdefault("unprovenSystemTypes", {})[file] = manifest["unprovenSystemTypes"]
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
        catalogue = {u["address"]: u["miniSymbol"] for u in info["units"] if "miniSymbol" in u}
        for unit in recovered:
            if alias := catalogue.get(int(unit["address"], 16)):
                unit["miniSymbol"] = alias
        graph_info = None
        if run_metrics.enabled() or graph_mode:
            details = function_evidence.collect(original, info["units"], profile=profile, control_flow=graph_mode)
            if graph_mode and not retained:
                project_layout.shared_inline_headers(info["translationUnits"], declarations, details, names)
            write_json(work / "function-evidence.json", details)
            notes.extend(details["notes"])
            analysis = ir.collect(original, info, recovered)
            write_json(work / "analysis-evidence.json", analysis)
            notes.extend(analysis["notes"])
            for u in recovered:
                if u["address"] in analysis["functions"]:
                    u["typeEvidence"] = analysis["functions"][u["address"]]
                if u["address"] in details["functions"]:
                    u["callEvidence"] = details["functions"][u["address"]]
            if graph_mode:
                facts = dependency_graph.build(original, info, profile=profile, evidence=details,
                                                analysis=analysis, initialization=ledger, providers=external,
                                                declarations=declarations, recovered=recovered, pending_includes=pending)
                write_json(work / "index.json", info)
                write_json(work / "declaration-plan.json", dict(schema=1, originalSha256=info["sha256"],
                           factsSha256=facts["factsSha256"], units=declarations))
                dependency_graph.save(work, facts)
                graph_info = dict(version=facts["version"], sha256=facts["factsSha256"],
                                  entities=len(facts["entities"]), edges=len(facts["edges"]),
                                  unresolved=len(facts["unresolved"]), conflicts=len(facts["conflicts"]))
        write_json(work / "evidence.json", recovered)
        payload = dict(
            provider=toolchains.version([KUNA, "--version"]) if kuna else "Capstone",
            toolchain=profile,
            compilerEvidence={
                k: info[k]
                for k in ("commandLines", "versionRequirements", "endbrFunctions", "compilerHints", "cxxEvidence", "elfFingerprint")
            },
            producers=info["producers"],
            comments=info["comments"],
            inputSha=info["sha256"],
            dependencyGraph=graph_info,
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
