"""Collect immutable ELF inputs, DWARF and decompiler evidence."""

from contextlib import closing, nullcontext
from tempfile import TemporaryFile
from time import monotonic
import gc
import json
import shutil
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

import dependency_graph
from forensics import ir, minidebug, source_paths, static_objects, streaming, tables, target_headers
import function_evidence
import init_evidence
import project_layout
import provider_types
import run_metrics
from run_store import UNFINISHED
import toolchains
from elf_verify import (
    digest,
    dynamic_contract,
    inspect,
)
from source_safety import safe_source
from stage_runtime import KUNA, TOOLS, write_json
from forensics.decompiler_views import Views
from forensics import decompiler_views, signature_review
from forensics.evidence_index import Passes
from forensics.functions import decompile


def _init_inputs(units):
    from importlib.metadata import version

    root = Path(__file__).resolve().parent
    sources = (root.parent / "init_evidence.py", root / "reaching.py",
               root.parent / "obj_verify.py", root.parent / "elf_verify.py")
    # collect() selects startup entries by name and decodes their exact extents.
    return dict(code=[digest(p) for p in sources],
                tools={name: version(name) for name in ("iced-x86", "pyelftools")},
                functions=tables.identity([(u["address"], u["size"], u["name"]) for u in units]))


def _initialization(work, original, info, progress, inputs):
    ledger = work / "init-evidence.json"
    try:
        record = json.loads((work / "init-checkpoint.json").read_text())
        if (record["schema"] == 2 and record["snapshot"] == info["sha256"]
                and record["inputs"] == inputs
                and record["digest"] == digest(ledger)):
            progress("恢复初始化与静态引用")
            with ledger.open() as stream:
                data = json.load(stream)
            # Rebuild all DWARF associations against this job's manifests.
            data["initializers"] = {
                address: dict(name=fn["name"], events=fn["events"])
                for address, fn in data["initializers"].items()
            }
            return data
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return init_evidence.collect(original, info["units"], progress=progress)


class EvidenceStages:
    def provider_roots(self, s):
        scope = self.store.batch_scope(s["job"])
        roots = [self.library_dir()]
        if scope is None:
            roots.extend((self.ws.library.paths[s["lib"]].parent,
                          *(Path(p) for p in getattr(self.ws, "debug_directories", ()))))
        else:
            roots.extend(self.ws.library.paths[key] for key in sorted(scope) if key != s["lib"])
        return roots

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
        graph_mode = (s.get("scheduler") or dependency_graph.scheduler()) == "graph"
        progress = streaming.Progress(work)
        writes = {}
        cache = getattr(self, "cache_dir", work)
        info = inspect(original, work=work, progress=progress, cache_dir=cache,
                       defer_headers=graph_mode and not hasattr(self, "draft"))
        gc.collect()
        progress("识别工具链与补充符号")
        if graph_mode:
            minidebug.enrich(original, info)
        profile = toolchains.select(info)
        declarations = {}
        retained = self.retained_headers(info["translationUnits"])
        pending = {} if graph_mode and not retained else None
        if graph_mode:
            profile = target_headers.with_roots(profile, info["translationUnits"])
            if cache != work and not retained:
                from forensics import evidence_bundle
                evidence_bundle.begin(self, s, info["sha256"], profile)
            if not retained:
                declarations = project_layout.target_layout(info["translationUnits"], original, profile,
                                                            pending=pending, progress=progress,
                                                            work=work, snapshot=info["sha256"], cache_dir=cache)
        gc.collect()
        progress("分析初始化与静态引用")
        inputs = _init_inputs(info["units"]) if not retained else None
        ledger = _initialization(cache, original, info, progress, inputs) if not retained else init_evidence.collect(
            original, info["units"], progress=progress)
        if graph_mode and not retained and ledger["initializers"]:
            with original.open("rb") as stream:
                static_objects.plans(ELFFile(stream), info["translationUnits"], declarations, ledger,
                                     profile=profile, path=original, progress=progress)
        progress("写入静态引用证据")
        writes["init-evidence.json"] = tables.write(work / "init-evidence.json", ledger)
        ledger_digest = digest(work / "init-evidence.json")
        if not retained:
            from forensics.shared_cache import link_ledger
            link_ledger(work, cache)
            write_json(cache / "init-checkpoint.json", dict(
                schema=2, snapshot=info["sha256"], inputs=inputs, digest=ledger_digest,
            ))
        del ledger  # Reload the published evidence only when building the graph.
        progress("分析链接依赖")
        deferred = set()
        if info["dependencies"]:
            origins = self.store.providers(s["job"])
            # During a staged batch, a non-cyclic provider may still be waiting
            # for the user. Its original DWARF is enough for type discovery.
            deferred = {name for name, provider in origins.items()
                        if not provider["cyclic"] and provider["state"] in UNFINISHED}
            linked = self.dependencies(dict(s, profile=profile),
                                       [n for n in info["dependencies"] if n not in deferred])
            available = set(linked) | deferred
            debug_inputs = [self.ws.library.paths[origins[n]["lib"]] if n in origins else work/"dependencies"/n
                            for n in info["dependencies"] if n in available]
            if not retained:
                project_layout.dependency_types(info["translationUnits"], debug_inputs, original,
                                                profile=profile if graph_mode else None, declarations=declarations,
                                                pending=pending, progress=progress, work=work, cache_dir=cache)
        if retained:
            for tu in info["translationUnits"]:
                tu.update(retained[tu["source"]])
                declarations[tu["source"]] = dict(headerContract="snapshot", headers=[], types=[])
        for file, manifest in declarations.items():
            slots = [r["opaqueSlot"] for r in manifest.get("types", ()) if r.get("opaqueSlot")]
            if slots:
                info.setdefault("opaqueSlots", {})[file] = slots
            if manifest.get("unprovenSystemTypes"):
                info.setdefault("unprovenSystemTypes", {})[file] = manifest["unprovenSystemTypes"]
        progress("定位外部类型")
        external = provider_types.collect(original, self.provider_roots(s), work=cache, snapshot=info["sha256"], progress=progress)
        if external:
            write_json(work/"provider-types.json", external)
        progress("准备函数索引")
        # In graph mode inline headers and include ownership are not final yet.
        if not graph_mode:
            writes["index.json"] = tables.write(work / "index.json", info)
        profile["allowUndefined"] = bool(dynamic_contract(original)["imports"])
        by_address = {a: tu for tu in info["translationUnits"] for a in tu["addresses"]}
        recovered = []
        notes = []
        kuna = KUNA.is_file()

        policy = project_layout.source_policy(info["translationUnits"])
        with (
            closing(Views(work, info["sha256"], policy, info["units"])) as views,
            TemporaryFile(mode="w+", encoding="utf-8", dir=work) as spool,
        ):
            started = monotonic()
            kuna_stats = {}
            try:
                kuna_version = toolchains.version([KUNA, "--version"]) if kuna else "未安装"
            except (OSError, IndexError, subprocess.SubprocessError) as exc:
                notes.append(f"Kuna 版本读取失败 · {str(exc)[:160]}")
                kuna_version = "未知"
            for u, fn, reason in decompile(work, original, info["units"], KUNA if kuna else None, progress,
                                           snapshot=info["sha256"], cache_dir=cache, stats=kuna_stats):
                owner = by_address[u["address"]]
                views.record("Kuna", u["address"], owner["language"],
                             fn["code"] if fn and not reason else "", reason)
                clues = {}
                code = None
                try:
                    if not fn:
                        raise ValueError(reason or "反编译结果缺失或地址不符")
                    clues = {k: fn[k] for k in ("types", "variables") if k in fn}
                    if fn["address"] != u["address"] or fn.get("error"):
                        raise ValueError("反编译结果缺失或地址不符")
                    code = safe_source(fn["code"], language=owner["language"], **policy)
                except (KeyError, IndexError, TypeError, ValueError) as exc:
                    notes.append(f"{u['name']}: {str(exc)[:200]}")
                    if u["asm"]:
                        code = ""
                # External engines only need the address index. Keep the large
                # payloads off the parent heap while their graphs are resident.
                spool.write(json.dumps([u["address"], u["asm"], code, clues], ensure_ascii=False) + "\n")
                u["asm"] = None
            spool.flush()
            gc.collect()
            views.finish("Kuna", kuna_version, started, kuna_stats.get("restored", 0))
            views.summary["Kuna"]["cachedFailures"] = kuna_stats.get("cachedFailures", 0)
            views.collect(original, info["units"], by_address, cache, progress, TOOLS)
            coverage = views.coverage()
            write_json(work / "decompilers.json", dict(snapshot=info["sha256"], engines=views.summary,
                                                        coverage=coverage))
            for name, result in views.summary.items():
                if result["error"]:
                    notes.append(f'{name} · {result["error"]}')
            spool.seek(0)
            for u, line in zip(info["units"], spool, strict=True):
                address, asm, code, clues = json.loads(line)
                if address != u["address"]:
                    raise ValueError("反编译证据临时文件与入口顺序不符")
                u["asm"] = asm
                if code is not None:
                    recovered.append(dict(
                        name=u["name"], key=u.get("key", u["name"]), address=hex(address),
                        asm=asm, code=code, **clues,
                        hidden=u.get("hidden", False), local=u.get("local", False),
                    ))
        catalogue = {u["address"]: u["miniSymbol"] for u in info["units"] if "miniSymbol" in u}
        for unit in recovered:
            if alias := catalogue.get(int(unit["address"], 16)):
                unit["miniSymbol"] = alias
        del catalogue, by_address
        graph_info = None
        if run_metrics.enabled() or graph_mode:
            progress("提取调用与异常证据")
            context = Passes(original, cache, info, profile) if graph_mode and not retained else nullcontext()
            with context as passes:
                details = function_evidence.collect(original, info["units"], profile=profile, control_flow=graph_mode,
                                                    progress=progress, passes=passes)
                if graph_mode and not retained:
                    project_layout.shared_inline_headers(
                        info["translationUnits"], declarations, details, source_paths.Names()
                    )
                if passes is not None:
                    passes.publish("function-evidence.json", details)
                else:
                    progress("写入调用证据")
                    writes["function-evidence.json"] = tables.write(work / "function-evidence.json", details)
                notes.extend(details["notes"])
                progress("分析中间表示")
                analysis = ir.collect(original, info, recovered, progress=progress, passes=passes)
                if passes is not None:
                    passes.publish("analysis-evidence.json", analysis)
                else:
                    progress("写入中间表示证据")
                    writes["analysis-evidence.json"] = tables.write(work / "analysis-evidence.json", analysis)
                notes.extend(analysis["notes"])
                for u in streaming.tracked(recovered, progress, "关联函数证据"):
                    if u["address"] in analysis["functions"]:
                        u["typeEvidence"] = analysis["functions"][u["address"]]
                    if u["address"] in details["functions"]:
                        u["callEvidence"] = details["functions"][u["address"]]
                if graph_mode:
                    if passes is not None:
                        progress("等待证据写入")
                        writes.update(passes.finish_writes())
                    progress("构建依赖图")
                    if digest(work / "init-evidence.json") != ledger_digest:
                        raise ValueError("初始化证据在取证期间发生变化")
                    with (work / "init-evidence.json").open(encoding="utf-8") as stream:
                        ledger = json.load(stream)
                    facts = dependency_graph.build(original, info, profile=profile, evidence=details,
                                                    analysis=analysis, initialization=ledger, providers=external,
                                                    declarations=declarations, recovered=recovered, pending_includes=pending,
                                                    progress=progress, index=passes)
                    progress("写入依赖图与声明")
                    writes["index.json"] = tables.write(work / "index.json", info)
                    writes["declaration-plan.json"] = tables.write(work / "declaration-plan.json",
                        dict(schema=1, originalSha256=info["sha256"], factsSha256=facts["factsSha256"],
                             units=declarations))
                    writes["dependency-graph.json"] = dependency_graph.save(work, facts)
                    signature_review.publish(work / decompiler_views.DATABASE, facts)
                    graph_info = dict(version=facts["version"], sha256=facts["factsSha256"],
                                      entities=len(facts["entities"]), edges=len(facts["edges"]),
                                      unresolved=len(facts["unresolved"]), conflicts=len(facts["conflicts"]))
                    del facts
                del details, analysis
            del passes, context
        progress("写入取证结果")
        writes["evidence.json"] = tables.write(work / "evidence.json", recovered)
        progress("汇总取证结果")
        payload = dict(
            provider=" / ".join(name for name, row in views.summary.items() if row["produced"]) or "Capstone",
            decompilers=views.summary, decompilerCoverage=coverage,
            evidenceWrites=writes,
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
        changes = dict(profile=profile)
        if deferred:
            changes["deferredDependencies"] = info["dependencies"]
        return changes, payload
