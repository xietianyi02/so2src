"""Immutable, pre-source evidence for a fresh job under the snapshot's exclusive lease."""

from importlib.metadata import version
import logging
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from elf_verify import digest
from forensics import decompiler_views, layout_pipeline, target_headers
import project_layout
from run_store import UNFINISHED
from source_safety import safe_source
from stage_runtime import KUNA, TOOLS, read_json, write_json
import toolchains


FILES = ("index.json", "init-evidence.json", "function-evidence.json", "analysis-evidence.json",
         "declaration-plan.json", "dependency-graph.json", "evidence.json", decompiler_views.DATABASE)
OPTIONAL = ("provider-types.json",)
LOG = logging.getLogger(__name__)
MISS = (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, ImportError, RuntimeError, SyntaxError,
        subprocess.SubprocessError)


def _context(runner, state, profile, snapshot):
    work = runner.folder(state)
    # Derived solely from the input's import table after the layout pass.
    profile = {k: v for k, v in profile.items() if k != "allowUndefined"}
    keys = layout_pipeline.context_keys(profile, snapshot, True, work, defined={}, bindings={})
    if not keys:
        raise ValueError("无法确认目标头文件环境")
    engines = {}
    for engine in decompiler_views.ENGINES[1:]:
        name, args, script = decompiler_views._command(engine, TOOLS, work / "original.so", work)
        engines[engine] = [name, digest(args[0]), decompiler_views.analysis_key(engine, script)]
    scope = runner.store.batch_scope(state["job"])
    # External type resolution also searches libraries outside DT_NEEDED.
    roots = runner.provider_roots(state)
    candidates = set()
    for root in roots:
        for path in ((root,) if root.is_file() else root.glob("*.so*")):
            if path.is_file():
                st = path.stat()
                candidates.add((str(path.resolve()), st.st_dev, st.st_ino, st.st_size,
                                st.st_mtime_ns, st.st_ctime_ns))
    # Only evidence producers participate. UI, repair and scheduler edits
    # must not invalidate the input to the first generation round.
    root = Path(__file__).resolve().parent.parent
    sources = ("elf_verify.py", "function_discovery.py", "dwarf_header_gen.py", "project_layout.py",
               "dependency_graph.py", "function_evidence.py", "provider_types.py", "init_evidence.py",
               "source_safety.py", "forensics/graph_types.py", "forensics/graph_elf.py",
               "forensics/ir.py", "forensics/static_objects.py", "forensics/minidebug.py",
               "forensics/functions.py", "forensics/signature_review.py", "forensics/stages.py")
    # Bump the format when changing other evidence semantics or serialized fields.
    return {"取证格式": 1, "工具链与头文件": list(keys),
            "取证规则": layout_pipeline.identity([digest(root / p) for p in sources]),
            "解析器": [version("iced-x86"), version("pyelftools"), version("capstone")],
            "Kuna": digest(KUNA), **engines,
            "依赖范围": sorted(scope) if scope is not None else None,
            "外部类型候选": layout_pipeline.identity(sorted(candidates))}



def _dependencies(runner, state, folder, profile, names, *, resolve):
    providers = runner.store.providers(state["job"])
    deferred = sorted(n for n, p in providers.items() if not p["cyclic"] and p["state"] in UNFINISHED)
    if resolve and names:
        runner.dependencies(dict(state, profile=profile), [n for n in names if n not in deferred],
                            destination=folder)
    provenance = read_json(folder / "dependency-provenance.json") if names else {}
    debug = {n: digest(runner.ws.library.paths[p["lib"]]) for n, p in providers.items() if n in names}
    # Job IDs are provenance, not dependency contents. Keep the fresh
    # provenance file for the new job and compare only resolution + content.
    for row in provenance.values():
        row.pop("provider", None)
    return dict(deferred=deferred, provenance=provenance, debug=debug)


def begin(runner, state, snapshot, profile):
    """Never label a long-running scan with an environment observed only at the end."""
    try:
        runner.bundle_context = _context(runner, state, profile, snapshot)
    except MISS as exc:
        runner.bundle_error = str(exc)


def save(runner, state, snapshot, changes, payload):
    if not payload.get("dependencyGraph") or changes.get("status") or any(
            r.get("error") for r in payload["decompilers"].values()):
        return "取证未完成或反编译器执行异常，未保存整套缓存"
    work, cache = runner.folder(state), runner.cache_dir
    try:
        if not hasattr(runner, "bundle_context"):
            return "未保存整套缓存 · " + getattr(runner, "bundle_error", "缺少取证环境")
        context = _context(runner, state, changes["profile"], snapshot)
        if context != runner.bundle_context:
            return "取证期间环境变化，未保存整套缓存"
        dependencies = _dependencies(runner, state, work, changes["profile"], payload["dependencies"],
                                     resolve=False)
        with TemporaryDirectory(dir=cache) as tmp:
            stage = Path(tmp) / "bundle"
            stage.mkdir()
            files = {}
            for name in FILES + OPTIONAL:
                if name in OPTIONAL and not (work / name).exists():
                    continue
                # Source generation can subsequently update the job's graph in place.
                shutil.copyfile(work / name, stage / name)
                files[name] = digest(stage / name)
            write_json(stage / "manifest.json", dict(context=context, files=files, payload=payload,
                                                      dependencies=dependencies, job=state["job"]))
            (stage / "manifest.sha256").write_text(digest(stage / "manifest.json"))
            target = cache / "bundle"
            if target.exists():
                target.replace(Path(tmp) / "old")
            stage.replace(target)
            return "已保存整套取证结果"
    except MISS as exc:
        LOG.warning("未保存完整取证缓存: %s", exc)
        return f"保存整套缓存失败 · {exc}"


def restore(runner, state, snapshot, progress):
    work = runner.folder(state)
    bundle = runner.cache_dir / "bundle"
    if not bundle.is_dir() or bundle.is_symlink() or (work / "dependencies").exists():
        return None, "已有依赖目录，按阶段恢复" if (work / "dependencies").exists() else "暂无整套缓存"
    try:
        progress("核对完整取证缓存")
        manifest = bundle / "manifest.json"
        if digest(manifest) != (bundle / "manifest.sha256").read_text():
            return None, "缓存清单校验失败"
        record = read_json(manifest)
        files, payload = record["files"], record["payload"]
        if not set(FILES) <= files.keys() <= set(FILES + OPTIONAL) or payload["inputSha"] != snapshot:
            return None, "输入或文件清单不匹配"
        with TemporaryDirectory(dir=work) as tmp:
            stage = Path(tmp)
            for name, checksum in files.items():
                if (bundle / name).is_symlink():
                    return None, f"{name} 缓存文件校验失败"
                shutil.copyfile(bundle / name, stage / name)
                if digest(stage / name) != checksum:
                    return None, f"{name} 缓存文件校验失败"
            index = read_json(stage / "index.json")
            plan = index["translationUnits"]
            profile = target_headers.with_roots(toolchains.select(index), plan)
            profile["allowUndefined"] = payload["toolchain"]["allowUndefined"]
            if index["sha256"] != snapshot:
                return None, "输入快照不匹配"
            current = _context(runner, state, profile, snapshot)
            changed = [k for k, v in current.items() if record["context"].get(k) != v]
            if changed:
                return None, "已变化 · " + "、".join(changed)
            deps = _dependencies(runner, state, stage, profile, index["dependencies"], resolve=True)
            if deps != record["dependencies"]:
                return None, "依赖内容或解析来源已变化"
            policy = project_layout.source_policy(plan)
            languages = {a: tu["language"] for tu in plan for a in tu["addresses"]}
            del index, plan
            progress("合并反编译证据与源码安全检查")
            for unit in read_json(stage / "evidence.json"):
                if unit["code"]:
                    checked = safe_source(unit["code"], language=languages[int(unit["address"], 16)], **policy)
                    if checked != unit["code"]:
                        return None, "源码安全检查结果已变化"
            for row in payload["decompilers"].values():
                row.update(restored=row["produced"], cachedFailures=row["failed"], seconds=0,
                           cachedAuxiliary=row.get("cachedAuxiliary", 0) + row.get("recoveredWithoutDwarf", 0))
                for key in ("peakWorkers", "firstResultSeconds", "retriedWithoutDwarf", "recoveredWithoutDwarf"):
                    row.pop(key, None)
            payload.update(bundleSource=record["job"], toolchain=profile)
            for row in payload["evidenceWrites"].values():
                row.update(seconds=0, restored=True)
            write_json(stage / "decompilers.json", dict(snapshot=snapshot, engines=payload["decompilers"],
                                                        coverage=payload["decompilerCoverage"]))
            progress("写入取证结果")
            for path in stage.iterdir():
                path.replace(work / path.name)
            changes = dict(profile=profile)
            if deps["deferred"]:
                changes["deferredDependencies"] = payload["dependencies"]
            return (changes, payload), None
    except MISS as exc:
        LOG.warning("完整取证缓存未命中: %s", exc)
        return None, f"恢复失败 · {exc}"
