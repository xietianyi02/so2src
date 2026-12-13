"""Read-only diagnostics for stalled candidates. This module never exports proofs."""
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from elftools.common.exceptions import ELFError

from elf_verify import compare_with_functions
import run_metrics
from stage_runtime import read_json
from synthesis import isolation_slots
from verifier import consumers, delivery, isolate, layouts, static_init
from verify_boundaries import replay


def _prepare(job, root):
    source = root / "source"
    source.mkdir()
    for name in (*job.runner.export_files(job.prior), "toolchain.json", "linked.json"):
        path = job.prior / name
        if path.resolve() != job.prior.resolve() / name or not path.is_file():
            raise ValueError("untrusted precheck input " + name)
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
    if job.linked:
        libraries = job.runner.library_dir(job.prior)
        (root / "dependencies").mkdir()
        for name in job.linked:
            if Path(name).name != name or name in (".", ".."):
                raise ValueError("invalid precheck library")
            shutil.copyfile(libraries / name, root / "dependencies" / name)
    env = job.runner.package_inputs(job.state, source)
    return source, env, read_json(source / "build-manifest.json")


def _diagnose(job, root, issues):
    source, env, spec = _prepare(job, root)
    files = list(spec["inputs"])
    profile = spec["profile"]
    plan, units = job.project, job.units
    facts = consumers.scan(source, files, profile, units, plan)
    defs, groups = isolate.index(source, files, profile, units, job.info["language"], facts=facts)
    selected = set(job.frozen)
    observations = layouts.collect(job.original, units)
    _, layout = layouts.render(observations, units, selected, groups)
    assessment = layouts.guard_records(source, layout, selected, original=job.original,
                                       profile=profile, plan=plan, facts=facts)
    for failure in assessment.unproven:
        paths = consumers.users(facts, failure["record"], calls="inline")
        if failure["classification"] == "RECORD_LAYOUT_CONFLICT":
            # Pointer arithmetic need not leave a MemberExpr. Join its
            # original accesses to the canonical argument group, never to a
            # type name alone. This is scheduling evidence only.
            for view in layout["views"]:
                if view["scope"] not in failure["views"]:
                    continue
                for src in view["sources"]:
                    if src["fields"]:
                        paths.setdefault(src["key"], [dict(kind="original-access", argument=src["argument"],
                            scope=view["scope"], evidence=src["fields"])])
        issues.append(dict(stage="layout", reason=failure["classification"], consumers=sorted(paths),
                           uses=paths, **failure))
        selected.difference_update(paths)
    if not selected:
        return
    effects = (static_init.effects_for(job.original, units)
               if any(u["name"].startswith(static_init.INITIALIZERS) for u in units) else {})
    init = static_init.analyze(source, files, units, selected, plan, facts, original=job.original,
                               effects=effects, definitions=defs)
    problems = dict(init.blocked)
    if not problems:
        problems.update(delivery._preflight(source, env, init.storage, job.work))
    for key, problem in problems.items():
        issues.append(dict(stage="storage", reason=problem["blocker"], consumers=[key], constraint=problem))
    if problems:
        return
    dest = root / "traps"
    dest.mkdir()
    memory, _ = layouts.render(observations, units, selected, groups)
    _, traps = delivery._materialize(source, dest, spec, defs, selected, False, memory, assessment, init)
    output = root / "objects"
    output.mkdir()
    with run_metrics.replay_trial(job.work, "precheck", len(plan)):
        replay(dest, output, env)
    issues.extend(isolation_slots.conflicts(output, plan, units, selected, init))
    after = compare_with_functions(job.original, output / "candidate.so", units, object_path=output / "candidate.o")
    rows = {r["key"]: r for r in after["units"][:len(units)]}
    lost = {k for k in selected if not rows.get(k, {}).get("object_exact")}
    omitted = isolate.omitted_inline(output, plan, defs, lost)
    for key in sorted(lost):
        row = rows.get(key, {})
        before = job.rows[key].get("object", {})
        obj = row.get("object", {})
        dependencies = [e for e in job.graph["edges"] if e["to"] == "func:" + key
                        and e["kind"] in ("cleanup", "inline", "call", "tail-jump")]
        inlined = sorted({k for uid, f in facts["functions"].items() if f.get("key") and f["key"] not in selected
                          and key in consumers.users(facts, uid, calls=True) for k in f["keys"]})
        issues.append(dict(stage="isolation", reason="ISOLATION_OBJECT_CHANGED", consumers=[key],
                           affectedProviders=inlined,
                           omittedInline=key in omitted, traps=[t.get("key") for t in traps],
                           providers=sorted({d["from"] for d in dependencies}),
                           beforeSha256=run_metrics.identity(before), afterSha256=run_metrics.identity(obj),
                           matchedBefore=before.get("matchedInstructions"), matchedAfter=obj.get("matchedInstructions"),
                           classification=row.get("classification"), relocationFailures=[
                               r for r in obj.get("relocations", ()) if not r["equal"]][:12]))
    for key, problem in static_init.storage_errors(output, init.storage).items():
        issues.append(dict(stage="storage", reason=problem["blocker"], consumers=[key], constraint=problem))


def diagnose(job):
    issues = []
    try:
        with TemporaryDirectory(dir=job.work, prefix="precheck-") as tmp:
            _diagnose(job, Path(tmp), issues)
    except (ValueError, OSError, KeyError, ELFError, subprocess.SubprocessError, consumers.LibClangABIError) as exc:
        issues.append(dict(stage="precheck", reason="UNRESOLVED_PRECHECK", unknown=str(exc)[:1000], consumers=[]))
    return issues
