"""Recompile a closed set of TUs, and recheck the entire linked candidate."""
from copy import deepcopy
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from elf_verify import compare_with_functions, dynamic_contract, load_data_checks
from function_repair import quality, improves
import layout_align
import obj_verify
from permuter import placement
import project_layout
import run_metrics
from source_safety import safe_source
from stage_runtime import read_json
from synthesis import graph_objects, linked_checks, versions
from synthesis.action_ledger import writes
from verifier import consumers


def configuration(settings):
    return dict(flags=settings["selectedFlags"], ldflags=settings.get("ldflags", []), layout=settings.get("layout", {}))


def _compile_inputs(config, tu):
    """Everything read by an individual compiler invocation, excluding pure linker switches."""
    layout = config.get("layout", {})
    name = tu["object"]
    helper = layout_align.helper_name(name, tu["language"])
    return (config["flags"], layout.get("unitFlags", {}).get(name, []), layout.get("pool"),
            layout.get("helpers", {}).get(helper), layout.get("helperMode", {}).get(helper))


def owners(facts, changes):
    """Affected semantic consumers, not every holder of an opaque pointer."""
    result = set()
    for part in ("records", "functions", "globals"):
        for uid, node in facts.get(part, {}).items():
            span = node.get("span")
            for edit in changes:
                lo, hi = edit["span"]
                if node.get("file") == edit["file"] and (not span or lo < span[1] and hi >= span[0]):
                    result.update(consumers.users(facts, uid, calls="inline", writes=True))
                    break
    return result


def affected(project, graph, facts, receipt, base, trial, config, proposed):
    """Use .d for physical reads, AST and original provider edges for semantic uses."""
    changes = writes(base, trial)
    changed_files = {r["file"] for r in changes}
    keys = owners(facts, changes)
    if graph and keys:
        # Direct calls through an unchanged, externally linked signature need
        # relinking only. Their actual declaration reads are covered by .d.
        keys.update(graph_objects.dependents(graph, keys, declarations=True, implementation_only=True))
    files = {graph["entities"]["func:" + key]["tu"] for key in keys if "func:" + key in graph["entities"]}
    reasons = {}
    for tu in project:
        file = tu["source"]
        dep = receipt.get("dependencies", {}).get(file)
        why = []
        if not dep or not dep.get("complete") or not receipt.get("objects", {}).get(file):
            why.append("unverified-inputs")
        elif reads := set(dep["local"]) & changed_files:
            why.extend(sorted(reads))
        if file in files:
            why.append("consumer")
        if _compile_inputs(config, tu) != _compile_inputs(proposed, tu):
            why.append("compiler-inputs")
        if not facts and changed_files:
            why.append("incomplete-consumer-index")
        if why:
            reasons[file] = why
    return dict(translationUnits=sorted(reasons), reasons=reasons, consumers=sorted(keys),
                reused=sorted(t["source"] for t in project if t["source"] not in reasons),
                relink=True, recheck="all-original-functions")


def _copy_verified(prior, folder, tu, receipt, trial):
    name = tu["source"]
    dep = receipt["dependencies"][name]
    obj = tu["object"]
    path = Path(obj).with_suffix(".d")
    if not dep["complete"] or any((k not in trial and k != "layout-pool.h") or versions.version(folder / k) != v
                                  for k, v in dep["local"].items()):
        raise ValueError("unverified sibling source or header")
    for file, expected in ((obj, receipt["objects"][name]), (path, dep["sha256"])):
        if (prior / file).is_symlink() or versions.version(prior / file) != expected:
            raise ValueError("stale sibling object or depfile")
        shutil.copyfile(prior / file, folder / file)
        if versions.version(folder / file) != expected:
            raise ValueError("sibling changed during copy")


def rebuild(runner, state, work, prior, folder, info, source, settings, linked, receipt, scope, *, phase,
            before_link=None):
    """The search and the selected-attempt rebuild follow the same rules."""
    project = info["translationUnits"]
    profile = dict(state["profile"], ldflags=settings["ldflags"], layout=settings.get("layout", {}))
    if project_layout.draft(folder) != source:
        raise ValueError("stale trial files")
    layout_align.materialize(folder, profile["layout"])
    if scope["reused"] and versions.compiled(work, prior) != receipt:
        raise ValueError("stale build inputs")
    compiled, reused = set(scope["translationUnits"]), set(scope["reused"])
    if compiled & reused or compiled | reused != {t["source"] for t in project}:
        raise ValueError("incomplete or overlapping build scope")
    if reused:
        old = configuration(read_json(prior / "toolchain.json"))
        if any(_compile_inputs(old, tu) != _compile_inputs(settings, tu) for tu in project if tu["source"] in reused):
            raise ValueError("unverified sibling compiler options")
    args = (folder, info["soname"], state.get("opt", "-O2"), state.get("language", "c"),
            state.get("framePointer", False), linked, profile, settings["flags"],
            runner.library_dir(prior), info["dependencies"])
    kwargs = dict(project=project, metrics_dir=work, measurement_phase=phase)
    logs = []
    for tu in project:
        if tu["source"] in scope["reused"]:
            _copy_verified(prior, folder, tu, receipt, source)
    targets = ([t["object"] for t in project if t["source"] in scope["translationUnits"]]
               if scope["reused"] else [None])
    for obj in targets:
        logs.extend(runner.build_files(*args, stage="object", target_object=obj, **kwargs))
        if logs[-1]["code"]:
            return logs
    if before_link:
        before_link()
    logs.extend(runner.build_files(*args, stage="link", **kwargs))
    return logs


def measured(original, folder, units):
    path = folder / "candidate.so"
    result = compare_with_functions(original, path, units, object_path=folder / "candidate.o")
    before, after = dynamic_contract(original), dynamic_contract(path)
    result["abiEqual"] = before == after
    result["abiDifferences"] = {k: dict(original=before[k], candidate=after[k]) for k in before if before[k] != after[k]}
    result["dataChecks"] = load_data_checks(original, path)
    result["candidateSha256"] = versions.version(path)
    return result


def lost(rows, frozen):
    return sorted(k for k in frozen if rows.get(k, {}).get("object_exact") is not True)


class Rejected(ValueError):
    def __init__(self, diagnostic):
        self.diagnostic = diagnostic
        super().__init__(str(diagnostic))


class Trials:
    def __init__(self, repair):
        self.job = repair

    def scope(self, source, options):
        job = self.job
        scope = affected(job.project, job.graph, job.facts, job.receipt, job.raw, source, job.config, options)
        scope["frozen"] = sorted(job.frozen)
        return scope

    def measure(self, source, options, target=None, *, baseline=None, phase="repair", collect=False,
                action=None, inspect=None, force=(), loss_scope=None):
        """Discard every temporary tree. Only an explicitly selected patch can become an attempt."""
        job = self.job
        job.requests.confirm()
        settings = deepcopy(options)
        place = settings.pop("placeInputs", False)
        settings.pop("linkOnly", False)
        scope = self.scope(source, settings)
        if force:
            scope["translationUnits"] = sorted(set(scope["translationUnits"]) | set(force))
            scope["reused"] = sorted(set(scope["reused"]) - set(force))
        if action:
            action.details.update(verificationScope=scope, writeSet=writes(job.raw, source))
        invalid = {k for k in job.frozen if job.graph["entities"]["func:" + k]["tu"] in scope["translationUnits"]}
        trial_id = run_metrics.identity([project_layout.fingerprint(source), settings])
        run_metrics.schedule(job.work, "trial-invalidation", turn=job.turn, previous=job.requests.version,
                             candidate=trial_id, invalidated=sorted(invalid), scope=scope,
                             anchorProofs={k: a["proofSha256"] for k, a in job.requests.anchors.items.items()
                                           if k in invalid})
        # An immutable baseline retains its own index on rejection. No proof
        # is carried into this trial, even if the containing .o was reused.
        evidence = {}

        def before_link():
            if place and not placement.place(job.original, folder, job.project, settings,
                    continuous=layout_align.preserves_contiguous(job.config, settings, job.project)):
                raise Rejected(dict(stage="object", reason="no-placeable-input"))
            if target or collect:
                selected = set(job.rows) if collect else job.frozen | {target}
                objects = obj_verify.probe(job.original, folder / "candidate.o", job.units, selected)
                broken = lost(objects, job.frozen)
                evidence.update(objectLosses=broken)
                if loss_scope is not None and not set(broken) <= loss_scope:
                    raise Rejected(dict(stage="object", reason="outside-consumer-closure", brokenFrozen=broken))
                if collect:
                    evidence.update(objectDigests={t["source"]: versions.version(folder / t["object"])
                                                   for t in job.project},
                                    objectPasses=sorted(k for k, row in objects.items() if row["object_exact"]))
                diagnostic = dict(stage="object", brokenFrozen=broken)
                if target and not collect:
                    row = objects.get(target)
                    if not row:
                        raise Rejected(dict(diagnostic, reason="unpaired-object"))
                    score = quality(dict(job.rows[target], object=row, object_exact=row["object_exact"]))
                    diagnostic.update(target=target, objectQuality=score,
                                      objectImproved=improves(baseline or quality(job.rows[target]), score))
                    if not diagnostic["objectImproved"]:
                        raise Rejected(dict(diagnostic, reason="no-object-improvement"))
                if broken and not collect:
                    raise Rejected(diagnostic)

        try:
            policy = project_layout.source_policy(job.project)
            for tu in job.project:
                for file in (tu["header"], *tu.get("extraHeaders", ())):
                    if source[file] != job.raw[file]:
                        safe_source(source[file].decode(), language=tu["language"], declarations=True, **policy)
            with TemporaryDirectory(dir=job.work, prefix="trial-") as tmp:
                folder = Path(tmp)
                project_layout.materialize(folder, source, job.project)
                logs = rebuild(job.runner, job.state, job.work, job.prior, folder, job.info, source, settings,
                               job.linked, job.receipt, scope, phase=phase, before_link=before_link)
                if logs[-1]["code"]:
                    raise Rejected(dict(stage="build", reason=logs[-1]["stderr"][-1500:]))
                report = measured(job.original, folder, job.units)
                rows = {v["key"]: v for v in report["units"][:len(job.units)]}
                broken = lost(rows, job.frozen)
                failures = linked_checks.failures(job.original, folder / "candidate.so", job.units, report)
                if failures:
                    raise Rejected(dict(stage="linked", reason="linked-proof-conflict", failures=failures,
                                        brokenFrozen=sorted(set(failures) & job.frozen)))
                evidence.update(linkedChecks=True)
                evidence.update(linkedLosses=broken)
                if loss_scope is not None and not set(broken) <= loss_scope:
                    raise Rejected(dict(stage="linked", reason="outside-consumer-closure", brokenFrozen=broken))
                if broken and not collect:
                    raise Rejected(dict(stage="linked", brokenFrozen=broken))
                if inspect:
                    inspect(folder, report)
                if collect:
                    current = {t["source"]: versions.version(folder / t["object"]) for t in job.project}
                    if (current != evidence["objectDigests"] or project_layout.draft(folder) != source or
                            versions.version(folder / "candidate.so") != report["candidateSha256"] or
                            set(evidence["objectPasses"]) != {k for k, row in rows.items() if row.get("object_exact")}):
                        raise Rejected(dict(stage="linked", reason="inconsistent-objects-or-inputs"))
                report["trial"] = dict(evidence, scope=scope, settings=settings, safetyChecked=True,
                                       snapshotSha256=project_layout.fingerprint(source))
                job.requests.confirm()
                return report, None
        except ValueError as exc:
            error = exc.diagnostic if isinstance(exc, Rejected) else dict(stage="trial", reason=str(exc)[:800])
            if error.get("brokenFrozen"):
                run_metrics.record(job.work, "frozen", turn=job.turn, functions=error["brokenFrozen"],
                                   stage=error["stage"], phase=phase, diagnostic=error)
            return None, error
