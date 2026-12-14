"""Publish only the implementations proved again from the actual delivered tree."""

from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from elftools.common.exceptions import ELFError

import rebuild
import run_metrics
import project_layout
from layout_align import auxiliary_files
from stage_runtime import read_json, write_json
from verifier import consumers, isolate, layouts, load_barriers, navigation, opaque, record_bounds, static_init
from verify_boundaries import UnisolatedDefinition, audit, key, replay, require_load_traps, unclaimed_startup


def blocker(row):
    if not row:
        return "NO_CANDIDATE"
    if row.get("classification") == "contains-data":
        return "MIXED_CODE_DATA"
    obj = row.get("object")
    if not obj:
        return "NO_UNIQUE_OBJECT"
    if any(not r["equal"] and r["original"] is not None for r in obj.get("relocations", ())):
        return "RELOCATION_IDENTITY"
    if obj.get("byteLengthDelta"):
        return "LENGTH_MISMATCH"
    if any(not r["equal"] for r in obj.get("relocations", ())):
        return "UNRESOLVED_REFERENCE"
    return "INSTRUCTION_ENCODING"


def _materialize(source, dest, spec, defs, exact, whole, memory, assessment, initializers, retain=(), *, barriers=None):
    # Rebuild from the same immutable, hash-checked candidate after every
    # contraction. No stale header or previously isolated excerpt may survive.
    if any(dest.iterdir()):
        shutil.rmtree(dest)
        dest.mkdir()
    patches = {f: list(edits) for f, edits in assessment.patches.items()}
    for name, edits in initializers.patches.items():
        patches.setdefault(name, []).extend(edits)
    locations, isolated = isolate.materialize(source, dest, spec["inputs"], defs, exact,
                                              whole=whole, patches=patches, helpers=initializers.helpers, retain=retain)
    if not whole:
        for k, location in static_init.finish(dest, initializers, barriers=barriers):
            if k is not None:
                locations[k] = location
            isolated.append(dict(location, key=k, name="static initialization"))
        layouts.forward_unused(dest, assessment, rebuild.project_units(dest), spec["profile"])
    header = dest / layouts.HEADER
    header.parent.mkdir(exist_ok=True)
    header.write_text(memory)
    names = [*spec["inputs"], layouts.HEADER]
    # Compile the opaque views in the delivered TU. Append to preserve source
    # coordinates and __LINE__ in the original declarations.
    plan = rebuild.project_units(dest)
    if plan:
        project = read_json(dest / "project.json")
        project["units"][0].setdefault("extraHeaders", []).append(layouts.HEADER)
        write_json(dest / "project.json", project)
        if "CMakeLists.txt" in names:
            (dest / "CMakeLists.txt").write_text(project_layout.cmake(project["units"], auxiliary_files(dest)))
        target = dest / plan[0]["header"]
        include = header.name
    else:
        target = dest / "candidate.c"
        include = layouts.HEADER
    with target.open("a") as out:
        out.write(f'\n#include "{include}"\n')
    manifest = dict(spec, inputs={n: rebuild.digest(dest / n) for n in names})
    write_json(dest / "build-manifest.json", manifest)
    shutil.copyfile(rebuild.__file__, dest / "rebuild.py")
    return locations, isolated


def _references(source, dest, files):
    for name in files:
        if (
            rebuild.valid_input(name)
            and name.endswith((".c", ".cpp", ".h", ".hpp"))
            and (source / name).is_file()
            and (source / name).resolve() == source.resolve() / name
        ):
            target = dest / "unrecovered" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, target)
            if name.startswith("src/") or name == "candidate.c":
                stub = dest / name
                stub.parent.mkdir(parents=True, exist_ok=True)
                stub.write_text('#error "UNRECOVERED: no independently verified build"\n')


def _consumed(facts, assessment, exact, *, calls="inline"):
    lost = {}
    for failure in assessment.unproven:
        paths = consumers.users(facts, failure["record"], calls=calls)
        affected = sorted(paths.keys() & exact)
        for k in affected:
            cause = dict(type=failure["type"], record=failure["record"], classification=failure["classification"],
                         file=failure["file"], line=failure["line"], uses=paths[k])
            if k in lost:
                lost[k].setdefault("otherLayouts", []).append(cause)
            else:
                lost[k] = dict(blocker="UNPROVEN_RECORD_LAYOUT", **cause)
    return lost


def _preflight(source, env, storage, work):
    # Never trust an imported candidate.o. Rebuild the entire unedited input
    # before relying on a storage symbol's linkage, alignment or visibility.
    if not storage:
        return {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        with run_metrics.replay_trial(work, "storage", len(rebuild.project_units(source)) or 1):
            replay(source, folder, env)
        return static_init.storage_errors(folder, storage, before=True)


def export(original, source, dest, info, report, env, *, whole=False, files=(), metrics_dir=None):
    """Create a new directory, leaving the search candidate and all evidence untouched."""
    units = info["units"]
    rows = {u["key"]: u for u in report.get("units", ())[: len(units)]}
    blockers = {key(u): blocker(rows.get(key(u))) for u in units}
    exact = {key(u) for u in units if rows.get(key(u), {}).get("object_exact") is True}
    observations = layouts.collect(original, units)
    dest.mkdir(parents=True)
    ledger = dict(schema=1, originalSha256=rebuild.digest(original), wholeLibrary=whole)
    proofs, locations, isolated = {}, {}, []
    ledger.update(candidateObjects=len(exact), demotions=[], loadTraps=[], isolationRounds=[])
    details = {}

    def retract(issues):
        lost = exact & issues.keys()
        for symbol in sorted(lost):
            issue = issues[symbol]
            blockers[symbol] = issue["blocker"]
            details[symbol] = issue
            ledger["demotions"].append(dict(issue, key=symbol))
        if lost:
            run_metrics.record(metrics_dir, "fallback", phase="isolation", reason="demotion", functions=sorted(lost))
        exact.difference_update(lost)
        return bool(lost)

    try:
        if not (source / "build-manifest.json").is_file():
            raise ValueError("候选没有生成构建清单，无法独立复验")
        spec = read_json(source / "build-manifest.json")
        files = list(spec["inputs"])
        for name, expected in spec["inputs"].items():
            if (
                not rebuild.valid_input(name)
                or (source / name).resolve() != source.resolve() / name
                or rebuild.digest(source / name) != expected
                or name == layouts.HEADER
            ):
                raise ValueError("候选输入摘要或路径异常 " + name)
        plan = rebuild.project_units(source) or [dict(source="candidate.c", language=info["language"],
                    object="candidate.o", addresses=[u["address"] for u in units])]
        profile = spec.get("profile", {})
        facts = None if whole else consumers.scan(source, files, profile, units, plan)
        if facts:
            ledger["libclang"] = facts["libclang"]
            ledger["functionStatics"] = facts["localStatics"]
            slots, unsafe = opaque.audit(original, info, plan, facts)
            if slots:
                ledger["opaqueSlots"] = slots
                retract(unsafe)
            unresolved = info.get("unprovenSystemTypes", {})
            if unresolved:
                ledger["unprovenSystemTypes"] = unresolved
                retract(consumers.unproven_system_users(facts, unresolved))
        try:
            defs, groups = isolate.index(source, files, profile, units, info["language"], facts=facts)
        except ValueError:
            if not whole:
                raise
            # E.g. an uneditable template in an already proven complete library.
            defs, groups = [], {}
        mapped = {k for d in defs for k in d.symbols}
        effects = {}
        if not whole:
            retract({key(u): dict(blocker="UNMAPPED_SOURCE") for u in units
                     if key(u) not in mapped and not u["name"].startswith(isolate.GENERATED)})
            if any(u["name"].startswith(static_init.INITIALIZERS) for u in units):
                effects = static_init.effects_for(original, units)
        # Each iteration either shrinks the target set, proves it afresh or
        # ends without a deliverable. A search result is only a nomination.
        while True:
            if not exact and not whole:
                raise ValueError("没有可独立复验的对象")
            memory, layout = layouts.render(observations, units, exact, groups)
            assessment = record_bounds.Assessment()
            init = static_init.Plan()
            if not whole:
                if retract({k: dict(blocker="INSEPARABLE_VARIANTS", file=d.file, keys=list(d.symbols))
                            for d in defs if set(d.symbols) - exact for k in d.symbols}):
                    continue
                assessment = layouts.guard_records(source, layout, exact, original=original,
                                                    profile=profile, plan=plan, facts=facts)
                if retract(_consumed(facts, assessment, exact)):
                    continue
                init = static_init.analyze(source, files, units, exact, plan, facts,
                                           original=original, effects=effects, definitions=defs)
                if retract(init.blocked) or retract(_preflight(source, env, init.storage, metrics_dir)):
                    continue
            load_traps = sorted({item["object"] for item in init.entries.values()})

            def prove(retain=(), *, barriers=None):
                loc, iso = _materialize(source, dest, spec, defs, exact, whole, memory, assessment, init, retain,
                                        barriers=barriers)
                with TemporaryDirectory() as temp:
                    output = Path(temp)
                    with run_metrics.replay_trial(metrics_dir, "delivery", len(plan)):
                        receipt = replay(dest, output, env)
                    if whole and receipt["sha256"] != rebuild.digest(source / "candidate.so"):
                        raise ValueError("交付工程与整库终审结果不一致")
                    trial = dict(selected=sorted(exact), sha256=receipt["sha256"], network=receipt["network"])
                    if retain:
                        trial["retainInline"] = sorted(retain)
                    ledger["isolationRounds"].append(trial)
                    try:
                        verified = audit(original, output, units, exact, partial=not whole)
                    except UnisolatedDefinition as exc:
                        trial["refused"] = exc.symbol
                        raise
                    if not whole:
                        required = set(load_traps) | unclaimed_startup(output, units, exact)
                        try:
                            require_load_traps(output, required)
                        except ValueError as exc:
                            # Only the extra generated registration is optional.
                            # Regenerate once from the sealed candidate, retaining
                            # all claims, stubs, archives and barrier obligations.
                            if barriers is not None:
                                raise
                            reuse = load_barriers.reusable(output, plan, units, exact, init, iso)
                            if not reuse:
                                raise
                            trial.update(refused=str(exc), retryWithExistingBarriers=sorted(reuse))
                            return prove(retain, barriers=reuse)
                        if barriers:
                            load_barriers.confirm(output, barriers)
                            trial["reusedBarriers"] = barriers
                    trial["proved"] = sorted(verified)
                    errors = static_init.storage_errors(output, init.storage)
                    omitted = (isolate.omitted_inline(output, plan, defs, exact - verified.keys())
                               if not whole and not retain else set())
                    return loc, iso, receipt, verified, errors, omitted

            try:
                locations, isolated, receipt, proofs, errors, omitted = prove()
            except UnisolatedDefinition as exc:
                # Retry only if we can actually shrink the set through an
                # observed alias or a relocation to the rejected helper.
                reason = "UNCLAIMED_OBJECT_ALIAS" if exc.coupled else "UNCLAIMED_HELPER_REFERENCE"
                if whole or not retract({k: dict(blocker=reason, object=exc.object, symbol=exc.symbol)
                                         for k in exc.coupled or exc.callers}):
                    raise
                continue
            if retract(errors):
                continue
            lost = exact - proofs.keys()
            if omitted and lost == omitted:
                # One emission-only retry. Accept only a complete fresh audit,
                # including every previously proved symbol and storage check.
                try:
                    loc, iso, retry, verified, errors, _ = prove(omitted)
                    if not errors and exact == verified.keys():
                        locations, isolated, receipt, proofs = loc, iso, retry, verified
                        lost.clear()
                except (ValueError, OSError, KeyError, ELFError, subprocess.SubprocessError) as exc:
                    ledger.setdefault("retentionFailures", []).append(dict(keys=sorted(omitted), error=str(exc)))
            elif omitted:
                # Reassess the omitted bodies after other mismatches contract.
                lost.difference_update(omitted)
            if not lost:
                layout.update(provenRecords=assessment.proven, unprovenRecords=assessment.unproven)
                ledger.update(replay=receipt, loadTraps=load_traps, initializers=init.entries,
                              isolatedObjects=init.objects, preservedStorage=init.storage)
                break
            # An ordinary call need not consume its callee's layout. Only
            # attach a transitive reason when a fresh audit really lost it.
            coupled = _consumed(facts, assessment, lost, calls=True)
            retract({k: coupled.get(k, dict(blocker="OBJECT_REPLAY_MISMATCH")) for k in lost})
        if whole or ledger.get("opaqueSlots"):
            slots = opaque.check(original, dest, info, read_json(dest / "build-manifest.json"),
                                 blockers if whole else proofs)
            if slots:
                ledger["opaqueSlots"] = slots
            else:
                ledger.pop("opaqueSlots", None)
        ledger["manifestSha256"] = rebuild.digest(dest / "build-manifest.json")
        # A successful whole TU may contain constructs the partial isolator
        # does not edit. Resolve unambiguous bodies for navigation separately.
        if whole and len(locations) < len(units):
            extra = navigation.locations(dest, units, spec.get("profile", {}))
            locations = {**extra, **locations}
    except (ValueError, OSError, KeyError, ELFError, subprocess.SubprocessError, consumers.LibClangABIError) as exc:
        if whole:
            # Whole-library verification already ran. Do not turn a partial
            # audit failure into an unverified alternative to the passed build.
            raise
        shutil.rmtree(dest)
        dest.mkdir()
        _references(source, dest, files)
        retract({k: dict(blocker="ISOLATION_FAILED", error=str(exc)) for k in exact})
        ledger["error"] = str(exc)
        ledger.pop("replay", None)
        proofs, locations, isolated = {}, {}, []
        memory, layout = layouts.render(observations, units, set(), {})
        (dest / "include").mkdir(exist_ok=True)
        (dest / layouts.HEADER).write_text(memory)
    entries, diffs = [], {}
    for u in units:
        k = key(u)
        entry = dict(key=k, name=u["name"], address=hex(u["address"]), size=u["size"], **locations.get(k, {}))
        if k in proofs:
            entry.update(status="EXACT_OBJECT", proof=proofs[k])
        elif whole:
            entry.update(status="EXACT_LIBRARY")
        else:
            entry.update(status="UNRECOVERED", blocker=blockers[k], differences="differences.json")
            if k in details:
                entry["evidence"] = details[k]
            diffs[k] = rows.get(k, dict(assembly=u.get("asm", "")))
        entries.append(entry)
    ledger.update(exact=len(proofs), total=len(entries), functions=entries, isolated=isolated, memory=layout)
    write_json(dest / "boundaries.json", ledger)
    if diffs:
        write_json(dest / "differences.json", diffs)
    return ledger
