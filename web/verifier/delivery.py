"""Publish only the implementations proved again from the actual delivered tree."""

from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from elftools.common.exceptions import ELFError

import rebuild
import project_layout
from layout_align import auxiliary_files
from stage_runtime import read_json, write_json
from verifier import isolate, layouts, navigation, static_init
from verify_boundaries import audit, key, replay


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


def _materialize(source, dest, spec, defs, exact, whole, memory, layout, original, units):
    locations, isolated = isolate.materialize(source, dest, spec["inputs"], defs, exact, whole=whole)
    if not whole:
        layouts.guard_records(dest, spec["inputs"], layout, exact, original=original, profile=spec.get("profile"))
        removed = static_init.isolate(dest, spec["inputs"], spec.get("profile", {}), units, exact)
        if removed:
            k, location = removed
            locations[k] = location
            isolated.append(dict(location, key=k, name="static initialization"))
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


def export(original, source, dest, info, report, env, *, whole=False, files=()):
    """Create a new directory, leaving the search candidate and all evidence untouched."""
    units = info["units"]
    rows = {u["key"]: u for u in report.get("units", ())[: len(units)]}
    blockers = {key(u): blocker(rows.get(key(u))) for u in units}
    exact = {key(u) for u in units if rows.get(key(u), {}).get("object_exact") is True}
    observations = layouts.collect(original, units)
    dest.mkdir(parents=True)
    ledger = dict(schema=1, originalSha256=rebuild.digest(original), wholeLibrary=whole)
    proofs, locations, isolated = {}, {}, []
    try:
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
        try:
            defs, groups = isolate.index(source, files, spec.get("profile", {}), units, info["language"])
        except ValueError:
            if not whole:
                raise
            # E.g. an uneditable template in an already proven complete library.
            defs, groups = [], {}
        mapped = {d.symbol for d in defs}
        if not whole:
            for u in units:
                k = key(u)
                if k in exact and k not in mapped and not u["name"].startswith(isolate.GENERATED):
                    exact.remove(k)
                    blockers[k] = "UNMAPPED_SOURCE"
        # Shrink monotonically. A stub can change inlining, template emission,
        # or a relocation in a previously accepted caller.
        while True:
            memory, layout = layouts.render(observations, units, exact, groups)
            locations, isolated = _materialize(source, dest, spec, defs, exact, whole, memory, layout, original, units)
            with TemporaryDirectory() as temp:
                output = Path(temp)
                receipt = replay(dest, output, env)
                if whole and receipt["sha256"] != rebuild.digest(source / "candidate.so"):
                    raise ValueError("交付工程与整库终审结果不一致")
                proofs = audit(original, output, units, exact, partial=not whole)
                ledger["replay"] = receipt
            lost = exact - proofs.keys()
            if not lost:
                break
            for k in lost:
                blockers[k] = "OBJECT_REPLAY_MISMATCH"
            exact -= lost
        ledger["manifestSha256"] = rebuild.digest(dest / "build-manifest.json")
        # A successful whole TU may contain constructs the partial isolator
        # does not edit. Resolve unambiguous bodies for navigation separately.
        if whole and len(locations) < len(units):
            extra = navigation.locations(dest, units, spec.get("profile", {}))
            locations = {**extra, **locations}
    except (ValueError, OSError, KeyError, ELFError, subprocess.SubprocessError) as exc:
        if whole:
            # Whole-library verification already ran. Do not turn a partial
            # audit failure into an unverified alternative to the passed build.
            raise
        shutil.rmtree(dest)
        dest.mkdir()
        _references(source, dest, files)
        for k in exact:
            blockers[k] = "ISOLATION_FAILED"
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
            diffs[k] = rows.get(k, dict(assembly=u.get("asm", "")))
        entries.append(entry)
    ledger.update(exact=len(proofs), total=len(entries), functions=entries, isolated=isolated, memory=layout)
    write_json(dest / "boundaries.json", ledger)
    if diffs:
        write_json(dest / "differences.json", diffs)
    return ledger
