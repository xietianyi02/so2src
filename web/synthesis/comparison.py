"""Read-only classification of a completed comparison. Never changes an acceptance decision."""
from collections import defaultdict
from hashlib import sha256

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from iced_x86 import FlowControl

import elf_verify
from function_diff import decode
import obj_verify
import run_metrics
import source_batches
from synthesis import versions


def _instructions(path):
    segments, _, plans = elf_verify._read_layout(path)
    return {pc: code for pc, code, _, valid, kind in elf_verify.mapped_rows(
        segments, elf_verify.data_ranges(path), plans) if valid and kind == "instruction"}


def _split(original, candidate, rows, report):
    old, new = _instructions(original), _instructions(candidate)
    equal = {pc for pc, raw in old.items() if new.get(pc) == raw}
    if len(old) != report["originalInstructions"] or len(equal) != report["instructions"]:
        raise ValueError("inconsistent instruction denominator")
    groups = {"initialization": [], "ordinary": [], "runtimeAndUnassigned": []}
    intervals = []
    for row in rows:
        name = "initialization" if source_batches.compiler_init(row["name"]) else "ordinary"
        groups[name].append(row)
        start = int(row["address"], 16)
        intervals.append((start, start + row["originalBytes"], name))
    # Visit each original instruction exactly once, including aliases and runtime code.
    totals = defaultdict(int)
    matches = defaultdict(int)
    pending = sorted(intervals, reverse=True)
    end = defaultdict(int)
    for pc in old:
        while pending and pending[-1][0] <= pc:
            _, stop, name = pending.pop()
            end[name] = max(stop, end[name])
        owner = next((n for n in groups if pc < end[n]), "runtimeAndUnassigned")
        totals[owner] += 1
        matches[owner] += int(pc in equal)
    return {name: dict(functions=len(group), objectExact=sum(bool(r.get("object_exact")) for r in group),
                       differentObjects=[r["key"] for r in group if not r.get("object_exact")],
                       moved=[r["key"] for r in group if r.get("addressDelta")],
                       originalInstructions=totals[name], matchedInstructions=matches[name],
                       differentInstructions=totals[name]-matches[name]) for name, group in groups.items()}


def _sites(image, row, *, original):
    address = row["address"] if original else row.get("candidateAddress")
    if not address:
        return {}
    base = int(address, 16)
    sec, pos = image.locate(base)
    if sec is None:
        return {}
    size = row["originalBytes" if original else "candidateBytes"]
    sites = {}
    for offset, item in (decode(image.data(sec)[pos:pos+size], base) or {}).items():
        if (item.target is None or base <= item.target < base+size or not item.field
                or item.insn.flow_control not in (FlowControl.CALL, FlowControl.INDIRECT_CALL,
                                                  FlowControl.UNCONDITIONAL_BRANCH, FlowControl.INDIRECT_BRANCH)):
            continue
        target = image.original_target(item)
        if target and target[0] in ("function", "got", "plt"):
            sites[offset] = dict(pc=hex(item.insn.ip), target=target, destination=hex(item.target),
                                 field=hex(offset + item.field[0]), encoding=item.raw.hex())
    return sites


def _shared(original, candidate, rows, units):
    by_target = defaultdict(list)
    with original.open("rb") as a, candidate.open("rb") as b:
        left = obj_verify.Image(ELFFile(a), units)
        right = obj_verify.Image(ELFFile(b), elf_verify.inspect(candidate)["units"])
        for row in rows:
            before, after = _sites(left, row, original=True), _sites(right, row, original=False)
            rels = {r["offset"]: r for r in row.get("object", {}).get("relocations", ())}
            for pos in sorted(before.keys() | after.keys()):
                old, new = before.get(pos), after.get(pos)
                rel = rels.get(new["field"]) if new else None
                issues = []
                if not old or not new:
                    issues.append("unpaired-site")
                elif old["target"] != new["target"]:
                    issues.append("target-or-binding")
                elif old["encoding"] != new["encoding"] or old["destination"] != new["destination"]:
                    issues.append("linked-displacement-or-address")
                if rel and not rel["equal"]:
                    issues.append("object-relocation")
                by_target[(old or new)["target"][1]].append(
                    dict(key=row["key"], offset=hex(pos), original=old, candidate=new, relocation=rel, issues=issues))
    shared = {k: v for k, v in sorted(by_target.items()) if len({s["key"] for s in v}) > 1}
    diff = {k: [s for s in v if s["issues"]] for k, v in shared.items() if any(s["issues"] for s in v)}
    return dict(targets=len(shared), sites=sum(map(len, shared.values())),
                differentSites=sum(map(len, diff.values())), differences=diff)


def _sections(path, names):
    result = {}
    with path.open("rb") as stream:
        for section in ELFFile(stream).iter_sections():
            if section.name in names and section["sh_flags"] & 2:
                result[section.name] = dict(address=hex(section["sh_addr"]), size=section["sh_size"],
                    flags=section["sh_flags"], sha256=(None if section["sh_type"] == "SHT_NOBITS"
                                                      else sha256(section.data()).hexdigest()))
    return result


def groups(original, candidate, units, report):
    rows = report["units"][:len(units)]
    try:
        split = _split(original, candidate, rows, report)
        checks = report["dataChecks"]
        differences = {k for k, equal in checks["sections"].items() if not equal}
        old, new = _sections(original, differences), _sections(candidate, differences)
        data = dict(sections=checks["sections"], relocationsEqual=checks["relocationsEqual"],
                    originalRelocations=checks["originalRelocations"], candidateRelocations=checks["candidateRelocations"],
                    differences={k: dict(original=old.get(k), candidate=new.get(k)) for k in sorted(differences)})
        return dict(**split, sharedCalls=_shared(original, candidate, rows, units), loadedData=data)
    except (OSError, ValueError, KeyError, ELFError, IndexError) as exc:
        # A diagnostic cannot grant or revoke verifier evidence.
        return dict(unavailable=str(exc)[:512])


def orders(work, folder, plan, mapping, settings, rows):
    """Measure each ordering separately. A section can contain multiple functions."""
    generated = [e["functions"] for e in run_metrics._rows(work / "cluster-ledger.jsonl")
                 if e.get("action") == "definitions"]
    definitions, emission = {}, {}
    for tu in plan:
        path = tu["source"]
        definitions[path] = [k for k, v in sorted(mapping["functions"].items(), key=lambda p: p[1]["span"])
                             if v["file"] == path]
        obj = folder / tu["object"]
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            sections = defaultdict(list)
            for symbol in symbols.iter_symbols() if symbols else ():
                section = symbol["st_shndx"]
                if isinstance(section, int) and symbol["st_info"]["type"] == "STT_FUNC":
                    sections[section].append((symbol["st_value"], symbol.name))
            emission[tu["object"]] = dict(sha256=versions.version(obj), sections=[
                dict(index=i, name=elf.get_section(i).name, functions=[n for _, n in sorted(symbols)])
                for i, symbols in sorted(sections.items())])
    inputs = settings.get("layout", {}).get("objects", [tu["object"] for tu in plan])
    linked = sorted((int(r["candidateAddress"], 16), r["key"]) for r in rows if r.get("candidateAddress"))
    return dict(generation=generated, definitions=definitions, emission=emission, linkInputs=inputs,
                linkedFunctions=[key for _, key in linked])
