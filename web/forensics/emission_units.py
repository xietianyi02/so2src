"""Distinguish separate function emission from a continuous TU using independent DWARF and ELF witnesses."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import pairwise

from elftools.common.exceptions import DWARFError, ELFError
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from iced_x86 import FlowControl

from function_diff import decode
from obj_verify import Image, PC32, PLT32
import project_layout


def _sequences(program):
    """A sequence spanning two functions is positive evidence *against* splitting that run."""
    if not program:
        return []
    start = previous = None
    intervals = []
    for entry in program.get_entries():
        row = entry.state
        if row is None:
            continue
        if previous is not None and row.address < previous:
            return []
        if row.end_sequence:
            if start is not None and row.address > start:
                intervals.append((start, row.address))
            start = previous = None
        else:
            if start is None:
                start = row.address
            previous = row.address
    return intervals if start is None else []


def _covered(intervals, bounds):
    lo, hi = bounds
    return [(a, b) for a, b in intervals if a < hi and lo < b] == [bounds]


def definition_ranks(original, units, graph, order):
    """Recover backend order within each CIE, leaving other positions intact.

    The linker can collect weak methods into their own sections, leaving
    strong bodies adjacent. The FDE stream still interleaves their emission.
    A forward call to a later weak definition may also initiate its emission
    at the end of the TU, instead of needing an explicit retention attribute.
    """
    from permuter.emission import _emission_order

    with original.open("rb") as stream:
        ranks = _emission_order(ELFFile(stream), units)
    by_key = {u.get("key", u["name"]): u for u in units}
    nodes = graph["entities"]
    callers, startup = defaultdict(set), defaultdict(set)
    for e in graph["edges"]:
        if (e["kind"] in ("call", "tail-jump") and e["confidence"] in ("confirmed", "preemptible")
                and e["evidenceRef"].get("encoding") == "plt"):
            callee, caller = nodes[e["from"]], nodes[e["to"]]
            if (callee["kind"] == caller["kind"] == "FuncNode" and callee.get("tu")
                    and callee["tu"] == caller.get("tu") and callee.get("weak")):
                callers[callee["key"]].add(caller["key"])
            if (callee["kind"] == "FuncNode" and caller["kind"] == "GlobalInitNode"
                    and callee.get("tu") and callee["tu"] == caller.get("tu")):
                startup[callee["tu"]].add(callee["key"])
    ordered, deferred, early = {}, {}, defaultdict(set)
    for file, keys in order.items():
        groups = defaultdict(list)
        for i, key in enumerate(keys):
            u = by_key[key]
            if u.get("cie") is not None and u["name"] in ranks:
                groups[u["cie"]].append(i)
        result = keys.copy()
        for positions in groups.values():
            old = [keys[i] for i in positions]
            new = sorted(old, key=lambda k: ranks[by_key[k]["name"]])
            strong = {k for k in old if not nodes["func:" + k].get("weak")}
            if [k for k in old if k in strong] != [k for k in new if k in strong]:
                continue
            emitted = set()
            for i, key in zip(positions, new, strict=True):
                result[i] = key
                if consumers := callers.get(key, set()) & emitted:
                    deferred[key] = consumers
                # A dynamic initializer can force early IR declarations of
                # the constructors it calls. An independent .init_array
                # routine seen earlier in the same CIE precedes that use.
                if (nodes["func:" + key].get("registrations") and not startup[file] & emitted
                        and startup[file].intersection(new) and key not in startup[file]):
                    early[file].add(key)
                emitted.add(key)
        ordered[file] = result
    return ordered, deferred, early


def independent_methods(cu, functions):
    """Identify weak C++ methods with an individual emission interval.

    Clang can put ordinary functions of a CU in one section and its
    inline definitions in separate COMDATs. Splitting the entire CU
    would also split the continuous run. Require precise coverage by
    both the CU ranges and the line program before trying ODR emission.
    """
    try:
        info = cu.dwarfinfo
        bounds = list(project_layout.ranges(cu.get_top_DIE(), info))
        sequences = _sequences(info.line_program_for_CU(cu))
        candidates = set(bounds).intersection(sequences)
        return {f["id"] for f in functions if f and f.get("weak") and f.get("memberOf")
                and f.get("cu") == cu.cu_offset and not f.get("aliases") and f.get("size")
                and (span := (f["address"], f["address"] + f["size"])) in candidates
                and _covered(bounds, span) and _covered(sequences, span)}
    except (DWARFError, ELFError, ValueError, KeyError, IndexError):
        return set()


def _groups(obj):
    """An alias at the same address occupies the same interval. COMDATs are already separable."""
    table = obj.get_section_by_name(".symtab")
    locations = defaultdict(lambda: defaultdict(set))
    for sym in table.iter_symbols() if table else ():
        index = sym["st_shndx"]
        if not isinstance(index, int) or sym["st_info"]["type"] != "STT_FUNC":
            continue
        section = obj.get_section(index)
        if section["sh_flags"] & SH_FLAGS.SHF_EXECINSTR and not section["sh_flags"] & SH_FLAGS.SHF_GROUP:
            locations[index][(sym["st_value"], sym["st_size"])].add(sym.name)
    return locations


def _placement_witness(image, index, intervals, rows, ranges, sequences):
    """Find an actual constraint on movement inside a *single* ET_REL input.

    A shifted image base, COMDATs and aliases do not justify splitting.
    A mixed CU may contain both independent sections and continuous runs.
    Keep the latter visible to the subsequent emission-order trial.
    """
    by_name = defaultdict(list)
    for row in rows:
        by_name[row["name"]].append(row)
    bodies = {}
    for (offset, size), aliases in sorted(intervals.items()):
        hits = [r for name in aliases for r in by_name[name]]
        if len(hits) == 1 and size and hits[0].get("candidateAddress"):
            row, = hits
            addr = int(row["address"], 16)
            bodies[offset] = (row, size, (addr, addr + row["originalBytes"]))
    if len(bodies) < 2:
        return
    starts = [bounds[0] for _, _, bounds in bodies.values()]
    if len(set(starts)) != len(starts):
        return
    independent = [r["key"] for r, _, b in bodies.values() if _covered(ranges, b) and _covered(sequences, b)]
    runs = [[lo, hi] for lo, hi in sequences
            if sum(lo <= a and b <= hi for _, _, (a, b) in bodies.values()) > 1]
    relations = []

    def constrain(kind, left, right, **details):
        a, _, first = bodies[left]
        b, _, second = bodies[right]
        # An independent third function cannot override affirmative evidence
        # for this pair in either DWARF table.
        if any(lo <= min(first[0], second[0]) and max(first[1], second[1]) <= hi
               for table in (ranges, sequences) for lo, hi in table):
            return False
        relations.append(dict(kind=kind, keys=[a["key"], b["key"]], symbols=[a["name"], b["name"]],
                              intervals=[list(first), list(second)], **details))
        return True

    inversion = None
    for left, right in pairwise(bodies):
        a, b = bodies[left][2][0], bodies[right][2][0]
        if a > b and constrain("order-inversion", left, right) and not inversion:
            inversion = [a, b]
    deltas = {off: int(r["candidateAddress"], 16) - a for off, (r, _, (a, _)) in bodies.items()
              if r["key"] in independent}
    for left, right in pairwise(deltas):
        if deltas[left] != deltas[right]:
            constrain("address-drift", left, right, deltas=[deltas[left], deltas[right]])
    code = image.data(index)
    calls = []
    for offset, (row, size, _) in bodies.items():
        if row.get("object_exact"):
            continue
        for pc, ins in (decode(code[offset:offset + size], offset) or {}).items():
            if (ins.insn.flow_control not in (FlowControl.CALL, FlowControl.UNCONDITIONAL_BRANCH)
                    or ins.target not in bodies or ins.target == offset or not ins.field):
                continue
            field = offset + pc + ins.field[0]
            if field not in image.relocations[index] and constrain("resolved-call", offset, ins.target, field=field):
                calls.append(dict(caller=row["key"], callee=bodies[ins.target][0]["key"], field=field))
    if relations:
        return dict(section=index, symbols=sorted(r["name"] for r, _, _ in bodies.values()),
                    independent=independent, continuousRuns=runs, orderInversion=inversion,
                    differentAddressDeltas=len(set(deltas.values())) > 1, resolvedLocalCalls=calls,
                    relations=relations)


def placement_evidence(job):
    """Permission to *compare* emission policies, never proof of a compiler flag."""
    if job.built.get("flagsKnown") or job.built["kind"] not in ("blink", "host"):
        return {}
    config = job.config
    specific = config.get("layout", {}).get("unitFlags", {})
    result = {}
    try:
        with job.original.open("rb") as stream:
            elf = ELFFile(stream)
            dwarf = elf.get_dwarf_info(follow_links=False) if elf.has_dwarf_info(strict=True) else None
            cus = {cu.cu_offset: cu for cu in dwarf.iter_CUs()} if dwarf else {}
            for tu in job.project:
                obj = tu["object"]
                flags = [*config["flags"], *tu.get("flags", ()), *specific.get(obj, ())]
                if {"-ffunction-sections", "-fno-function-sections"}.intersection(flags):
                    continue
                cu = cus.get(tu.get("cuOffset"))
                ranges = list(project_layout.ranges(cu.get_top_DIE(), dwarf)) if cu else []
                sequences = _sequences(dwarf.line_program_for_CU(cu)) if cu else []
                addresses = set(tu["addresses"])
                rows = [r for r in job.rows.values() if int(r["address"], 16) in addresses]
                with (job.prior / obj).open("rb") as file:
                    image = Image(ELFFile(file))
                    for index, spans in _groups(image.elf).items():
                        if len(spans) > 1 and (proof := _placement_witness(
                                image, index, spans, rows, ranges, sequences)):
                            result[obj] = dict(proof, file=tu["source"], cu=tu.get("cuOffset"))
                            break
    except (DWARFError, ELFError, OSError, ValueError, KeyError, IndexError):
        return {}
    return result


def _separated(image, groups, relation):
    spans = []
    for name in relation["symbols"]:
        entries = image.functions[name]
        if len(entries) != 1 or entries[0][0] not in groups:
            return False
        spans.append(entries[0])
    if len(spans) != 2 or spans[0][0] == spans[1][0]:
        return False
    if relation["kind"] != "resolved-call":
        return relation["kind"] in ("order-inversion", "address-drift")
    # In a combined trial the caller itself may have changed. Find the edge
    # again by its decoded relocation target, never by the old field offset.
    section, start, size = spans[0]
    for ins in (decode(image.data(section)[start:start+size], start) or {}).values():
        if not ins.field or ins.insn.flow_control not in (FlowControl.CALL, FlowControl.UNCONDITIONAL_BRANCH):
            continue
        field = ins.insn.ip + ins.field[0]
        ref = image.relocations[section].get(field)
        if ref and ref.kind in (PC32, PLT32):
            target = ref.value + ref.addend + ins.insn.next_ip - field
            if (ref.section, target) == spans[1][:2]:
                return True
    return False


def confirm_placement(folder, witnesses, *, details=None):
    """A split must release a specific witnessed constraint in each affected ET_REL."""
    for obj, evidence in witnesses.items():
        with (folder / obj).open("rb") as file:
            image = Image(ELFFile(file))
            groups = _groups(image.elf)
            indices = {index for index, spans in groups.items() for names in spans.values()
                       if names.intersection(evidence["symbols"])}
            confirmed = [r for r in evidence.get("relations", ()) if _separated(image, groups, r)]
            if details is not None:
                details[obj] = dict(groupSplit=len(indices) > 1, confirmedRelations=confirmed)
            if len(indices) < 2 or not confirmed:
                raise ValueError("unconfirmed-independent-placement")


def _probe(original, candidate, folder, tu, cu, dwarf, rows):
    ranges = list(project_layout.ranges(cu.get_top_DIE(), dwarf))
    sequences = _sequences(dwarf.line_program_for_CU(cu))
    if not ranges or not sequences:
        return
    with (folder / tu["object"]).open("rb") as f:
        obj = ELFFile(f)
        groups = _groups(obj)
        bodies, gaps = [], []
        for index, intervals in groups.items():
            if len(intervals) < 2:
                continue
            section = obj.get_section(index)
            code = section.data()
            previous = None
            for (position, size), aliases in sorted(intervals.items()):
                matches = [r for r in rows if r["name"] in aliases]
                if len(matches) != 1 or not size:
                    return
                row, = matches
                start = int(row["address"], 16)
                bounds = start, start + size
                if (row.get("object_exact") is not True or row["originalBytes"] != size
                        or row.get("candidateAddress") != row["address"] or row["encodingEqual"] is not True
                        or not _covered(ranges, bounds) or not _covered(sequences, bounds)):
                    return
                body = dict(key=row["key"], symbol=row["name"], section=index, offset=position,
                            cuRange=list(bounds), lineSequence=list(bounds))
                if previous:
                    lo = previous["cuRange"][1]
                    end = previous["offset"] + previous["cuRange"][1] - previous["cuRange"][0]
                    if start < lo or start - lo != position - end:
                        return
                    if start > lo:
                        padding = code[end:position]
                        expected = _read(original, lo, start)
                        if (not expected or expected == padding or _read(candidate, lo, start) != padding
                                or len(padding) != len(expected)):
                            return
                        gaps.append(dict(span=[lo, start], before=previous["key"], after=row["key"],
                                         originalSha256=sha256(expected).hexdigest(),
                                         continuousSha256=sha256(padding).hexdigest()))
                previous = body
                bodies.append(body)
    # Never infer an emission policy from a single boundary.
    if len(gaps) > 1:
        return dict(file=tu["source"], object=tu["object"], cu=cu.cu_offset, bodies=bodies, gaps=gaps)


def _read(elf, start, stop):
    offsets = list(elf.address_offsets(start, stop - start))
    if len(offsets) != 1:
        return
    elf.stream.seek(offsets[0])
    data = elf.stream.read(stop - start)
    if len(data) == stop - start:
        return data


def hypotheses(job):
    """No recipe changes for known flags, missing debug information, or a mismatched function order."""
    if job.built.get("flagsKnown") or job.previous.get("exact") or set(job.rows) != job.frozen:
        return
    options = job.config
    layout = options.get("layout", {})
    specific = layout.get("unitFlags", {})
    try:
        with job.original.open("rb") as a, (job.prior / "candidate.so").open("rb") as b:
            original, candidate = ELFFile(a), ELFFile(b)
            if not original.has_dwarf_info(strict=True):
                return
            dwarf = original.get_dwarf_info()
            cus = {cu.cu_offset: cu for cu in dwarf.iter_CUs()}
            for tu in job.project:
                obj = tu["object"]
                flags = [*options["flags"], *tu.get("flags", ()), *specific.get(obj, ())]
                cu = cus.get(tu.get("cuOffset"))
                if cu is None or {"-ffunction-sections", "-fno-function-sections"}.intersection(flags):
                    continue
                addresses = set(tu["addresses"])
                rows = [v for v in job.rows.values() if int(v["address"], 16) in addresses]
                proof = _probe(original, candidate, job.prior, tu, cu, dwarf, rows)
                if proof:
                    units = dict(specific)
                    units[obj] = [*specific.get(obj, ()), "-ffunction-sections"]
                    yield proof, dict(options, layout=dict(layout, unitFlags=units))
    except (DWARFError, ELFError, OSError, ValueError, KeyError, IndexError):
        return


def confirm(folder, report, proof):
    """The driver must emit distinct input sections and reproduce every gap without moving code."""
    rows = {r["key"]: r for r in report["units"] if r.get("key")}
    with (folder / proof["object"]).open("rb") as f:
        obj = ELFFile(f)
        groups = _groups(obj)
        ownership = {name: (i, start, size) for i, spans in groups.items()
                     for (start, size), names in spans.items() for name in names}
        usage = Counter()
        for body in proof["bodies"]:
            row = rows.get(body["key"], {})
            lo, hi = body["cuRange"]
            index, start, size = ownership.get(body["symbol"], (None, None, None))
            if (index is None or start or size != hi-lo or len(groups[index]) != 1
                    or row.get("object_exact") is not True or row.get("encodingEqual") is not True
                    or row.get("candidateAddress") != hex(lo)):
                raise ValueError("unconfirmed-emission-boundary")
            usage[index] += 1
        if any(v != 1 for v in usage.values()):
            raise ValueError("continuous-input-section")
    with (folder / "candidate.so").open("rb") as f:
        elf = ELFFile(f)
        for gap in proof["gaps"]:
            actual = _read(elf, *gap["span"])
            if not actual or sha256(actual).hexdigest() != gap["originalSha256"]:
                raise ValueError("linker-padding-mismatch")
