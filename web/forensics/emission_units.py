"""Distinguish separate function emission from a continuous TU using independent DWARF and ELF witnesses."""
from collections import Counter, defaultdict
from hashlib import sha256

from elftools.common.exceptions import DWARFError, ELFError
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile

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
