"""Resolve LSDA coverage for diagnostic CFG routing only. Missing evidence fails closed."""

from bisect import bisect_left

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.callframe import FDE


def _location(image, eh, positions, entry):
    base = entry["initial_location"]
    pointer = entry.lsda_pointer
    if image.linked:
        if pointer is not None:
            table, offset = image.locate(pointer)
        else:
            table = offset = None
        return (None, base), table, offset

    # In a function-sections ET_REL every initial_location can be zero.
    # Use relocations *inside this FDE* to bind both the code and its LSDA.
    lo = entry.offset
    hi = lo + 4 + entry["length"]
    sites = [(p, image.relocations[eh][p]) for p in positions[bisect_left(positions, lo):bisect_left(positions, hi)]]
    code = [r for p, r in sites if p == lo + 8]
    if len(code) != 1 or len(sites) != 1 + int(pointer is not None):
        raise ValueError("ambiguous FDE reference")
    if any(not r or r.kind != 2 or not isinstance(r.section, int) for _, r in sites):
        raise ValueError("unknown FDE relocation")
    start = code[0]
    if base != start.value + start.addend or not image.sections[start.section]["sh_flags"] & 4:
        raise ValueError("unresolved FDE code")
    key = start.section, base
    if pointer is None:
        return key, None, None
    table, = [r for p, r in sites if p != lo + 8]
    if pointer != table.value + table.addend:
        raise ValueError("unresolved FDE table")
    return key, table.section, pointer


def coverage(image):
    """Index protected ranges by (section, PC). None denotes incomplete evidence."""
    from function_evidence import parse_lsda
    if not any(s.name.startswith(".gcc_except_table") for s in image.sections):
        return {}
    try:
        dwarf = image.elf.get_dwarf_info(follow_links=False)
        eh = image.elf.get_section_index(".eh_frame")
        if not dwarf.has_EH_CFI() or eh is None:
            return None
        positions = sorted(image.relocations[eh])
        entries = {}
        for entry in dwarf.EH_CFI_entries():
            if not isinstance(entry, FDE):
                continue
            key, table, offset = _location(image, eh, positions, entry)
            if key in entries:
                entries[key] = None
                continue
            size = entry["address_range"]
            regions = []
            if entry.lsda_pointer is not None:
                if (table is None or not image.sections[table].name.startswith(".gcc_except_table")
                        or not 0 <= offset < image.sections[table]["sh_size"]):
                    raise ValueError("invalid LSDA reference")
                sites = parse_lsda(image.data(table)[offset:], key[1], size)
                for site in sites:
                    if site["landingPad"]:
                        regions.append((int(site["start"], 16), int(site["end"], 16),
                                        int(site["landingPad"], 16), tuple(site.get("filters", ()))))
            entries[key] = (size, tuple(regions))
        return entries or None
    except (ELFError, DWARFError, KeyError, ValueError, IndexError, TypeError, AssertionError, NotImplementedError):
        return None


def for_body(image, section, start, size):
    table = image.cleanup_regions
    if table == {}:
        return ()
    record = table and table.get((section, start))
    if record and record[0] == size:
        return record[1]
    return None
