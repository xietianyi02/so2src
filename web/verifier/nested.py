"""Preserve a by-value nested record only with a complete independent proof.

A scalar access prefix cannot describe a declaration that also defines a
nested type. Never splice the inner declaration or trust generated assertions.
"""
from collections import defaultdict

from elftools.elf.elffile import ELFFile

from dwarf_header_gen import QUALIFIERS, attribute, scope, spelling
from verifier import record_bounds

# CIndex TypeKind -> DW_ATE encoding for the scalar leaves we can certify.
ENCODING = {"BOOL": 2, "FLOAT": 4, "DOUBLE": 4, "SHORT": 5, "INT": 5, "LONG": 5, "LONGLONG": 5,
            "SCHAR": 6, "CHAR_S": 6, "USHORT": 7, "UINT": 7, "ULONG": 7, "ULONGLONG": 7,
            "UCHAR": 8, "CHAR_U": 8}
RECORDS = {"DW_TAG_structure_type", "DW_TAG_class_type"}


def _name(die):
    parts = scope(die, nested=True)
    if parts is not None and spelling(die):
        return "::".join([*parts, spelling(die)])


def _shape(die):
    fields = []
    for field in die.iter_children():
        if field.tag == "DW_TAG_inheritance":
            return
        if field.tag != "DW_TAG_member" or attribute(field, "declaration"):
            continue
        start = attribute(field, "data_member_location")
        if type(start) != int or attribute(field, "bit_size") is not None:
            return
        child = field
        seen = set()
        while child.tag == "DW_TAG_member" or child.tag in QUALIFIERS:
            if child.offset in seen or "DW_AT_type" not in child.attributes:
                return
            seen.add(child.offset)
            child = child.get_DIE_from_attribute("DW_AT_type")
            if child is None:
                return
        if child.tag in RECORDS:
            layout = _name(child)
        elif child.tag == "DW_TAG_base_type":
            layout = attribute(child, "encoding")
        else:
            return
        if layout is None or child.cu.cu_offset != die.cu.cu_offset:
            return
        fields.append((spelling(field), start, attribute(child, "byte_size"), layout))
    return attribute(die, "byte_size"), attribute(die, "alignment"), tuple(fields)


def _debug(original, cu_offset, wanted):
    choices = defaultdict(list)
    with original.open("rb") as stream:
        elf = ELFFile(stream)
        if not elf.has_dwarf_info(strict=True):
            return {}
        for cu in elf.get_dwarf_info(follow_links=False).iter_CUs():
            if cu_offset is not None and cu.cu_offset != cu_offset:
                continue
            for die in cu.iter_DIEs():
                if die.tag in RECORDS and not attribute(die, "declaration") and (name := _name(die)) in wanted:
                    choices[name].append((cu.cu_offset, die.offset, _shape(die)))
    # Same spelling across CUs is not an identity.
    found = {q: v[0] for q, v in choices.items() if len(v) == 1 and v[0][2] is not None}
    return found if len({v[0] for v in found.values()}) == 1 else {}


def _closure(root, records):
    pending, result = [root], {}
    while pending:
        item = pending.pop()
        q = item["qualified"]
        if q in result:
            if result[q]["id"] != item["id"]:
                return
            continue
        if (item["kind"] not in ("STRUCT_DECL", "CLASS_DECL") or item["methods"] or item["bases"]
                or not item["fields"] or not item["span"] or min(item["size"], item["align"]) <= 0
                or not all(k.isascii() and k.isidentifier() for k in q.split("::"))):
            return
        result[q] = item
        for f in item["fields"]:
            if (f["bitfield"] or f["size"] <= 0 or not f["span"] or not f["name"].isascii()
                    or not f["name"].isidentifier()):
                return
            if f["embedded"]:
                child = records.get(f["embedded"])
                if (not child or child["container"] != item["id"] or child["tu"] != root["tu"]
                        or child["size"] != f["size"]):
                    return
                pending.append(child)
            elif f["kind"] not in ENCODING:
                return
    return result


def check(result, folder, tu, profile, original, rec, info, views, records):
    fact = record_bounds.evidence(info, views)
    group = _closure(info, records)
    outer, parent = rec, rec.parent
    while parent:
        if parent.type in {"class_specifier", "struct_specifier"}:
            outer = parent
        parent = parent.parent
    if (not group or not original or not outer.next_sibling or outer.next_sibling.type != ";"
            or not record_bounds._qualified(outer) or info["size"] < fact["minimum"]
            or any(v["scope"].split("/")[-1] != info["qualified"] for v in views)):
        return result.reject(fact, "UNPROVEN_FIELD_LAYOUT")
    debug = _debug(original, tu.get("cuOffset"), group)
    if group.keys() != debug.keys():
        return result.reject(fact, "DWARF_LAYOUT_UNAVAILABLE", missing=sorted(group.keys() - debug.keys()))
    measured = record_bounds._measure(folder, tu, profile,
                                     {q: [f["name"] for f in r["fields"]] for q, r in group.items()}, alignment=True)
    checks = []
    fact.update(measured=measured, dwarfLayouts=debug)
    for q, r in group.items():
        size, alignment, fields = debug[q][2]
        expected = tuple((f["name"], f["offset"], f["size"],
                          records[f["embedded"]]["qualified"] if f["embedded"] else ENCODING[f["kind"]])
                         for f in r["fields"])
        if (size != r["size"] or alignment not in (None, r["align"]) or fields != expected
                or measured.get(q) != (1, size, r["align"], [f[:3] for f in fields])):
            return result.reject(fact, "RECORD_LAYOUT_CONFLICT", conflict=q)
        checks.extend([f'__is_standard_layout(::{q})', f'sizeof(::{q}) == {size}', f'alignof(::{q}) == {r["align"]}'])
        for name, off, width, _ in fields:
            checks.extend([f'__builtin_offsetof(::{q}, {name}) == {off}', f'sizeof(::{q}::{name}) == {width}'])
    assertions = "".join(f' static_assert({expr}, "nested record layout");' for expr in checks)
    at = outer.next_sibling.end_byte
    result.patches[info["file"]].append((at, at, assertions.encode()))
    result.proven.append(dict(fact, constraint="DWARF_AND_COMPILER"))
