"""Lock mixed C++ record declarations to independent DWARF and Clang layouts."""

from collections import defaultdict
import re

from elftools.elf.elffile import ELFFile

import clang_frontend
from dwarf_header_gen import attribute, scope, spelling
from source_batches import descendants


def _layouts(original, wanted):
    """Only concrete, unambiguous sizes and constant member offsets."""
    choices = defaultdict(set)
    with original.open("rb") as f:
        elf = ELFFile(f)
        if not elf.has_dwarf_info(strict=True):
            return {}
        for cu in elf.get_dwarf_info(follow_links=False).iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag not in ("DW_TAG_structure_type", "DW_TAG_class_type") or spelling(die) not in wanted:
                    continue
                namespace, size = scope(die), attribute(die, "byte_size")
                if namespace is None or type(size) != int or not 0 < size <= 1 << 24:
                    continue
                members = []
                for field in die.iter_children():
                    if field.tag != "DW_TAG_member" or attribute(field, "declaration"):
                        continue
                    start = attribute(field, "data_member_location")
                    if (type(start) != int or not 0 <= start < size or not spelling(field)
                            or attribute(field, "bit_size") is not None):
                        break
                    members.append((start, spelling(field)))
                else:
                    if members and len({off for off, _ in members}) == len(members):
                        key = "::".join([*namespace, spelling(die)])
                        choices[key].add((size, tuple(sorted(members))))
    return {k: next(iter(v)) for k, v in choices.items() if len(v) == 1}


def _qualified(record):
    names = [record.child_by_field_name("name").text]
    p = record.parent
    while p and p.type != "translation_unit":
        if p.type == "namespace_definition" and (name := p.child_by_field_name("name")):
            names.append(name.text)
        elif p.type != "declaration_list":
            return
        p = p.parent
    if p and all(re.fullmatch(rb"[a-zA-Z_]\w*", s) for s in names):
        return b"::".join(reversed(names)).decode()


def _fields(body):
    fields = []
    for f in body.named_children:
        if f.type in ("comment", "alias_declaration", "type_definition") or next(descendants(f, "function_declarator"), None):
            continue
        ids = list(descendants(f, "field_identifier"))
        if f.type != "field_declaration" or len(ids) != 1 or not re.fullmatch(rb"[a-zA-Z_]\w*", ids[0].text):
            return
        fields.append(ids[0].text.decode())
    return fields


def _measure(folder, tu, profile, names):
    # Read compiler-evaluated integer constants through the JSON AST. No
    # execution of the input library, the rebuilt TU or compiler plugins.
    expr = []
    for tag, fields in names.items():
        expr.extend((f"__is_standard_layout(::{tag})", f"sizeof(::{tag})"))
        for field in fields:
            expr.extend((f"__builtin_offsetof(::{tag}, {field})", f"sizeof(::{tag}::{field})"))
    labels = [f"so2src_probe_{i}" for i in range(len(expr))]
    entries = ",\n".join(f"{k} = {x}" for k, x in zip(labels, expr, strict=True))
    suffix = "enum so2src_record_checks : unsigned long {\n" + entries + "\n};\n"
    roots = clang_frontend.tree(folder, tu, profile, suffix=suffix)
    enums = [n for root in roots for n in root.get("inner", ()) if n.get("kind") == "EnumDecl"
             and n.get("name") == "so2src_record_checks"]
    if len(enums) != 1 or [n.get("name") for n in enums[0].get("inner", ())] != labels:
        return {}
    values = []
    for item in enums[0]["inner"]:
        while item.get("kind") != "ConstantExpr" and len(item.get("inner", ())) == 1:
            item = item["inner"][0]
        if not str(item.get("value", "")).isdigit():
            return {}
        values.append(int(item["value"]))
    stream = iter(values)
    return {tag: (next(stream), next(stream), [(f, next(stream), next(stream)) for f in fields])
            for tag, fields in names.items()}


def _checks(name, expected, measured, minimum):
    size, members = expected
    standard, actual, fields = measured
    if not standard or not fields or not minimum <= size or actual > size:
        return
    positions = {n: off for off, n in members}
    starts = [off for off, _ in members] + [size]
    checks = [f'static_assert(sizeof(struct {name}) == {size}, "DWARF size");']
    end = 0
    for field, start, width in fields:
        # A draft may use several fields to describe one opaque subobject.
        # Every field must fit in one debug-recorded member slot. Check
        # standard member names first and tolerate a single leading underscore.
        limit = next((s for s in starts if s > start), None)
        expected_offset = positions.get(field, positions.get("_" + field))
        if (not limit or width <= 0 or start < max(end, starts[0]) or start + width > limit
                or expected_offset is not None and expected_offset != start):
            return
        end = start + width
        checks.append(f'static_assert(__builtin_offsetof(struct {name}, {field}) == {start}, "field offset");')
        checks.append(f'static_assert(sizeof({name}::{field}) == {width}, "field width");')
    if end > actual:
        return
    # Internal padding is already accounted for. If a draft describes
    # only a prefix, recover the missing extent without naming new fields.
    tail = f" unsigned char so2src_opaque_tail[{size-end}]; " if actual < size else ""
    return tail.encode(), (" " + " ".join(checks)).encode()


def edits(folder, tu, profile, original, mixed):
    names, records = {}, {}
    for record, views in mixed:
        qualified = _qualified(record)
        name = record.child_by_field_name("name").text.decode()
        fields = _fields(record.child_by_field_name("body"))
        if (not qualified or not fields or qualified in names
                or any("::" in (t := v["scope"].split("/")[-1]) and t != qualified for v in views)):
            raise ValueError("无法确认混合成员类型 " + name)
        names[qualified] = fields
        records[qualified] = name, record, max(v["minBytes"] for v in views)
    debug = _layouts(original, {n for n, _, _ in records.values()})
    actual = _measure(folder, tu, profile, names)
    for q, (name, rec, minimum) in records.items():
        result = _checks(name, debug[q], actual[q], minimum) if q in debug and q in actual else None
        if not result:
            raise ValueError("调试信息与混合成员布局无法互证 " + q)
        tail, checks = result
        at = rec.child_by_field_name("body").end_byte - 1
        yield at, at, tail
        end = rec.next_sibling.end_byte
        yield end, end, checks
