"""Lock mixed C++ record declarations to independent DWARF and Clang layouts."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field as data_field
import re

from elftools.elf.elffile import ELFFile

import clang_frontend
from dwarf_header_gen import attribute, scope, spelling
from source_batches import descendants


def _layouts(original, wanted, cu_offset=None):
    """Only concrete, unambiguous sizes and constant member offsets."""
    choices = defaultdict(set)
    with original.open("rb") as f:
        elf = ELFFile(f)
        if not elf.has_dwarf_info(strict=True):
            return {}
        for cu in elf.get_dwarf_info(follow_links=False).iter_CUs():
            if cu_offset is not None and cu.cu_offset != cu_offset:
                continue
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
        elif p.type not in ("declaration_list", "preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif"):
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


def _measure(folder, tu, profile, names, *, alignment=False):
    # Read compiler-evaluated integer constants through the JSON AST. No
    # execution of the input library, the rebuilt TU or compiler plugins.
    expr = []
    for tag, fields in names.items():
        expr.extend((f"__is_standard_layout(::{tag})", f"sizeof(::{tag})"))
        if alignment:
            expr.append(f"alignof(::{tag})")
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
    result = {}
    for tag, fields in names.items():
        values = tuple(next(stream) for _ in range(3 if alignment else 2))
        result[tag] = (*values, [(f, next(stream), next(stream)) for f in fields])
    return result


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


@dataclass
class Assessment:
    """Only serializable evidence is published, patches stay in the export process."""
    patches: dict = data_field(default_factory=lambda: defaultdict(list))
    proven: list = data_field(default_factory=list)
    unproven: list = data_field(default_factory=list)

    def reject(self, fact, classification, **detail):
        self.unproven.append(dict(fact, classification=classification, **detail))

    def extend(self, other):
        self.proven.extend(other.proven)
        self.unproven.extend(other.unproven)
        for path, changes in other.patches.items():
            self.patches[path].extend(changes)


def evidence(identity, views):
    return dict(record=identity["id"], type=identity["qualified"], tu=identity["tu"], file=identity["file"],
                line=identity["line"], span=identity["span"], minimum=max((v["minBytes"] for v in views), default=0),
                views=[v["scope"] for v in views], observedSize=identity["size"])


def edits(folder, tu, profile, original, mixed, *, identities=None):
    """Prove every mixed declaration separately, including on a failed batch probe."""
    result = Assessment()
    candidates = []
    for rec, views in mixed:
        qualified = _qualified(rec)
        name = rec.child_by_field_name("name").text.decode()
        identity = (identities or {}).get(rec.id)
        if not identity:
            identity = dict(id=f'{tu["source"]}:{rec.start_byte}', qualified=qualified or name, tu=tu["source"],
                            file=tu["source"], line=rec.start_point[0]+1, span=[rec.start_byte, rec.end_byte], size=None)
        fact = evidence(identity, views)
        fields = _fields(rec.child_by_field_name("body"))
        if (not fields or not qualified or qualified != identity["qualified"] or identity.get("bases")
                or not rec.next_sibling or rec.next_sibling.type != ";"
                or any("::" in (t := v["scope"].split("/")[-1]) and t != qualified for v in views)
                or "fields" in identity and fields != [f["name"] for f in identity["fields"]]):
            result.reject(fact, "MIXED_DECLARATION_UNRESOLVED")
            continue
        candidates.append((qualified, name, rec, fields, fact))
    if not candidates:
        return result
    counts = Counter(q for q, *_ in candidates)
    debug = _layouts(original, {n for _, n, *_ in candidates}, tu.get("cuOffset")) if original else {}
    probe = {q: fields for q, _, _, fields, _ in candidates if counts[q] == 1 and q in debug}
    actual = _measure(folder, tu, profile, probe) if probe else {}
    for q, name, rec, fields, fact in candidates:
        if counts[q] != 1:
            result.reject(fact, "AMBIGUOUS_RECORD_DECLARATION")
            continue
        if q not in debug:
            result.reject(fact, "DWARF_LAYOUT_UNAVAILABLE")
            continue
        fact.update(dwarfSize=debug[q][0], dwarfOffsets=dict((n, at) for at, n in debug[q][1]))
        measured = actual.get(q)
        if measured is None and len(probe) > 1:
            measured = _measure(folder, tu, profile, {q: fields}).get(q)
        if measured is None:
            result.reject(fact, "LAYOUT_PROBE_UNAVAILABLE")
            continue
        fact["measured"] = measured
        patch = _checks(name, debug[q], measured, fact["minimum"])
        if not patch or fact["observedSize"] not in (None, measured[1]):
            result.reject(fact, "RECORD_LAYOUT_CONFLICT")
            continue
        tail, checks = patch
        at = rec.child_by_field_name("body").end_byte - 1
        end = rec.next_sibling.end_byte
        result.patches[fact["file"]].extend([(at, at, tail), (end, end, checks)])
        result.proven.append(dict(fact, constraint="DWARF_AND_COMPILER"))
    return result
