"""Generate C/C++ record layouts from concrete, little-endian DWARF layout evidence."""

from math import gcd
import re


def attribute(die, name, default=None):
    value = die.attributes.get("DW_AT_" + name)
    return value.value if value else default


def identifier(value):
    return re.sub(r"[^A-Za-z0-9_]", "_", value.decode(errors="replace"))


RECORDS = {"DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_class_type"}
QUALIFIERS = {"DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type"}


class LayoutTypes:
    def __init__(self, prefix):
        self.prefix = prefix
        self.definitions = {}
        self.types = {}
        self.active = set()

    def resolve(self, die):
        if die.offset in self.active or die.offset in self.types:
            return self.types.get(die.offset)
        self.active.add(die.offset)
        try:
            result = self.describe(die)
        finally:
            self.active.remove(die.offset)
        self.types[die.offset] = result
        return result

    def target(self, die):
        if "DW_AT_type" in die.attributes:
            return self.resolve(die.get_DIE_from_attribute("DW_AT_type"))
        return None

    def describe(self, die):
        tag = die.tag
        size = attribute(die, "byte_size")
        if tag in QUALIFIERS:
            return self.target(die)
        if tag in {"DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"}:
            width = size or die.cu["address_size"]
            return "void *", "", width, width
        if tag == "DW_TAG_base_type":
            encoding = attribute(die, "encoding")
            # Types below specify exactly the target x86-64 storage and signedness.
            if encoding == 4:
                spelling = {4: "float", 8: "double", 16: "long double"}.get(size)
            elif encoding in (2, 5, 6, 7, 8):
                spelling = {1: "char", 2: "short", 4: "int", 8: "long long", 16: "__int128"}.get(size)
                if spelling:
                    spelling = ("signed " if encoding in (5, 6) else "unsigned ") + spelling
            else:
                spelling = None
            return (spelling, "", size, size) if spelling else None
        if tag == "DW_TAG_enumeration_type":
            return self.target(die)
        if tag == "DW_TAG_array_type":
            base = self.target(die)
            if not base:
                return None
            spelling, suffix, width, align = base
            dims = []
            for bound in die.iter_children():
                if bound.tag != "DW_TAG_subrange_type":
                    continue
                count = attribute(bound, "count")
                if count is None:
                    upper = attribute(bound, "upper_bound")
                    if not isinstance(upper, int) or attribute(bound, "lower_bound", 0) != 0:
                        return None
                    count = upper+1
                if not isinstance(count, int) or count <= 0:
                    return None
                dims.append(f"[{count}]")
                width *= count
            return (spelling, "".join(dims)+suffix, width, align) if dims else None
        if tag in RECORDS and isinstance(size, int) and size > 0:
            return self.record(die, size)
        return None

    def record(self, die, size):
        union = die.tag == "DW_TAG_union_type"
        tag = "union" if union else "struct"
        name = self.prefix + identifier(attribute(die, "name", b"anon")) + "_" + format(die.offset, "x")
        fields, checks, seen = [], [], set()
        cursor = 0  # bit position within this packed representation
        alignment = 1

        def padding(stop):
            nonlocal cursor
            if cursor % 8 and stop > cursor:
                count = min(8-cursor%8, stop-cursor)
                fields.append(f"    unsigned char : {count};")
                cursor += count
            count, bits = divmod(stop-cursor, 8)
            if count:
                fields.append(f"    unsigned char pad_{cursor}[{count}];")
            if bits:
                fields.append(f"    unsigned char : {bits};")
            cursor = stop

        for member in die.iter_children():
            if member.tag == "DW_TAG_inheritance":
                return None
            if member.tag != "DW_TAG_member" or attribute(member, "declaration"):
                continue
            base = self.target(member)
            if not base:
                return None
            typ, suffix, width, align = base
            offset = attribute(member, "data_member_location", 0 if union else None)
            bits = attribute(member, "bit_size")
            start = attribute(member, "data_bit_offset")
            if not isinstance(start, int):
                if not isinstance(offset, int):
                    return None
                start = offset * 8
                if bits is not None:
                    legacy = attribute(member, "bit_offset")
                    if not isinstance(legacy, int) or not isinstance(bits, int):
                        return None
                    start += 8*attribute(member, "byte_size", width) - legacy - bits
            if bits is not None and (not isinstance(bits, int) or not 0 < bits <= 8*width or suffix):
                return None
            if bits is None and start % 8:
                return None
            stop = start + (width*8 if bits is None else bits)
            if (start != 0 if union else start < cursor) or stop > 8*size:
                return None
            if not union:
                padding(start)
            member_name = "m_" + identifier(attribute(member, "name", f"anon_{start}".encode()))
            if member_name in seen:
                return None
            seen.add(member_name)
            if bits is not None:
                fields.append(f"    {typ} {member_name} : {bits};")
            else:
                fields.append(f"    {typ} {member_name}{suffix};")
                checks.append(f'SO2SRC_ASSERT(__builtin_offsetof({tag} {name}, {member_name}) == {start//8}, "member offset");')
            alignment = max(alignment, gcd(align, start//8) if bits is None else align)
            cursor = max(cursor, stop)
        if not fields:
            return None
        if union and cursor < size*8:
            fields.append(f"    unsigned char storage[{size}];")
        elif not union:
            padding(size*8)
        alignment = attribute(die, "alignment", gcd(alignment, size))
        if not isinstance(alignment, int) or alignment < 1 or alignment & (alignment-1) or size % alignment:
            return None
        checks.insert(0, f'SO2SRC_ASSERT(sizeof({tag} {name}) == {size}, "record size");')
        self.definitions[die.offset] = "\n".join([f"{tag} __attribute__((packed, aligned({alignment}))) {name} {{",
                                                  *fields, "};", *checks])
        return f"{tag} {name}", "", size, alignment


def header(cu, prefix="so2src_"):
    layouts = LayoutTypes(prefix)
    unsupported = []
    for die in cu.iter_DIEs() if cu else ():
        if die.tag in RECORDS and attribute(die, "byte_size") and not layouts.resolve(die):
            unsupported.append(hex(die.offset))
    lines = ["#pragma once"]
    if layouts.definitions:
        lines.extend(["#ifdef __cplusplus", "#define SO2SRC_ASSERT static_assert", "#else",
                      "#define SO2SRC_ASSERT _Static_assert", "#endif", *layouts.definitions.values(), "#undef SO2SRC_ASSERT"])
    return "\n".join(lines) + "\n", unsupported
