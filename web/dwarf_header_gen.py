"""Generate C/C++ record layouts from concrete, little-endian DWARF layout evidence."""

from hashlib import sha256
from math import gcd
from elftools.dwarf.dwarf_expr import DWARFExprParser
import re


def attribute(die, name, default=None):
    value = die.attributes.get("DW_AT_" + name)
    return value.value if value else default


def spelling(die, default=""):
    return attribute(die, "name", default.encode()).decode(errors="replace")


def scope(die, *, nested=False):
    names = []
    parent = die.get_parent()
    while parent and parent.tag not in ("DW_TAG_compile_unit", "DW_TAG_type_unit"):
        if (parent.tag != "DW_TAG_namespace" and not (nested and parent.tag in RECORDS)
                or not re.fullmatch(r"[A-Za-z_]\w*", spelling(parent), re.ASCII)):
            return None
        names.append(spelling(parent))
        parent = parent.get_parent()
    return names[::-1]


def wrapped(names, text):
    return "\n".join([*(f"namespace {n} {{" for n in names), text, *("}" for _ in names)])


def tag_name(die):
    return "union" if die.tag == "DW_TAG_union_type" else "struct"




RECORDS = {"DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_class_type"}
QUALIFIERS = {"DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type"}


class LayoutTypes:
    target_layout = False

    def __init__(self, prefix, external=None):
        self.external = external or {}
        self.prefix = prefix
        self.definitions = {}
        self.types = {}
        self.active = set()
        self.forwards = {}
        self.names = {}
        self.claimed = {}

    def name(self, die):
        if die.offset not in self.names:
            names = scope(die, nested=self.target_layout)
            name = spelling(die, self.prefix + format(die.offset, "x"))
            if names is None or not re.fullmatch(r"[A-Za-z_]\w*", name, re.ASCII):
                return None
            qualified = "::".join([*names, name])
            if not attribute(die, "declaration"):
                if qualified in self.claimed and self.claimed[qualified] != die.offset:
                    name += "_" + format(die.offset, "x")
                self.claimed[qualified] = die.offset
            self.names[die.offset] = (names, name)
        return self.names[die.offset]

    def publish(self, die, text):
        names, name = self.name(die)
        key = "::".join([*names, name])
        guard = "SO2SRC_TYPE_" + sha256(key.encode()).hexdigest()[:24]
        self.definitions[die.offset] = f"#ifndef {guard}\n#define {guard}\n" + wrapped(names, text) + "\n#endif"

    def signature_type(self, die):
        if die.tag in RECORDS:
            label = self.name(die)
            if not label:
                return None
            names, name = label
            tag = tag_name(die)
            if self.target_layout and die.get_parent().tag in RECORDS:
                parent = die.get_parent()
                if parent.offset not in self.active and not self.resolve(parent):
                    return None
            else:
                self.forwards[tuple([*names, name])] = wrapped(names, f"{tag} {name};")
            return tag + " " + "::".join([*names, name])
        if die.tag in QUALIFIERS or die.tag in {"DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"}:
            target = die.get_DIE_from_attribute("DW_AT_type") if "DW_AT_type" in die.attributes else None
            base = self.signature_type(target) if target else "void"
            if base is None:
                return None
            suffix = {"DW_TAG_pointer_type": " *", "DW_TAG_reference_type": " &", "DW_TAG_rvalue_reference_type": " &&",
                      "DW_TAG_const_type": " const", "DW_TAG_volatile_type": " volatile"}.get(die.tag, "")
            return base + suffix
        spec = self.resolve(die)
        return spec[0] if spec and not spec[1] else None

    def method(self, die, owner):
        name = spelling(die)
        if not re.fullmatch(r"~?[A-Za-z_]\w*", name, re.ASCII):
            return None
        params = []
        quals = ""
        instance = False
        for param in die.iter_children():
            if param.tag == "DW_TAG_unspecified_parameters":
                params.append("...")
            if param.tag != "DW_TAG_formal_parameter" or "DW_AT_type" not in param.attributes:
                continue
            typ = param.get_DIE_from_attribute("DW_AT_type")
            if attribute(param, "artificial"):
                instance = True
                if "DW_AT_type" in typ.attributes:
                    pointee = typ.get_DIE_from_attribute("DW_AT_type")
                    if pointee.tag == "DW_TAG_const_type":
                        quals = " const"
                continue
            spelling_ = self.signature_type(typ)
            if not spelling_:
                return None
            params.append(spelling_)
        result = ""
        if name not in (owner, "~"+owner):
            ret = self.signature_type(die.get_DIE_from_attribute("DW_AT_type")) if "DW_AT_type" in die.attributes else "void"
            if not ret:
                return None
            result = ret + " "
        virtual = attribute(die, "virtuality", 0)
        prefix = "virtual " if virtual else "" if instance or name in (owner, "~"+owner) else "static "
        suffix = " = 0;" if virtual == 2 else ";"
        if self.target_layout and attribute(die, "deleted"):
            suffix = " = delete;"
        line = f"    {prefix}{result}{name}({', '.join(params)}){quals}" + suffix
        slot = None
        loc = attribute(die, "vtable_elem_location")
        if isinstance(loc, (list, bytes)):
            ops = DWARFExprParser(die.cu.structs).parse_expr(loc)
            if len(ops) == 1 and ops[0].op_name == "DW_OP_constu":
                slot = ops[0].args[0]
        return line, slot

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
            typ = self.signature_type(die)
            return (typ, "", width, width) if typ else None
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
            native = attribute(die, "name", b"").decode(errors="replace")
            if native and all(w in {"char", "short", "int", "long", "signed", "unsigned", "float", "double",
                                    "bool", "_Bool", "__int128", "wchar_t", "char16_t", "char32_t"} for w in native.split()):
                spelling = native
            return (spelling, "", size, size) if spelling else None
        if tag == "DW_TAG_enumeration_type":
            base, label = self.target(die), self.name(die)
            if not label or not base:
                return None
            names, name = label
            enum = "enum class" if attribute(die, "enum_class") else "enum"
            values = []
            for e in die.iter_children():
                if e.tag == "DW_TAG_enumerator":
                    member = attribute(e, "name", b"").decode(errors="replace")
                    if not re.fullmatch(r"[A-Za-z_]\w*", member, re.ASCII):
                        return None
                    values.append(f'{member} = {attribute(e, "const_value")}')
            self.publish(die, f"{enum} {name} : {base[0]} {{" + ", ".join(values) + "};")
            return "enum " + "::".join([*names, name]), "", base[2], base[3]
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
        if tag in RECORDS and attribute(die, "declaration"):
            names = scope(die)
            if names is not None:
                return self.external.get("::".join([*names, attribute(die, "name", b"").decode(errors="replace")]))
        if tag in RECORDS and isinstance(size, int) and size > 0:
            return self.record(die, size)
        return None

    def record(self, die, size):
        union = die.tag == "DW_TAG_union_type"
        tag = "union" if union else "struct"
        label = self.name(die)
        if not label:
            return None
        names, name = label
        bases, methods, slots = [], [], []
        children = list(die.iter_children())
        natural = any(c.tag == "DW_TAG_inheritance" or attribute(c, "virtuality") for c in children)
        for child in children:
            if child.tag == "DW_TAG_inheritance":
                base = self.target(child)
                if not base:
                    return None
                access = {1:"public", 2:"protected", 3:"private"}.get(attribute(child, "accessibility"), "public")
                bases.append(access + (" virtual " if attribute(child, "virtuality") else " ") + base[0].split(" ", 1)[-1])
            if child.tag == "DW_TAG_subprogram" and not attribute(child, "artificial"):
                if self.target_layout and attribute(child, "defaulted") == 1:
                    # In-class defaulted special members use the compiler's own
                    # triviality rules. A user-provided declaration changes ABI.
                    continue
                method = self.method(child, name)
                if not method and attribute(child, "virtuality"):
                    return None
                if method and method[0] not in methods:
                    methods.append(method[0])
                    if method[1] is not None:
                        slots.append((len(methods)-1, method[1], method[0]))
        for (index, _, _), (_, _, method) in zip(slots, sorted(slots, key=lambda v: v[1])):
            methods[index] = method
        fields, checks, seen = [], [], set()
        cpp = attribute(die.cu.get_top_DIE(), "language") in {0x04,0x11,0x19,0x1a,0x21,0x2a,0x2b}
        # A macro invocation in a class body is ambiguous to a parser that
        # indexes the delivered header before preprocessing. The declaration
        # is necessarily C++ here. Keep the actual compile-time assertion.
        assertion = ("static_assert" if self.target_layout and cpp and die.get_parent().tag in RECORDS
                     else "SO2SRC_ASSERT")
        check_type = name if cpp else "so2src_layout_" + sha256("::".join([*names,name]).encode()).hexdigest()[:16]
        cursor = 0  # bit position within this packed representation
        alignment = 1

        def padding(stop):
            nonlocal cursor
            if cursor % 8 and stop > cursor:
                count = min(8-cursor%8, stop-cursor)
                fields.append(f"    unsigned char pad_bit_{cursor} : {count};")
                cursor += count
            count, bits = divmod(stop-cursor, 8)
            if count:
                fields.append(f"    unsigned char opaque_{cursor//8:x}[{count}]; /* Opaque Span */")
                checks.append(f'{assertion}(__builtin_offsetof({check_type}, opaque_{cursor//8:x}) == {cursor//8}, "opaque offset");')
            if bits:
                fields.append(f"    unsigned char pad_bit_{stop-bits} : {bits};")
            cursor = stop

        for member in die.iter_children():
            if attribute(member, "artificial"):
                continue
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
            if not union and not natural:
                padding(start)
            member_name = spelling(member, f"anon_{start}")
            if not re.fullmatch(r"[A-Za-z_]\w*", member_name, re.ASCII):
                return None
            if member_name in seen:
                return None
            seen.add(member_name)
            if bits is not None:
                fields.append(f"    {typ} {member_name} : {bits};")
            else:
                fields.append(f"    {typ} {member_name}{suffix};")
                checks.append(f'{assertion}(__builtin_offsetof({check_type}, {member_name}) == {start//8}, "member offset");')
            alignment = max(alignment, gcd(align, start//8) if bits is None else align)
            cursor = max(cursor, stop)
        if not fields and not natural and size > 1:
            return None
        if union and cursor < size*8:
            fields.append(f"    unsigned char storage[{size}];")
        elif not union and not natural and (fields or not (self.target_layout and cpp)):
            padding(size*8)
        alignment = attribute(die, "alignment", gcd(alignment, size))
        if not isinstance(alignment, int) or alignment < 1 or alignment & (alignment-1) or size % alignment:
            return None
        if self.target_layout and natural:
            alignment = attribute(die, "alignment", None)
            if not alignment:
                inherited = [self.target(child)[3] for child in children if child.tag == "DW_TAG_inheritance"]
                alignment = gcd(size, max([8 if slots else 1, *inherited, alignment_hint(die)]))
        attributes = "" if natural else f" __attribute__((packed, aligned({alignment})))"
        if self.target_layout and cpp and attribute(die, "calling_convention") == 5:
            # DW_CC_pass_by_value with an explicit copy, move or destructor
            # requires trivial ABI. Still check the actual generated transfers.
            from forensics import dwarf
            if any(dwarf.transfer_kind(child) for child in children):
                attributes += " __attribute__((trivial_abi))"
        inheritance = " : " + ", ".join(bases) if bases else ""
        if natural:
            def inherited_nonstandard(record, seen):
                if record.offset in seen or attribute(record, "containing_type") is not None:
                    return True
                children = list(record.iter_children())
                bases = [b for b in children if b.tag == "DW_TAG_inheritance"]
                return (any(attribute(c,"virtuality") for c in children)
                        or any(inherited_nonstandard(b.get_DIE_from_attribute("DW_AT_type"), seen | {record.offset})
                               for b in bases))
            if inherited_nonstandard(die, set()):
                checks = []
            else:
                checks = [line.replace(f"{assertion}(", f"{assertion}(!__is_standard_layout({check_type}) || ")
                          for line in checks]
        checks.insert(0, f'{assertion}(sizeof({tag} {name}) == {size}, "record size");')
        aliases = [f"typedef {tag} {name} {check_type};"] if not cpp and len(checks) > 1 else []
        nested = {}
        if cpp:
            for child in children:
                child_name = spelling(child)
                if child.tag in RECORDS and re.fullmatch(r"[A-Za-z_]\w*", child_name, re.ASCII) and child_name != name:
                    nested[child_name] = f"    {tag_name(child)} {child_name};"
        components = list(nested.values())
        if cpp and self.target_layout:
            components.extend(self.nested_definitions(die, children))
        self.publish(die, "\n".join([f"{tag}{attributes} {name}{inheritance} {{", *components,
                                      *fields, *methods, "};", *aliases, *checks]))
        return tag + " " + "::".join([*names, name]), "", size, alignment


def _scalar_alias(die):
    """Keep the actual C++ type, including long vs long long. Never infer it from width."""
    seen = set()
    while die.tag == "DW_TAG_typedef":
        if die.offset in seen or "DW_AT_type" not in die.attributes:
            return None
        seen.add(die.offset)
        die = die.get_DIE_from_attribute("DW_AT_type")
    if die.tag != "DW_TAG_base_type":
        return None
    name = spelling(die)
    if (attribute(die, "encoding") in (2, 4, 5, 6, 7, 8, 16) and name and
            all(word in {"signed", "unsigned", "char", "short", "int", "long", "__int128", "bool",
                         "_Bool", "float", "double", "wchar_t", "char16_t", "char32_t"} for word in name.split())):
        return name


def alignment_hint(die, active=frozenset()):
    """An alignment inferred from layout is a hypothesis until a target probe."""
    if die is None or die.offset in active:
        return 1
    active = active | {die.offset}
    if explicit := attribute(die, "alignment"):
        return explicit
    if die.tag in {"DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"}:
        return die.cu["address_size"]
    if die.tag in QUALIFIERS | {"DW_TAG_array_type", "DW_TAG_enumeration_type"}:
        if "DW_AT_type" in die.attributes:
            return alignment_hint(die.get_DIE_from_attribute("DW_AT_type"), active)
    size = attribute(die, "byte_size", 1)
    if die.tag not in RECORDS:
        return min(16, size & -size) or 1
    align = 1
    for item in die.iter_children():
        if (item.tag in ("DW_TAG_member", "DW_TAG_inheritance") and not attribute(item, "declaration")
                and "DW_AT_type" in item.attributes):
            natural = alignment_hint(item.get_DIE_from_attribute("DW_AT_type"), active)
            offset = attribute(item, "data_member_location")
            align = max(align, gcd(natural, offset) if type(offset) is int else natural)
    return gcd(size, align)


class TargetLayouts(LayoutTypes):
    """Keep nested declarations in their owners and system definitions in their actual headers."""

    target_layout = True

    def __init__(self, cu, prefix, external, profile):
        super().__init__(prefix, external)
        from forensics.dwarf import SourceFiles

        self.files = SourceFiles(cu.dwarfinfo, profile)
        self.profile = profile
        self.includes, self.nested, self.origins = {}, {}, {}
        self.records, self.missing = {}, {}

    def resolve(self, die):
        # A CU can describe a user of Outer::Nested before Outer itself.
        # Publishing just Nested does not make its qualified name visible.
        # Enter through the enclosing definition, even for a by-value use.
        if self.profile["language"] == "c++" and die.tag in RECORDS | {"DW_TAG_enumeration_type"}:
            parent = die.get_parent()
            if parent.tag in RECORDS and parent.offset not in self.active:
                if not self.resolve(parent):
                    return None
                return self.types.get(die.offset)
        return super().resolve(die)

    def system(self, die):
        from forensics import dwarf, target_headers

        if die.offset in self.origins:
            return self.origins[die.offset]
        decl = self.files.declaration(die)
        if decl["origin"] not in ("system", "standard-library"):
            self.origins[die.offset] = False
            return False
        target = target_headers.public_header(decl, self.profile)
        self.origins[die.offset] = None
        if not target:
            self.missing[die.offset] = decl["file"]
            return None
        # Multiple implementation headers may map to the very same public
        # include. Preserve the witness of each declaration independently.
        self.includes[(target["include"], target["declarationHeader"]["path"])] = target
        qualified = dwarf.qualified(die)
        if (die.tag not in RECORDS or not target_headers.safe_qualified(qualified)
                or die.get_parent().tag in RECORDS or spelling(die).startswith("_")):
            return None
        name = qualified if decl["namespace"] else tag_name(die) + " " + qualified
        self.origins[die.offset] = name
        return name

    def signature_type(self, die):
        if die.tag in RECORDS:
            system = self.system(die)
            if system is not False:
                return system
        return super().signature_type(die)

    def describe(self, die):
        if die.tag not in RECORDS | {"DW_TAG_enumeration_type"}:
            return super().describe(die)
        system = self.system(die)
        size = attribute(die, "byte_size")
        if system is not False:
            if not system or not size:
                return None
            result = system, "", size, alignment_hint(die)
            name = system
        else:
            result = super().describe(die)
            if not result or die.tag not in RECORDS or not size:
                return result
            name = result[0] if self.profile["language"] == "c" else result[0].split(" ", 1)[-1]
        self.records[die.offset] = dict(name=name, die=die.offset, cu=die.cu.cu_offset, size=size,
                                         alignment=attribute(die, "alignment"), alignmentHint=result[3],
                                         system=bool(system), callingConvention=attribute(die, "calling_convention"))
        return result

    def publish(self, die, text):
        if die.get_parent().tag in RECORDS:
            self.nested[die.offset] = text
        else:
            super().publish(die, text)

    def nested_definitions(self, parent, children):
        for child in children:
            if child.tag in RECORDS | {"DW_TAG_enumeration_type"} and attribute(child, "byte_size"):
                self.resolve(child)
        # Resolve() visits providers first. Preserve that order for siblings.
        owned = {child.offset for child in children}
        return [text for offset, text in self.nested.items() if offset in owned]

    def manifest(self, cu):
        # A nested type inside an unsupported enclosing class is not visible.
        visible = []
        for offset, row in self.records.items():
            node = cu.dwarfinfo.get_DIE_from_refaddr(offset)
            while node.get_parent().tag in RECORDS:
                node = node.get_parent()
            if row["system"] or node.offset in self.definitions:
                visible.append(row)
        return dict(headers=list(self.includes.values()), types=visible,
                    unresolvedHeaders=[dict(die=k, file=v) for k, v in self.missing.items()])


def header(cu, prefix="so2src_", external=None, exported=None, *, target=None, manifest=None):
    layouts = (TargetLayouts(cu, prefix, external, target)
               if cu and target is not None else LayoutTypes(prefix, external))
    unsupported = []
    aliases = {}
    for die in cu.iter_DIEs() if cu else ():
        if layouts.target_layout and die.tag == "DW_TAG_inlined_subroutine":
            from forensics.dwarf import chain
            layouts.system(list(chain(die))[-1])
        if die.tag == "DW_TAG_typedef" and exported is None:
            names = scope(die)
            name = spelling(die)
            if (names and names[0] != "std" and not names[0].startswith("__")
                    and re.fullmatch(r"[A-Za-z_]\w*", name, re.ASCII)):
                aliases.setdefault((*names, name), set()).add(_scalar_alias(die))
        if die.tag in RECORDS | {"DW_TAG_enumeration_type"} and attribute(die, "byte_size") and not layouts.resolve(die):
            unsupported.append(hex(die.offset))
    if exported is not None:
        for offset, spec in layouts.types.items():
            if spec and offset in layouts.definitions:
                names, name = layouts.names[offset]
                exported["::".join([*names, name])] = spec
    lines = ["#pragma once"]
    if layouts.target_layout:
        if manifest is not None:
            manifest.update(layouts.manifest(cu))
        lines.extend(f"#include <{path}>" for path in sorted({k for k, _ in layouts.includes}))
    for key, types in aliases.items():
        if (len(types) == 1 and None not in types and key not in layouts.forwards
                and "::".join(key) not in layouts.claimed):
            lines.append(wrapped(key[:-1], f"typedef {next(iter(types))} {key[-1]};"))
    if layouts.definitions:
        lines.extend(["#ifdef __cplusplus", "#define SO2SRC_ASSERT static_assert", "#else",
                      "#define SO2SRC_ASSERT _Static_assert", "#endif", *layouts.forwards.values(), *layouts.definitions.values(), "#undef SO2SRC_ASSERT"])
    return "\n".join(lines) + "\n", unsupported
