"""Generate C/C++ record layouts from concrete, little-endian DWARF layout evidence."""

from hashlib import sha256
from math import gcd
from elftools.dwarf.dwarf_expr import DWARFExprParser
import re


def attribute(die, name, default=None):
    value = die.attributes.get("DW_AT_" + name)
    return value.value if value else default


def member_bit_start(member, offset, bits, width, record_size):
    """Translate a little-endian DWARF member position into record-relative bits."""
    absolute = attribute(member, "data_bit_offset")
    if absolute is not None:
        return absolute if type(absolute) is int else None
    if type(offset) is not int:
        return None
    if bits is None:
        return offset * 8
    storage = attribute(member, "byte_size", width)
    legacy = member.attributes.get("DW_AT_bit_offset")
    if (not legacy or type(legacy.value) is not int or type(storage) is not int
            or type(bits) is not int or storage <= 0 or bits <= 0):
        return None
    # A packed field can straddle the nominal storage unit. Some producers
    # emit the resulting negative MSB-relative distance in an unsigned form.
    start = 8 * (offset + storage) - legacy.value - bits
    if start < 0 and type(record_size) is int and 0 <= offset < record_size:
        form_bytes = {"DW_FORM_data1": 1, "DW_FORM_data2": 2,
                      "DW_FORM_data4": 4, "DW_FORM_data8": 8, "DW_FORM_udata": 8}
        encoded = form_bytes.get(legacy.form)
        if encoded:
            modulus = 1 << (encoded * 8)
            candidate = start + modulus
            limit = 8 * (offset + storage)
            if (modulus // 2 <= legacy.value < modulus and bits <= 8 * storage
                    and 8 * offset <= candidate < limit < candidate + bits <= 8 * record_size):
                return candidate
    return start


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
        self.interface = None

    def name(self, die):
        if die.offset not in self.names:
            names = scope(die, nested=self.target_layout)
            if names is None and self.interface and die.get_parent().tag in RECORDS:
                # A nameless enclosing record already has a CU-local tag.
                # Its children must use that exact tag, including when
                # several levels of anonymous aggregates are involved.
                owner = self.name(die.get_parent())
                if owner and (not spelling(die.get_parent())
                              or die.get_parent().offset in self.interface.specializations):
                    names = [*owner[0], owner[1]]
            name = spelling(die, self.prefix + format(die.offset, "x"))
            if names is None or not re.fullmatch(r"[A-Za-z_]\w*", name, re.ASCII):
                if not self.interface or not (special := self.interface.specialization(die)):
                    return None
                names, name = special
            qualified = "::".join([*names, name])
            if not attribute(die, "declaration"):
                if qualified in self.claimed and self.claimed[qualified] != die.offset:
                    if self.interface and die.offset in self.interface.specializations:
                        return None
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
                prefix = "template<> " if self.interface and die.offset in self.interface.specializations else ""
                forward = wrapped(names, f"{prefix}{tag} {name};")
                if self.interface and die.offset in self.interface.callback_owners:
                    # Taking a member address requires the declaration of
                    # the member, not just its class's forward declaration.
                    if die.offset not in self.definitions:
                        self.definitions.setdefault(("specialization", die.offset), forward)
                else:
                    self.forwards[tuple([*names, name])] = forward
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
        if self.interface:
            line = self.interface.method(die, owner)
        else:
            line = self._legacy_method(die, owner)
        if not line:
            return None
        slot = None
        loc = attribute(die, "vtable_elem_location")
        if isinstance(loc, (list, bytes)):
            ops = DWARFExprParser(die.cu.structs).parse_expr(loc)
            if len(ops) == 1 and ops[0].op_name == "DW_OP_constu":
                slot = ops[0].args[0]
        return line, slot

    def _legacy_method(self, die, owner):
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
        return line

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
        if self.interface:
            children.extend(self.interface.supplements.get(die.offset, {}).values())
        natural = any(c.tag == "DW_TAG_inheritance" or attribute(c, "virtuality") for c in children)
        for child in children:
            if child.tag == "DW_TAG_inheritance":
                base = self.target(child)
                if not base:
                    return None
                if self.interface:
                    # Our explicit padding occupies the entire base. A derived
                    # field in reusable tail padding needs a different C++ layout.
                    at = attribute(child, "data_member_location")
                    offsets = [attribute(c, "data_member_location") for c in children
                               if c.tag == "DW_TAG_member" and not attribute(c, "declaration")]
                    if (type(at) is int and base[2] > 1
                            and any(type(n) is int and at <= n < at + base[2] for n in offsets)):
                        return None
                access = {1:"public", 2:"protected", 3:"private"}.get(attribute(child, "accessibility"), "public")
                bases.append(access + (" virtual " if attribute(child, "virtuality") else " ") + base[0].split(" ", 1)[-1])
            if child.tag == "DW_TAG_subprogram" and not attribute(child, "artificial"):
                if self.target_layout and attribute(child, "defaulted") == 1:
                    if self.interface:
                        self.interface.method(child, name)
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

        members = [c for c in children if c.tag == "DW_TAG_member"
                   and not attribute(c, "artificial") and not attribute(c, "declaration")]
        types = {m.offset: self.target(m) for m in members} if self.interface else {}
        bit_unit = self.target_layout and not natural and not union and bool(members)
        dense_scalars = bit_unit and cpp
        for member in members:
            base = types[member.offset] if self.interface else self.target(member)
            slot = None
            if not base:
                if (not self.interface or natural or sum(t is None for t in types.values()) != 1
                        or any(attribute(c, "artificial") and c.tag == "DW_TAG_member" for c in children)):
                    return None
                base = self.interface.bounded_slot(die, member, members, size)
                if not base:
                    return None
                slot = self.interface.opaque[die.offset]
            typ, suffix, width, align = base
            offset = attribute(member, "data_member_location", 0 if union else None)
            bits = attribute(member, "bit_size")
            start = member_bit_start(member, offset, bits, width, size)
            if start is None:
                return None
            if bits is not None and (not isinstance(bits, int) or not 0 < bits <= 8*width or suffix):
                return None
            if bits is None and start % 8:
                return None
            stop = start + (width*8 if bits is None else bits)
            if (start != 0 if union else start < cursor) or stop > 8*size:
                return None
            # The legacy DWARF bit offset is relative to an explicitly
            # described storage unit. Inserting a byte array into its
            # leading bits splits that unit into separate memory accesses.
            # Keep holes opaque while retaining the same allocation unit.
            storage_bits = 8 * attribute(member, "byte_size", width)
            whole = (bits is not None and isinstance(offset, int) and storage_bits == 8 * width
                     and offset * 8 <= cursor <= start and stop <= offset * 8 + storage_bits
                     and offset % align == 0)
            bit_unit = bit_unit and whole and width == size and offset == 0
            if dense_scalars:
                from forensics import dwarf
                base_type = dwarf.target(member)
                visited = set()
                while base_type and base_type.tag in QUALIFIERS and base_type.offset not in visited:
                    visited.add(base_type.offset)
                    base_type = dwarf.target(base_type)
                dense_scalars = (not slot and bits is None and start == cursor and offset == start // 8
                                 and base_type is not None and base_type.tag == "DW_TAG_base_type"
                                 and attribute(base_type, "encoding") in (2, 5, 6, 7, 8)
                                 and width == align and width in (1, 2, 4, 8) and offset % align == 0)
            if not union and not natural:
                if self.target_layout and whole and cursor < start:
                    fields.append(f"    {typ} pad_bit_{cursor} : {start - cursor}; /* Opaque bits */")
                    cursor = start
                padding(start)
            member_name = slot["field"] if slot else spelling(member, f"anon_{start}")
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
        # An unpacked non-POD member can cause Clang to ignore the
        # packing of an enclosing record. Every observed embedding must
        # admit the natural alignment, including in arrays of the owner.
        dense_alignment = (alignment if dense_scalars and cursor == size * 8
                           and self.embedding_alignment.get(die.offset, 0) % alignment == 0 else None)
        if not fields and not natural and size > 1:
            return None
        if union and cursor < size*8:
            fields.append(f"    unsigned char storage[{size}];")
        elif not union and not natural and (fields or not (self.target_layout and cpp)):
            padding(size*8)
        if self.interface and die.offset in self.interface.argument_alignment:
            alignment = gcd(alignment, self.interface.argument_alignment[die.offset])
        alignment = attribute(die, "alignment", gcd(alignment, size))
        if not isinstance(alignment, int) or alignment < 1 or alignment & (alignment-1) or size % alignment:
            return None
        if self.target_layout and natural:
            alignment = attribute(die, "alignment", None)
            if not alignment:
                inherited = [self.target(child)[3] for child in children if child.tag == "DW_TAG_inheritance"]
                alignment = gcd(size, max([8 if slots else 1, *inherited, alignment_hint(die)]))
        # A packed declaration weakens the optimizer's alignment facts
        # even when sizeof and all offsets happen to match. For complete
        # gapless scalar layouts retain the target's native member alignment.
        attributes = "" if natural or dense_alignment == alignment else f" __attribute__((packed, aligned({alignment})))"
        if bit_unit and stop == size * 8 and alignment >= align:
            attributes = f" __attribute__((aligned({alignment})))"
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
            # External static data members have no subobject offset. Keep
            # their class scope without consuming bytes in the class.
            for child in children:
                if (child.tag != "DW_TAG_member" or not attribute(child, "external")
                        or not attribute(child, "declaration") or "DW_AT_data_member_location" in child.attributes
                        or attribute(child, "artificial") or "DW_AT_const_value" in child.attributes):
                    continue
                member = spelling(child)
                value_type = child.get_DIE_from_attribute("DW_AT_type") if "DW_AT_type" in child.attributes else None
                if not (member and member.isascii() and member.isidentifier() and value_type):
                    continue
                binding = self.bindings.get((*names, name, member))
                if binding and binding["model"] == "global":
                    label = self.signature_type(value_type)
                    if not label or value_type.tag == "DW_TAG_array_type":
                        continue
                    components.append(f'    static {label} {member};')
                    self.import_members[child.offset] = dict(
                        cu=die.cu.cu_offset, die=child.offset, owner=die.offset, field=member,
                        typeDie=value_type.offset, **binding)
                elif binding:
                    # Weak Itanium TLS initializers must remain conditional.
                    # Let Clang synthesize the language-level guard and call.
                    label = self.signature_type(value_type)
                    if not label:
                        continue
                    kind = "thread_local" if binding["initializer"] else "__thread"
                    components.append(f'    static {kind} {label} {member} '
                                      f'__attribute__((tls_model("{binding["model"]}")));')
                    self.tls_members[child.offset] = dict(
                        cu=die.cu.cu_offset, die=child.offset, owner=die.offset, field=member,
                        typeDie=value_type.offset, **binding)
                elif scalar := _scalar_alias(value_type):
                    components.append(f"    static {scalar} {member};")
        prefix = "template<> " if self.interface and die.offset in self.interface.specializations else ""
        specializations = list(dict.fromkeys(row["specialization"] for child in children
                           if self.interface and (row := self.interface.methods.get(child.offset))
                           and "specialization" in row))
        self.publish(die, "\n".join([f"{prefix}{tag}{attributes} {name}{inheritance} {{", *components,
                                      *fields, *methods, "};", *specializations, *aliases, *checks]))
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

    _TYPES = RECORDS | {"DW_TAG_enumeration_type", "DW_TAG_typedef"}

    def __init__(self, cu, prefix, external, profile, defined=None, bindings=None, *, submit=None):
        super().__init__(prefix, external)
        self.bindings, self.tls_members, self.import_members = bindings or {}, {}, {}
        from forensics import dwarf, header_probe, target_headers

        self.files = dwarf.SourceFiles(cu.dwarfinfo, profile)
        if profile["language"] == "c++":
            from forensics.cpp_declarations import Interface
            self.interface = Interface(self, cu, defined or {})
        self.profile = profile
        self.includes, self.nested, self.origins = {}, {}, {}
        self.inline_headers = {}
        self.records, self.missing = {}, {}
        self.unproven = {}
        self.embedding_alignment = {}
        pending, forwards = {}, set()
        for die in cu.iter_DIEs():
            if die.tag == "DW_TAG_member" and not attribute(die, "declaration"):
                value = dwarf.target(die)
                visited = set()
                while value and value.tag in QUALIFIERS | {"DW_TAG_array_type"} and value.offset not in visited:
                    visited.add(value.offset)
                    value = dwarf.target(value)
                if value and value.tag in RECORDS:
                    parent = die.get_parent()
                    offset = attribute(die, "data_member_location", 0 if parent.tag == "DW_TAG_union_type" else None)
                    limits = (offset, attribute(parent, "byte_size"), attribute(parent, "alignment", 0),
                              attribute(die, "alignment", 0), self.embedding_alignment.get(value.offset, 0))
                    self.embedding_alignment[value.offset] = gcd(*limits) if all(type(v) is int for v in limits) else 1
            if die.tag == "DW_TAG_template_type_param" and profile["language"] == "c++":
                target = dwarf.target(die)
                if target and target.tag in RECORDS and self.files.declaration(target)["origin"] == "project":
                    namespace, tag = scope(target), spelling(target)
                    if namespace is not None and tag.isascii() and tag.isidentifier():
                        code = wrapped(namespace, tag_name(target) + " " + tag + ";")
                        forwards.add(" ".join(code.splitlines()))
            if die.tag == "DW_TAG_inlined_subroutine":
                provider = list(dwarf.chain(die))[-1]
                if public := self._include(provider):
                    self.inline_headers.setdefault(public["include"], set()).add("inline:" + dwarf.uid(provider))
            if die.tag not in self._TYPES:
                continue
            decl = self.files.declaration(die)
            standard = decl["namespace"] and decl["namespace"][0] in ("std", "__gnu_cxx")
            if decl["origin"] not in ("system", "standard-library") and not (
                    standard and decl["origin"] == "unknown"):
                continue
            qualified = dwarf.qualified(die)
            witness = self._include(die)
            size, align = self._dimensions(die)
            if (not witness and not decl["file"] and standard and attribute(die, "declaration")
                    and die.tag in RECORDS and profile["language"] == "c++"):
                witness = target_headers.candidate_header(profile, qualified)
                if witness:
                    self.includes.setdefault((witness["include"], witness["declarationHeader"]["path"]), witness)
            item = dict(**dwarf.ref(die), tag=die.tag, qualified=qualified, file=decl["file"],
                        line=decl["line"], size=size, alignment=align)
            self.origins[die.offset] = item
            if witness is None:
                self._reject(item, "no-public-header")
                continue
            item.update(header=witness["include"], declarationHeader=witness["declarationHeader"])
            name = qualified
            if not decl["namespace"] and die.get_parent().tag not in RECORDS and die.tag != "DW_TAG_typedef":
                # An elaborated tag in a typedef could introduce a new
                # forward declaration. Require a size check, or look up
                # the existing C++ name without declaring anything.
                if size:
                    tag = "enum" if die.tag == "DW_TAG_enumeration_type" else tag_name(die)
                    name = tag + " " + qualified
                elif profile["language"] != "c++":
                    self._reject(item, "unverified-incomplete-tag")
                    continue
            if not target_headers.safe_qualified(qualified) or not spelling(die):
                self._reject(item, "unusable-qualified-name")
                continue
            pending[die.offset] = (name, size, align)
        # Only immutable probe inputs may leave the DWARF reader thread.
        args = (profile, tuple(sorted({n for n, _ in self.includes})),
                tuple(dict.fromkeys(pending.values())), tuple(sorted(forwards)))
        self._pending = pending
        if submit is None:
            self.finish(header_probe.check(*args))
        else:
            self.probe_future = submit(*args)

    def finish(self, result):
        self.probes, failures = result
        pending = self._pending
        del self._pending
        for offset, spec in pending.items():
            item = self.origins[offset]
            if spec in failures:
                self._reject(item, "target-header-type-unverified", failures[spec])
            else:
                item.update(name=spec[0], status="target-checked")

    @staticmethod
    def _dimensions(die):
        from forensics import dwarf
        seen = set()
        extent = 1
        alignment = None
        while die and die.tag in QUALIFIERS | {"DW_TAG_array_type"}:
            identity = dwarf.uid(die)
            if identity in seen:
                return None, None
            seen.add(identity)
            alignment = alignment or attribute(die, "alignment")
            if die.tag == "DW_TAG_array_type":
                ranges = [d for d in die.iter_children() if d.tag == "DW_TAG_subrange_type"]
                if not ranges or attribute(die, "byte_stride") or attribute(die, "bit_stride"):
                    return None, None
                for bound in ranges:
                    count = attribute(bound, "count")
                    if count is None:
                        upper = attribute(bound, "upper_bound")
                        lower = attribute(bound, "lower_bound", 0)
                        if type(upper) is not int or type(lower) is not int:
                            return None, None
                        count = upper - lower + 1
                    if type(count) is not int or not 0 < count <= (1 << 31) // extent:
                        return None, None
                    extent *= count
            die = dwarf.target(die)
        if not die:
            return None, None
        size = attribute(die, "byte_size")
        if die.tag in ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
            size = size or die.cu["address_size"]
        return (size * extent if isinstance(size, int) else None), alignment or attribute(die, "alignment")

    def _reject(self, item, reason, detail=None):
        item.update(status="unproven", reason=reason)
        if detail:
            item["diagnostic"] = detail
        self.unproven[item["die"]] = item

    def _include(self, die):
        from forensics import target_headers
        # A nested DIE can inherit its public declaration path from its
        # enclosing type. Never manufacture a top-level stand-in for it.
        node = die
        while node is not None:
            decl = self.files.declaration(node)
            if decl["origin"] in ("system", "standard-library"):
                header = target_headers.public_header(decl, self.profile)
                if header:
                    self.includes[header["include"], header["declarationHeader"]["path"]] = header
                    return header
            node = node.get_parent()
            if not node or node.tag not in RECORDS:
                break
        original = self.files.declaration(die)
        if original["origin"] in ("system", "standard-library"):
            self.missing[die.offset] = original["file"]

    def system(self, die):
        """Project DIEs are absent. Every system DIE has a recorded disposition."""
        return self.origins.get(die.offset)

    def resolve(self, die):
        # Enter project nested definitions through their enclosing class.
        # Names from a public header were already checked in their real scope.
        if (self.interface and die.offset in self.interface.dependent_records
                and die.offset not in self.active and die.offset not in self.types):
            _, arg, _ = self.interface.dependent_records[die.offset]
            parent = arg.get_parent()
            if parent.offset not in self.active and not self.resolve(parent):
                return None
        if (self.profile["language"] == "c++" and self.system(die) is None
                and die.tag in RECORDS | {"DW_TAG_enumeration_type"}):
            parent = die.get_parent()
            if parent.tag in RECORDS and parent.offset not in self.active:
                if not self.resolve(parent):
                    return None
                return self.types.get(die.offset)
        return super().resolve(die)

    def signature_type(self, die):
        item = self.system(die)
        if item is not None:
            return item.get("name")
        if self.interface and die.offset in self.interface.dependent_records:
            spec = self.resolve(die)
            return spec[0] if spec else None
        return super().signature_type(die)

    def record(self, die, size):
        if not self.interface or die.offset not in self.interface.dependent_records:
            return super().record(die, size)
        key, arg, methods = self.interface.dependent_records[die.offset]
        typ = self.resolve(arg)
        if not typ or typ[1] or arg.offset not in self.nested or arg.get_parent().offset not in self.active:
            return None
        # The enclosing class can instantiate its field after completing
        # the nested type. Emit checks in that same scope, after the type.
        name = f"{key[-1]}<{typ[0]}>"
        qualified = "::".join([*key[:-1], name])
        self.names[die.offset] = (list(key[:-1]), name)
        for method in methods:
            if not self.interface.method(method, name):
                return None
            self.interface.methods[method.offset]["dependentOwner"] = True
        checks = [f'static_assert(sizeof(::{qualified}) == {size}, "record size");']
        for member in die.iter_children():
            if member.tag != "DW_TAG_member":
                continue
            offset = attribute(member, "data_member_location")
            field = spelling(member)
            checks.append(f'static_assert(__builtin_offsetof(::{qualified}, {field}) == {offset}, "field offset");')
        self.nested[arg.offset] = self.nested[arg.offset] + "\n" + "\n".join(checks)
        return tag_name(die) + " " + qualified, "", size, alignment_hint(die)

    def describe(self, die):
        item = self.system(die)
        size = attribute(die, "byte_size")
        if item is not None:
            name, size = item.get("name"), item["size"]
            if not name or not size:
                return None
            result = name, "", size, alignment_hint(die)
            if die.tag == "DW_TAG_typedef":
                return result
        else:
            result = super().describe(die)
            if not result or (die.tag not in RECORDS and not (
                    self.interface and die.tag == "DW_TAG_enumeration_type")) or not size:
                return result
            name = result[0] if self.profile["language"] == "c" else result[0].split(" ", 1)[-1]
        self.records[die.offset] = dict(name=name, die=die.offset, cu=die.cu.cu_offset, size=size,
                                         alignment=attribute(die, "alignment"), alignmentHint=result[3],
                                         system=item is not None, callingConvention=attribute(die, "calling_convention"))
        if self.interface and die.offset in self.interface.opaque:
            self.records[die.offset]["opaqueSlot"] = self.interface.opaque[die.offset]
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
        primaries = self.interface.nested_primaries.get(parent.offset, {}) if self.interface else {}
        return [*primaries.values(), *(text for offset, text in self.nested.items() if offset in owned)]

    def manifest(self, cu):
        # A nested type inside an unsupported enclosing class is not visible.
        visible = []
        for offset, row in self.records.items():
            node = cu.dwarfinfo.get_DIE_from_refaddr(offset)
            if self.interface and offset in self.interface.dependent_records:
                node = self.interface.dependent_records[offset][1]
            while node.get_parent().tag in RECORDS:
                node = node.get_parent()
            if row["system"] or node.offset in self.definitions:
                visible.append(row)
        members = []
        if self.interface:
            published = {r["die"] for r in visible}
            for row in self.interface.methods.values():
                if row["owner"] not in published:
                    row = dict(row, status="unresolved", reason="owner-not-emitted")
                members.append(row)
        return dict(headers=list(self.includes.values()), types=visible, headerProbes=self.probes,
                    memberDeclarations=members,
                    importedData=[b for b in self.import_members.values() if b["owner"] in published]
                    if self.interface else [],
                    threadLocals=[b for b in self.tls_members.values() if b["owner"] in published]
                    if self.interface else [],
                    declarationSurfaces=list(self.interface.surfaces.values()) if self.interface else [],
                    systemTypes=[r for r in self.origins.values() if r["status"] == "target-checked"],
                    unprovenSystemTypes=list(self.unproven.values()),
                    unresolvedHeaders=[dict(die=k, file=v) for k, v in self.missing.items()])


def header(cu, prefix="so2src_", external=None, exported=None, *, target=None, manifest=None, defined=None,
           pending_includes=None, bindings=None, prepared=None):
    layouts = prepared
    if layouts is None:
        layouts = (TargetLayouts(cu, prefix, external, target, defined, bindings)
                   if cu and target is not None else LayoutTypes(prefix, external))
    unsupported = []
    aliases = {}
    for die in cu.iter_DIEs() if cu else ():
        if die.tag == "DW_TAG_typedef" and exported is None and (
                not layouts.target_layout or layouts.system(die) is None):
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
        includes = {k for k, _ in layouts.includes}
        if pending_includes is not None:
            # Keep the generated include plan structured until ELF attribution.
            # A single type declaration, even an unproved one, prevents moving its header.
            pending_includes.clear()
            required = {r.get("header") for r in layouts.origins.values()}
            pending_includes["includes"] = {
                path: sorted(layouts.inline_headers.get(path, ())) if path not in required else []
                for path in sorted(includes)
            }
            include_position = len(lines)
        else:
            lines.extend(f"#include <{path}>" for path in sorted(includes))
    for key, types in aliases.items():
        if (len(types) == 1 and None not in types and key not in layouts.forwards
                and "::".join(key) not in layouts.claimed):
            lines.append(wrapped(key[:-1], f"typedef {next(iter(types))} {key[-1]};"))
    if layouts.definitions:
        lines.extend(["#ifdef __cplusplus", "#define SO2SRC_ASSERT static_assert", "#else",
                      "#define SO2SRC_ASSERT _Static_assert", "#endif", *layouts.forwards.values(), *layouts.definitions.values(), "#undef SO2SRC_ASSERT"])
    if pending_includes is not None and layouts.target_layout:
        pending_includes["suffix"] = "".join(line + "\n" for line in lines[include_position:])
    return "\n".join(lines) + "\n", unsupported
