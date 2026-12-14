"""Render project declarations only from typed DIEs. Never paste demangler output."""

import itertools
from collections import defaultdict
from hashlib import sha256
from math import gcd

from dwarf_header_gen import (
    QUALIFIERS,
    RECORDS,
    _scalar_alias,
    alignment_hint,
    attribute,
    scope,
    spelling,
    tag_name,
    wrapped,
)

from forensics import dwarf, itanium

# Grammar tokens, not a list of observed symbol spellings.
OPERATORS = frozenset({
    "+", "-", "*", "/", "%", "^", "&", "|", "~", "!", "=", "<", ">",
    "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", "<<", ">>", "<<=", ">>=",
    "==", "!=", "<=", ">=", "<=>", "&&", "||", "++", "--", ",", "->*", "->",
    "()", "[]", "new", "new[]", "delete", "delete[]", "co_await",
})
PARAMETERS = {"DW_TAG_formal_parameter", "DW_TAG_unspecified_parameters"}
TEMPLATE = {"DW_TAG_template_type_param", "DW_TAG_template_value_param", "DW_TAG_GNU_template_parameter_pack"}


def ident(name):
    return name.isascii() and name.isidentifier()


def _canonical(die):
    """Peel typedef DIEs while retaining cv/ref and actual record identity."""
    parts, seen = [], set()
    while die:
        if die.offset in seen:
            raise ValueError("cyclic template type")
        seen.add(die.offset)
        if die.tag not in QUALIFIERS | {"DW_TAG_pointer_type", "DW_TAG_reference_type",
                                       "DW_TAG_rvalue_reference_type"}:
            return (*parts, dwarf.uid(die))
        if die.tag != "DW_TAG_typedef":
            parts.append(die.tag)
        die = dwarf.target(die)
    return (*parts, None)


def _this(typ):
    if not typ or typ.tag != "DW_TAG_pointer_type":
        return None
    qualifiers = []
    target = dwarf.target(typ)
    seen = set()
    while target and target.tag in QUALIFIERS:
        if target.offset in seen:
            return None
        seen.add(target.offset)
        if target.tag in {"DW_TAG_const_type", "DW_TAG_volatile_type"}:
            qualifiers.append(" const" if target.tag == "DW_TAG_const_type" else " volatile")
        target = dwarf.target(target)
    if target and target.tag in RECORDS:
        return target, "".join(qualifiers)


def _params(die):
    return [c for c in die.iter_children() if c.tag in PARAMETERS]


def _dependent_values(cu, required):
    """Infer a dependent integral parameter only across distinct type instances.

    DWARF records a concrete type for each instantiation. Declaring a
    primary template from the first instance alone loses later, wider
    instantiations. Require the same unique earlier type parameter in
    every observation before introducing a dependency.
    """
    families = defaultdict(list)
    for offset in required:
        die = cu.dwarfinfo.get_DIE_from_refaddr(offset)
        base, separator, _ = spelling(die).partition("<")
        if not separator or not ident(base) or (names := scope(die, nested=True)) is None:
            continue
        args = [c for c in die.iter_children() if c.tag in TEMPLATE]
        if not args or not any(a.tag == "DW_TAG_template_value_param" for a in args):
            continue
        shape = tuple(c.tag for c in args)
        types = tuple(_canonical(dwarf.target(c)) for c in args)
        families[(*names, base), shape].append((offset, types))
    result = defaultdict(dict)
    for (_, shape), rows in families.items():
        for pos, kind in enumerate(shape):
            if kind != "DW_TAG_template_value_param" or len({t[pos] for _, t in rows}) < 2:
                continue
            options = [i for i in range(pos) if shape[i] == "DW_TAG_template_type_param"
                       and all(t[i] == t[pos] and t[i][-1] is not None for _, t in rows)]
            if len(options) == 1:
                for offset, _ in rows:
                    result[offset][pos] = options[0]
    return result


def _integer_argument(typ, value):
    width, encoding = attribute(typ, "byte_size"), attribute(typ, "encoding")
    if width not in (1, 2, 4, 8) or encoding not in (2, 5, 6, 7, 8):
        return
    bits = width * 8
    if encoding == 2:
        return {0: "false", 1: "true"}.get(value)
    if not -(1 << (bits - 1)) <= value < (1 << bits):
        return
    value %= 1 << bits
    if encoding in (5, 6) and value >= (1 << (bits - 1)):
        value -= 1 << bits
    if value == -(1 << 63):
        return "(-9223372036854775807LL - 1)"
    return str(value) + ("ULL" if value >= 1 << 63 else "")


def _base(typ):
    seen = set()
    while typ and typ.tag in QUALIFIERS:
        if typ.offset in seen:
            return None
        seen.add(typ.offset)
        typ = dwarf.target(typ)
    return typ


def _dependent_record(die):
    """Describe a one-type-parameter layout independently of the actual type.

    This is useful for T::Nested appearing in a by-value field of T.
    Explicit specialization cannot name that argument before T is defined.
    Project only fields whose type is the parameter itself or an invariant
    scalar. Member signatures must also be independent of the argument.
    """
    names = scope(die)
    base, sep, _ = spelling(die).partition("<")
    if names is None or not sep or not ident(base) or die.tag == "DW_TAG_union_type":
        return
    children = list(die.iter_children())
    params = [p for p in children if p.tag in TEMPLATE]
    if len(params) != 1 or params[0].tag != "DW_TAG_template_type_param":
        return
    arg = dwarf.target(params[0])
    if not arg or arg.tag not in RECORDS or not attribute(arg, "byte_size"):
        return
    fields, methods = [], {}
    for child in children:
        if child.tag == "DW_TAG_inheritance" or attribute(child, "virtuality"):
            return
        if child.tag == "DW_TAG_member":
            typ = dwarf.target(child)
            name = spelling(child)
            if (not ident(name) or not typ or attribute(child, "artificial")
                    or attribute(child, "declaration") or "DW_AT_bit_size" in child.attributes
                    or type(attribute(child, "data_member_location")) is not int):
                return
            if _canonical(typ) == _canonical(arg):
                fields.append((None, name))
            elif scalar := _scalar_alias(typ):
                fields.append((scalar, name))
            else:
                return
        elif child.tag == "DW_TAG_subprogram" and not attribute(child, "artificial"):
            role = dwarf.role(child)
            if role == "destructor" or dwarf.transfer_kind(child):
                return
            name = base if role == "constructor" else spelling(child)
            if (not ident(name) or dwarf.target(child) or attribute(child, "deleted")
                    or attribute(child, "defaulted") or any(t.tag in TEMPLATE for t in child.iter_children())):
                continue
            formals = _params(child)
            if (len(formals) != 1 or not attribute(formals[0], "artificial")
                    or _this(dwarf.target(formals[0])) != (die, "")
                    or attribute(child, "reference") or attribute(child, "rvalue_reference")):
                continue
            methods[(role, name)] = child
    if any(typ is None for typ, _ in fields):
        return (*names, base), arg, tuple(fields), methods


def _procedure(pointer):
    ptr = _base(pointer)
    if ptr and ptr.tag == "DW_TAG_pointer_type":
        sig = _base(dwarf.target(ptr))
        if sig and sig.tag == "DW_TAG_subroutine_type":
            return sig


def _prototype(decl):
    """Identity of an ordinary function type in this CU, including its result."""
    args = []
    for param in _params(decl):
        if (param.tag != "DW_TAG_formal_parameter" or dwarf.inherited(param, "artificial")
                or not (typ := dwarf.target(param))):
            return
        args.append(_canonical(typ))
    return _canonical(dwarf.target(decl)), tuple(args)


class Interface:
    """One CU owns its declaration ledger and every revision before it is frozen."""

    def __init__(self, layouts, cu, defined):
        from project_layout import ranges

        self.layouts = layouts
        self.methods, self.opaque, self.specializations = {}, {}, {}
        self.instances = defaultdict(list)
        self.inline_decls = {}
        self.member_templates = {}
        self.supplements = defaultdict(dict)
        self.primaries = {}
        self.nested_primaries = defaultdict(dict)
        self.required, self.naming = set(), set()
        self.surfaces = {}
        self.callback_owners = set()
        self.specialized_methods = defaultdict(set)
        for die in cu.iter_DIEs():
            if die.tag == "DW_TAG_inlined_subroutine":
                # A concrete inline instance can be the only consumer
                # of a class in this CU. Its declaration identifies the
                # receiver even when no standalone symbol was emitted.
                decl = list(dwarf.chain(die))[-1]
                if (decl.cu == cu and decl.tag == "DW_TAG_subprogram"
                        and layouts.files.declaration(decl)["origin"] == "project"):
                    if (dwarf.method_owner(decl) and dwarf.linkage(decl)
                            and any(c.tag in TEMPLATE for c in decl.iter_children())):
                        self.inline_decls[decl.offset] = dwarf.linkage(decl)
                    self._require(dwarf.method_owner(decl))
                    self._require(dwarf.target(decl))
                    for param in _params(decl):
                        self._require(dwarf.target(param))
                continue
            if (die.tag == "DW_TAG_variable" and not attribute(die, "declaration")
                    and die.get_parent().tag in {"DW_TAG_namespace", "DW_TAG_compile_unit"}
                    and "DW_AT_location" in die.attributes and dwarf.linkage(die)
                    and layouts.files.declaration(die)["origin"] == "project"):
                # Addressable static objects also consume complete layouts,
                # even if their constructor has no out-of-line definition.
                self._require(dwarf.target(die))
            if die.tag != "DW_TAG_subprogram" or not (
                "DW_AT_low_pc" in die.attributes or "DW_AT_ranges" in die.attributes
            ):
                continue
            decl = list(dwarf.chain(die))[-1]
            if decl.cu != cu:
                continue
            owner = dwarf.method_owner(decl)
            names = dwarf.lifetime_symbols(dwarf.linkage(die), dwarf.role(decl), declaration=True,
                                            virtual=bool(dwarf.inherited(die, "virtuality")))
            if not names and not owner and dwarf.inherited(die, "external"):
                names.add(spelling(decl))
            pcs = {defined[n] for n in names if n in defined}
            if not pcs or not any(start in pcs for start, _ in ranges(die, cu.dwarfinfo)):
                continue
            if owner:
                self.instances[decl.offset].append(die)
                self.specialized_methods[owner.offset].update(names.intersection(defined))
                if owner != decl.get_parent() and not attribute(decl, "virtuality"):
                    self.supplements[owner.offset][decl.offset] = decl
            if layouts.files.declaration(die)["origin"] == "project":
                self._require(owner)
                self._require(dwarf.target(die))
                for param in _params(decl) or _params(die):
                    self._require(dwarf.target(param))
        self.dependencies = _dependent_values(cu, self.required)
        self._index_callbacks(cu)
        self.dependent_records = {}
        self.argument_alignment = {}
        self._dependent_records(cu)

    def _dependent_records(self, cu):
        """Match families across real, distinct specializations in this CU."""
        families = defaultdict(list)
        for offset in sorted(self.required):
            die = cu.dwarfinfo.get_DIE_from_refaddr(offset)
            if (not attribute(die, "byte_size") or self.layouts.files.declaration(die)["origin"] != "project"
                    or not (item := _dependent_record(die))):
                continue
            key, arg, fields, methods = item
            families[key, fields].append((die, arg, methods))
        candidates = defaultdict(list)
        for (key, fields), rows in families.items():
            if (len({arg.offset for _, arg, _ in rows}) >= 2
                    and any(arg.get_parent().tag in RECORDS for _, arg, _ in rows)):
                candidates[key].append((fields, rows))
        for key, choices in candidates.items():
            if len(choices) != 1:
                continue
            fields, rows = choices[0]
            common = set.intersection(*(set(m) for _, _, m in rows))
            base = key[-1]
            if ("constructor", base) not in common:
                continue
            tag = tag_name(rows[0][0])
            if any(tag_name(die) != tag for die, _, _ in rows):
                continue
            self.primaries[key] = f"template<class> {tag} {base};"
            text = [f"template<class so2src_T> {tag} {base} {{"]
            text.extend(f'    {typ or "so2src_T"} {name};' for typ, name in fields)
            for role, selector in sorted(common):
                prefix = "" if role == "constructor" else "void "
                text.append(f"    {prefix}{selector}();")
            text.append("};")
            guard = "SO2SRC_PRIMARY_" + sha256("::".join(key).encode()).hexdigest()[:24]
            definition = wrapped(key[:-1], "\n".join(text))
            self.layouts.definitions[("primary", key)] = f"#ifndef {guard}\n#define {guard}\n{definition}\n#endif"
            for die, arg, methods in rows:
                parent = arg.get_parent()
                if (parent.tag in RECORDS and self.layouts.files.declaration(arg)["origin"] == "project"
                        and any(c.tag == "DW_TAG_member" and not attribute(c, "declaration")
                                and _base(dwarf.target(c)) == die for c in parent.iter_children())):
                    self.dependent_records[die.offset] = (key, arg, [methods[s] for s in sorted(common)])
                    # A primary with natural field placement cannot have
                    # an alignment exceeding its stride or any observed
                    # offset of its argument. Only constrain an inferred
                    # alignment. DW_AT_alignment always takes precedence.
                    bound = attribute(die, "byte_size")
                    for child in die.iter_children():
                        if child.tag == "DW_TAG_member" and _base(dwarf.target(child)) == arg:
                            bound = gcd(bound, attribute(child, "data_member_location"))
                    self.argument_alignment[arg.offset] = gcd(
                        bound, self.argument_alignment.get(arg.offset, alignment_hint(arg)))

    def _index_callbacks(self, cu):
        """Resolve pointer arguments from real specializations and matching DIEs.

        A function-pointer NTTP usually has no DW_AT_const_value. A string
        printed as part of DW_AT_name is not evidence for its target.
        """
        owners, prototypes = {}, set()
        self.callback_args = {}
        self.callables = defaultdict(list)
        # A type parameter with no DW_AT_type can represent void. Confirm
        # the parameter position against an actual Itanium specialization
        # in the same declaration, even when all its methods were inlined.
        for offset in self.required:
            owner = cu.dwarfinfo.get_DIE_from_refaddr(offset)
            children = list(owner.iter_children())
            if any(c.tag == "DW_TAG_template_type_param" and "DW_AT_type" not in c.attributes
                   for c in children):
                names = {dwarf.linkage(c) for c in children if c.tag == "DW_TAG_subprogram" and dwarf.linkage(c)}
                if names:
                    owners[offset] = names
        for offset, symbols in self.specialized_methods.items():
            if offset not in self.required:
                continue
            owner = cu.dwarfinfo.get_DIE_from_refaddr(offset)
            for arg in owner.iter_children():
                if (arg.tag == "DW_TAG_template_value_param" and (sig := _procedure(dwarf.target(arg)))
                        and (prototype := _prototype(sig))):
                    prototypes.add(prototype)
                    owners.setdefault(offset, set()).update(symbols)
        templates = set(self.inline_decls.values())
        for offset in self.instances:
            decl = cu.get_DIE_from_refaddr(offset)
            if any(c.tag == "DW_TAG_template_value_param" for c in decl.iter_children()):
                templates.add(dwarf.linkage(decl))
        if not owners and not templates:
            return
        candidates = {}
        for decl in cu.iter_DIEs() if prototypes else ():
            if (decl.tag != "DW_TAG_subprogram" or not attribute(decl, "declaration")
                    or "DW_AT_object_pointer" in decl.attributes or not (linkage := dwarf.linkage(decl))
                    or (proto := _prototype(decl)) not in prototypes
                    or self.layouts.files.declaration(decl)["origin"] != "project"):
                continue
            candidates.setdefault(linkage, []).append((proto, decl))
        symbols = set(candidates).union(templates, *owners.values())
        parsed, _ = itanium.parse(symbols)
        for symbol in templates:
            if instance := itanium.method_instance(parsed.get(symbol)):
                self.member_templates[symbol] = instance
        for symbol, rows in candidates.items():
            fn = itanium.function(parsed.get(symbol))
            if not fn or not fn["name"] or fn["cv"] or fn["ref"]:
                continue
            for proto, decl in rows:
                if dwarf.qualified(decl) == "::".join(fn["name"]):
                    self.callables[proto, fn["name"]].append((parsed[symbol], decl))
        for offset, symbols in owners.items():
            owner = cu.dwarfinfo.get_DIE_from_refaddr(offset)
            ns = scope(owner)
            if ns is None:
                continue
            path = (*ns, spelling(owner).partition("<")[0])
            values = []
            for symbol in sorted(symbols):
                method = itanium.template_method(parsed.get(symbol))
                if method and method[0] == path:
                    values.append(method[1])
            if values and all(v == values[0] for v in values):
                self.callback_args[offset] = values[0]

    def _callback_surface(self, owner):
        """Make nested names and static declarations available without a size."""
        if owner.offset in self.surfaces:
            return True
        names, name = scope(owner), spelling(owner)
        if (names is None or not ident(name) or owner.offset in self.layouts.active
                or not attribute(owner, "declaration") or attribute(owner, "byte_size")
                or owner.tag not in {"DW_TAG_class_type", "DW_TAG_structure_type"}
                or self.layouts.files.declaration(owner)["origin"] in ("system", "standard-library")):
            return False
        children = list(owner.iter_children())
        if any(c.tag in {"DW_TAG_member", "DW_TAG_inheritance"} or attribute(c, "virtuality")
               for c in children):
            return False
        self.layouts.active.add(owner.offset)
        try:
            nested = [f"    {tag_name(c)} {spelling(c)};" for c in children
                      if c.tag in RECORDS and ident(spelling(c))]
            methods = {}
            for child in children:
                if (child.tag != "DW_TAG_subprogram" or attribute(child, "artificial")
                        or dwarf.role(child) != "method" or not ident(spelling(child))
                        or any(c.tag in TEMPLATE for c in child.iter_children())):
                    continue
                if line := self.method(child, name):
                    methods[line] = child.offset
            if not methods:
                return False
            bodies = self.layouts.nested_definitions(owner, children)
            self.layouts.publish(owner, "\n".join([
                "// Declaration surface only. No object layout is known.",
                f"struct {name} {{", f"    {name}() = delete;",
                f"    {name}(const {name}&) = delete;",
                f"    {name}& operator=(const {name}&) = delete;",
                *nested, *bodies, *methods, "};"]))
            self.surfaces[owner.offset] = dict(**dwarf.ref(owner), name="::".join([*names, name]),
                                                methods=sorted(methods.values()))
            return True
        finally:
            self.layouts.active.remove(owner.offset)

    def callback(self, owner, position, sig):
        actual = self.callback_args.get(owner.offset, ())
        if position >= len(actual):
            return
        expr = actual[position]
        if expr[:2] != ["PrefixExpr", "&"] or not (fn := itanium.function(expr[2])):
            return
        choices = [decl for node, decl in self.callables[_prototype(sig), fn["name"]] if node == expr[2]]
        if len(choices) != 1:
            return
        decl, = choices
        record = dwarf.method_owner(decl)
        if not record or not (self.layouts.resolve(record) or self._callback_surface(record)):
            return
        row = self.methods.get(decl.offset)
        if (not row or row["status"] != "proposed" or not row["static"] or row["deleted"]
                or row["qualifiers"]):
            return
        self.callback_owners.add(owner.offset)
        return f'{row["result"]} (*)({row["parameters"]})', "&::" + "::".join(fn["name"])

    def _require(self, die):
        """Follow project layout dependencies, stopping at indirection and system boundaries."""
        die = _base(die)
        if not die or die.tag not in RECORDS or die.offset in self.required:
            return
        self.required.add(die.offset)
        if self.layouts.files.declaration(die)["origin"] != "project":
            return
        for child in die.iter_children():
            if child.tag in {"DW_TAG_inheritance", "DW_TAG_template_type_param", "DW_TAG_member"} and not attribute(
                child, "declaration"
            ):
                self._require(dwarf.target(child))

    def arguments(self, die):
        """Reconstruct concrete arguments. Packs, expressions and partial lists stay unknown."""
        types, args = [], []
        dependent = self.dependencies.get(die.offset, {})
        for child in die.iter_children():
            if child.tag not in TEMPLATE:
                continue
            target = dwarf.target(child)
            if (child.tag == "DW_TAG_template_type_param" and not target
                    and "DW_AT_type" not in child.attributes):
                encoded = self.callback_args.get(die.offset, ())
                if (len(args) >= len(encoded) or encoded[len(args)] != ["NameType", "void"]
                        or len(args) in dependent.values()):
                    return None
                types.append("class")
                args.append(encoded[len(args)][1])
                continue
            if child.tag == "DW_TAG_template_value_param" and (sig := _procedure(target)):
                if not (pair := self.callback(die, len(args), sig)):
                    return None
                types.append(pair[0])
                args.append(pair[1])
                continue
            base = _base(target)
            if not base or base.tag not in RECORDS | {"DW_TAG_base_type"}:
                return None
            # A tag argument may only select the specialization. The tag
            # itself needs no size unless actually used by value.
            if base.tag in RECORDS and (
                die.offset not in self.required or scope(base) is None or self.layouts.system(base)
                or child.tag != "DW_TAG_template_type_param"
            ):
                return None
            typ = self.layouts.signature_type(target)
            if not typ:
                return None
            if child.tag == "DW_TAG_template_type_param":
                pos = len(args)
                types.append("class" + (f" so2src_type_{pos}" if pos in dependent.values() else ""))
                args.append(typ)
            elif (
                child.tag == "DW_TAG_template_value_param"
                and type(value := attribute(child, "const_value")) is int
            ):
                if (operand := _integer_argument(base, value)) is None:
                    return None
                position = dependent.get(len(args))
                types.append(typ if position is None else f"so2src_type_{position}")
                args.append(operand)
            else:
                return None
        if args:
            return ", ".join(types), ", ".join(args)

    def specialization(self, die):
        parent = die.get_parent()
        nested = parent.tag in RECORDS
        names = scope(die, nested=nested)
        base, sep, _ = spelling(die).partition("<")
        if (
            not sep
            or names is None
            or nested and die.offset not in self.required
            or not ident(base)
            or die.tag not in RECORDS
            or self.layouts.files.declaration(die)["origin"] != "project"
        ):
            return None
        if die.offset in self.naming:
            return None
        self.naming.add(die.offset)
        try:
            rendered = self.arguments(die)
        finally:
            self.naming.remove(die.offset)
        if not rendered:
            return None
        params, args = rendered
        key = (*names, base)
        decl = f"template<{params}> {tag_name(die)} {base};"
        if self.primaries.setdefault(key, decl) != decl:
            return None
        if nested:
            self.nested_primaries[parent.offset][key] = decl
        else:
            self.layouts.forwards[key] = wrapped(names, decl)
        name = f"{base}<{args}>"
        self.specializations[die.offset] = name
        return names, name

    def _parameters(self, decl):
        """A concrete signature may repair an incomplete specification, never a namesake."""
        original = _params(decl)
        role, linkage = dwarf.role(decl), dwarf.linkage(decl)
        virtual = bool(dwarf.inherited(decl, "virtuality"))
        variants = dwarf.lifetime_symbols(linkage, role, declaration=True, virtual=virtual)
        candidates = {}
        for instance in self.instances[decl.offset]:
            if not variants.intersection(
                dwarf.lifetime_symbols(dwarf.linkage(instance), role, declaration=True, virtual=virtual)
            ):
                continue
            params = _params(instance)
            if not params or len(params) < len(original):
                continue
            identity = [_canonical(dwarf.target(instance))]
            for p in params:
                typ = dwarf.target(p)
                if not typ and p.tag == "DW_TAG_formal_parameter":
                    break
                identity.append((p.tag, bool(dwarf.inherited(p, "artificial")), _canonical(typ) if typ else None))
            else:
                candidates[tuple(identity)] = instance, params
        if len(candidates) == 1:
            instance, params = next(iter(candidates.values()))
            if (
                (dwarf.target(instance) and not dwarf.target(decl))
                or len(params) > len(original)
                or any(p.tag == "DW_TAG_formal_parameter" and not dwarf.target(p) for p in original)
            ):
                return instance, params
        return decl, original

    def _primary(self, decl, params, arguments):
        """Reconstruct a primary from DIE identities and its concrete ABI.

        The mangled specialization, including dependency on each template
        parameter, must subsequently be reproduced by Clang.
        """
        formal, actual, args = [], [], list(arguments)
        ordinary = [dwarf.target(p) for p in params if not dwarf.inherited(p, "artificial")]
        abi = self.member_templates.get(dwarf.linkage(decl))
        if not self.instances.get(decl.offset) and not (decl.offset in self.inline_decls and abi):
            return None
        if not all(ordinary):
            return None
        templates = [p for p in decl.iter_children() if p.tag in TEMPLATE]
        if abi and (abi["name"][:-1] != tuple(spelling(s) for s in dwarf.scopes(decl))
                    or abi["name"][-1] != spelling(decl).partition("<")[0]
                    or len(abi["templates"]) != len(templates) or len(abi["parameters"]) != len(ordinary)):
            return None
        for i, child in enumerate(templates):
            name = f"so2src_type_{i}"
            if child.tag == "DW_TAG_GNU_template_parameter_pack":
                if child != templates[-1]:
                    return None
                items = list(child.iter_children())
                if any(p.tag != "DW_TAG_template_type_param" for p in items):
                    return None
                if abi and (abi["templates"][i][0] != "TemplateArgumentPack"
                            or len(abi["templates"][i][1]) != len(items)):
                    return None
                types = [dwarf.target(p) for p in items]
                if not all(types) or len(types) > len(args):
                    return None
                first = len(args) - len(types)
                if [_canonical(t) for t in types] != [_canonical(t) for t in ordinary[first:]]:
                    return None
                formal.append("class... " + name)
                actual.extend(arguments[first:])
                args[first:] = [name + "..."]
            elif child.tag == "DW_TAG_template_type_param":
                target = dwarf.target(child)
                if not target or not (spelled := self.layouts.signature_type(target)):
                    return None
                formal.append("class " + name)
                actual.append(spelled)
                for j, param in enumerate(ordinary):
                    if _canonical(param) == _canonical(target):
                        args[j] = name
            elif child.tag == "DW_TAG_template_value_param" and abi:
                value = abi["templates"][i]
                target = dwarf.target(child)
                if (not target or target.tag != "DW_TAG_pointer_type" or dwarf.target(target)
                        or attribute(child, "const_value") != 0
                        or value != ["EnumLiteral", ["PointerType", ["NameType", "void"]], "0"]):
                    return None
                formal.append("void *" + name)
                actual.append("nullptr")
            else:
                return None
        return ", ".join(formal), ", ".join(actual), ", ".join(args)

    def method(self, decl, owner):
        role = dwarf.role(decl)
        record = dwarf.method_owner(decl)
        row = self.methods[decl.offset] = dict(
            **dwarf.ref(decl),
            owner=record.offset,
            linkage=dwarf.linkage(decl),
            role=role,
            status="unresolved",
            reason="unrenderable-signature",
        )
        if attribute(decl, "defaulted") == 1:
            row.update(status="implicit", reason="compiler-defaulted")
            return None
        instance, params = self._parameters(decl)
        typ = dwarf.target(instance)
        result = self.layouts.signature_type(typ) if typ else "void"
        if not result:
            row["reason"] = "unproven-result-type"
            return None
        name = spelling(decl)
        arguments, quals, method = [], "", False
        for param in params:
            if param.tag == "DW_TAG_unspecified_parameters":
                arguments.append("...")
                continue
            target = dwarf.target(param)
            if dwarf.inherited(param, "artificial"):
                obj = _this(target)
                if method or not obj or obj[0].offset != record.offset:
                    row["reason"] = "ambiguous-object-parameter"
                    return None
                method, quals = True, obj[1]
                continue
            part = self.layouts.signature_type(target) if target else None
            if not part:
                row.update(reason="unproven-parameter-type", parameter=param.offset)
                return None
            arguments.append(part)
        if attribute(decl, "reference"):
            quals += " &"
        if attribute(decl, "rvalue_reference"):
            quals += " &&"
        lifetime = role in ("constructor", "destructor")
        base = owner.partition("<")[0]
        conversion = False
        if lifetime:
            name = ("~" if role == "destructor" else "") + base
        elif name.startswith("operator") and not ident(name):
            token = name[len("operator") :].strip()
            if token in OPERATORS:
                name = "operator " + token
            elif token and method and not arguments and typ:
                name, conversion = "operator " + result, True
            else:
                return None
        elif not ident(name):
            name = name.partition("<")[0]
            if not ident(name) or not any(c.tag in TEMPLATE for c in decl.iter_children()):
                return None
        virtual = attribute(decl, "virtuality", 0)
        prefix = "virtual " if virtual else "" if method or lifetime else "static "
        suffix = " = delete;" if attribute(decl, "deleted") else " = 0;" if virtual == 2 else ";"
        ret = "" if lifetime or conversion else result + " "
        args = ", ".join(arguments)
        header = f"{ret}{name}({args}){quals}"
        if any(c.tag in TEMPLATE for c in decl.iter_children()):
            # Admit only concrete specializations with reconstructible template parameters.
            # The specialization declaration is outside the class, never a second class body.
            types = self._primary(decl, params, arguments)
            if (
                not types
                or virtual
                or lifetime
                or conversion
                or suffix != ";"
                or record.get_parent().tag in RECORDS
            ):
                row["reason"] = "unresolved-template-arguments"
                return None
            formals, values, dependent = types
            header = f"{ret}{name}({dependent}){quals}"
            prefix = f"template<{formals}> " + prefix
            row["specialization"] = f"template<> {ret}{owner}::{name}<{values}>({args}){quals};"
            name += f"<{values}>"
        row.pop("reason")
        if record != decl.get_parent():
            row["revision"] = "elf-linked-object-pointer"
        elif instance != decl:
            row["revision"] = "elf-linked-concrete-signature"
        row.update(
            status="proposed",
            signatureDie=instance.offset,
            selector=name,
            conversion=conversion,
            result=result,
            parameters=args,
            qualifiers=quals,
            static=not method and not lifetime,
            deleted=bool(attribute(decl, "deleted")),
        )
        return f"    {prefix}{header}{suffix}"

    def bounded_slot(self, die, member, fields, size):
        """Only a single private field with independently known, non-overlapping storage."""
        if (
            die.tag not in {"DW_TAG_class_type", "DW_TAG_structure_type"}
            or not ident(spelling(die))
            or scope(die, nested=True) is None
            or self.layouts.name(die)[1] != spelling(die)
            or attribute(member, "accessibility", 3 if die.tag == "DW_TAG_class_type" else 1) != 3
            or self.layouts.files.declaration(die)["origin"] != "project"
            or any(
                attribute(f, k) is not None
                for f in fields
                for k in ("bit_size", "data_bit_offset", "bit_offset")
            )
        ):
            return None
        offsets = [attribute(f, "data_member_location") for f in fields] + [size]
        if any(type(n) is not int or n < 0 for n in offsets) or any(
            a >= b for a, b in itertools.pairwise(offsets)
        ):
            return None
        i = fields.index(member)
        lo, hi = offsets[i : i + 2]
        typ = _base(dwarf.target(member))
        if not typ or typ.tag == "DW_TAG_array_type":
            return None
        width = attribute(typ, "byte_size")
        if typ.tag == "DW_TAG_pointer_type":
            width = width or die.cu["address_size"]
        if width is not None and (type(width) is not int or not 0 < width <= hi - lo):
            return None
        if width is None and hi == size:
            return None
        align = alignment_hint(typ)
        if (
            not attribute(die, "alignment")
            and not attribute(typ, "alignment")
            and typ.tag not in {"DW_TAG_pointer_type", "DW_TAG_base_type"}
            and not width
        ):
            return None
        name = f"so2src_unproven_{die.cu.cu_offset:x}_{die.offset:x}_{member.offset:x}"
        slot = dict(
            **dwarf.ref(member),
            owner=die.offset,
            field=name,
            offset=lo,
            width=hi - lo,
            typeDie=typ.offset,
            reason="unproven-private-field",
        )
        self.opaque[die.offset] = slot
        return "unsigned char", f"[{hi - lo}]", hi - lo, gcd(align, size, lo)
