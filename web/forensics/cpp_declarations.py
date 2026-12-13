"""Render project declarations only from typed DIEs. Never paste demangler output."""

import itertools
from collections import defaultdict
from math import gcd

from dwarf_header_gen import (
    QUALIFIERS,
    RECORDS,
    alignment_hint,
    attribute,
    scope,
    spelling,
    tag_name,
    wrapped,
)

from forensics import dwarf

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


def _base(typ):
    seen = set()
    while typ and typ.tag in QUALIFIERS:
        if typ.offset in seen:
            return None
        seen.add(typ.offset)
        typ = dwarf.target(typ)
    return typ


class Interface:
    """One CU owns its declaration ledger and every revision before it is frozen."""

    def __init__(self, layouts, cu, defined):
        from project_layout import ranges

        self.layouts = layouts
        self.methods, self.opaque, self.specializations = {}, {}, {}
        self.instances = defaultdict(list)
        self.supplements = defaultdict(dict)
        self.primaries = {}
        self.required, self.naming = set(), set()
        for die in cu.iter_DIEs():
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
                if owner != decl.get_parent() and not attribute(decl, "virtuality"):
                    self.supplements[owner.offset][decl.offset] = decl
            if layouts.files.declaration(die)["origin"] == "project":
                self._require(owner)
                self._require(dwarf.target(die))
                for param in _params(decl) or _params(die):
                    self._require(dwarf.target(param))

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
        for child in die.iter_children():
            if child.tag not in TEMPLATE:
                continue
            target = dwarf.target(child)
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
                types.append("class")
                args.append(typ)
            elif (
                child.tag == "DW_TAG_template_value_param"
                and type(value := attribute(child, "const_value")) is int
            ):
                types.append(typ)
                args.append(str(value))
            else:
                return None
        if args:
            return ", ".join(types), ", ".join(args)

    def specialization(self, die):
        names = scope(die)
        base, sep, _ = spelling(die).partition("<")
        if (
            not sep
            or names is None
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
        """Reconstruct a type-only primary from exact DIE identities and a trailing pack.

        The mangled specialization, including dependency on each template
        parameter, must subsequently be reproduced by Clang.
        """
        formal, actual, args = [], [], list(arguments)
        ordinary = [dwarf.target(p) for p in params if not dwarf.inherited(p, "artificial")]
        if not self.instances.get(decl.offset) or not all(ordinary):
            return None
        templates = [p for p in decl.iter_children() if p.tag in TEMPLATE]
        for i, child in enumerate(templates):
            name = f"so2src_type_{i}"
            if child.tag == "DW_TAG_GNU_template_parameter_pack":
                if child != templates[-1]:
                    return None
                items = list(child.iter_children())
                if any(p.tag != "DW_TAG_template_type_param" for p in items):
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
