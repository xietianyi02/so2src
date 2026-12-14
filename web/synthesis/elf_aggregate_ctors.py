"""Rebuild memberwise aggregate construction from one original initializer.

An unobserved temporary can be recovered only through a unique constructor
whose argument types bijectively cover the written subobjects. No padding
bytes, unbounded copies or partially known scalar values are materialized.
"""

from synthesis import elf_accessors, elf_bitflow, elf_default_members, elf_layout, elf_value_ctors, elf_writes
from synthesis.elf_types import Declarations, Unsupported, canonical, ident, is_void, require


def _mapping(args, fields):
    if len(args) != len(fields) or not fields:
        return
    order = []
    for a in args:
        candidates = [i for i, field in enumerate(fields) if elf_accessors.same_type(a, field["type"])]
        if len(candidates) != 1 or candidates[0] in order:
            return
        order.extend(candidates)
    return order


def _declaration(types, member):
    m = types.methods.get((member["cu"], member["die"]))
    return require(m and m["status"] == "proposed" and not m.get("deleted") and m, "missing-member-declaration")


def _add(out, method, source):
    key = method["cu"], method["die"]
    require(out.setdefault(key, source) == source, "conflicting-aggregate-constructor")


def _packed_transfer(node, typ, fields, args, transfer):
    """Express a witnessed whole-object transfer in equal integer lanes.

    Only the typed constructor parameters supply values. DWARF must
    account for the entire object. The target compiler independently
    checks trivial copyability and the size of the automatic vector.
    """
    from synthesis.elf_expressions import scalar

    if (not transfer or node["size"] != transfer or not fields or node["bases"]
            or node["tag"] == "DW_TAG_union_type" or node["virtualMethods"]
            or any(m["role"] == "destructor" or m.get("transferKind") for m in node["specialMembers"])):
        return
    width = fields[0].get("size")
    if (width not in (1, 2, 4, 8) or width * len(fields) != transfer or width >= transfer
            or any(field["byteOffset"] != i * width or field["size"] != width
                   or field["type"].get("encoding") not in (5, 7) or canonical(field["type"])
                   or field.get("bits") is not None or field["type"].get("record")
                   for i, field in enumerate(fields))):
        return
    lane = scalar(width)
    values = ", ".join(f"static_cast<{lane}>({arg})" for arg in args)
    return (" {\n"
            f"    typedef {lane} lanes __attribute__((vector_size({transfer})));\n"
            f"    const lanes members = {{{values}}};\n"
            f'    static_assert(__is_trivially_copyable(::{typ}), "member transfer");\n'
            '    static_assert(sizeof(members) == sizeof(*this), "complete member transfer");\n'
            "    __builtin_memcpy(this, &members, sizeof(members));\n}")


class Construction:
    def __init__(self, builder, bits):
        self.builder, self.types = builder, builder.types
        self.out, self.used, self.bits = {}, set(), bits
        self.defaults = {}

    def defaulted(self, key, *, copy):
        """Only implicit data operations are proposed for a temporary.

        An out-of-line provider or a nontrivial ownership action cannot be
        replaced. The resulting lifetime is checked by target compilation.
        """
        for member in self.types.nodes[key]["specialMembers"]:
            if member["role"] != "destructor" and not (
                    copy and member["role"] == "constructor" and member.get("transferKind") == "copy"):
                continue
            self.defaults[key, member["die"]] = elf_default_members.request(self.types, key, member)

    def argument(self, field, offset, stack):
        spec, size = field["type"], field["size"]
        start = offset + field["byteOffset"]
        require(type(size) is int and 0 < size <= 4096 and size == self.types.width(spec),
                "unknown-subobject-width")
        number = (self.bits >> (start * 8)) % (1 << (size * 8))
        record = self.types.nodes.get(spec.get("record"))
        if not spec["indirect"] and record and record["tag"] in elf_layout.RECORDS:
            require(not canonical(spec), "nonrecord-aggregate-argument")
            # For a single unsigned scalar that fills a trivial wrapper,
            # the scalar value specifies the complete representation.
            # Clang additionally enforces equal sizes and trivial copying.
            scalar = None
            if size in (1, 2, 4, 8) and record.get("callingConvention") == 5:
                try:
                    _, scalar = _unbox(self.types, spec, "")
                except Unsupported:
                    pass
            if scalar:
                operand, _ = self.argument(dict(type=scalar, byteOffset=0, size=size), start, stack)
                typ = self.types.names[record["id"]]
                return f"__builtin_bit_cast(::{typ}, {operand})", number
            # A complete value is known here, but there is no inlined
            # constructor DIE for this temporary. Materialize its actual
            # fields at the use site instead of supplying a constructor
            # implementation that the original CU never used.
            fields = self.temporary(record["id"], start, stack)
            typ = self.types.names[record["id"]]
            expr = f'[] {{ ::{typ} item; ' + " ".join(fields) + " return item; }()"
            return expr, number
        span = set(range(start, start + size))
        require(not self.used.intersection(span) and size in (1, 2, 4, 8), "overlapping-scalar-storage")
        self.used.update(span)
        if spec["indirect"]:
            require(canonical(spec) == ["pointer_type"] and number == 0, "non-null-address-construction")
            return "nullptr", number
        scalar = record.get("underlying") if record else spec
        require(not canonical(spec) and scalar and scalar.get("size") == size
                and scalar.get("encoding") in (2, 5, 6, 7, 8), "noninteger-aggregate-input")
        encoding = scalar["encoding"]
        if encoding == 2:
            require(number in (0, 1), "noncanonical-boolean")
        signed = encoding in (5, 6) and number >= 1 << (size * 8 - 1)
        literal = str(number - (1 << (size * 8))) if signed else f"{number}ULL"
        if signed and number == 1 << 63:
            literal = "(-9223372036854775807LL - 1)"
        typename = self.types.spell(spec, Declarations())
        return f"static_cast<{typename}>({literal})", number

    def temporary(self, key, offset, stack):
        node = self.types.nodes[key]
        require(key in self.types.names and key not in stack and len(stack) < 32
                and node["layout"] == "dwarf-exact" and node["tag"] in elf_layout.RECORDS
                and not node["virtualMethods"], "unknown-temporary-layout")
        chain = (*stack, key)
        assignments, seen = [], set()
        for base in node["bases"]:
            parent = self.types.nodes[base["type"]["record"]]
            require(not base["virtual"] and not base["offset"], "dynamic-temporary-base")
            if elf_layout.empty_base(self.types, parent):
                require(not parent["specialMembers"], "nontrivial-empty-base")
                continue
            require(parent["size"] == node["size"] and not assignments and not node["members"],
                    "overlapping-temporary-base")
            assignments.extend(self.temporary(parent["id"], offset, chain))
        self.defaulted(key, copy=True)
        constructors = [m for m in node["specialMembers"] if m["role"] == "constructor"]
        if constructors:
            default = [m for m in constructors if not m["parameters"] and not m.get("deleted")]
            require(len(default) == 1, "no-unambiguous-default-constructor")
            member, = default
            self.defaults[key, member["die"]] = elf_default_members.request(self.types, key, member)
        for field in elf_layout.members(node):
            name = field["name"]
            require(ident(name) and name not in seen and field["size"]
                    and field["byteOffset"] + field["size"] <= node["size"]
                    and canonical(field["type"])[:1] != ["const_type"], "invalid-temporary-field")
            seen.add(name)
            expr, _ = self.argument(field, offset, chain)
            assignments.append(f"item.{name} = {expr};")
        require(assignments, "empty-value-temporary")
        return assignments

    def record(self, key, offset, stack, root=None, *, transfer=None):
        node = self.types.nodes[key]
        require(key in self.types.names and key not in stack and len(stack) < 32 and
                node["layout"] == "dwarf-exact" and node["tag"] in elf_layout.RECORDS
                and not node["virtualMethods"], "unavailable-aggregate-type")
        fields, parents = elf_layout.members(node), []
        for base in node["bases"]:
            parent = require(base["type"].get("record"), "unresolved-aggregate-base")
            require(not base["virtual"] and base["offset"] == 0, "nonprimary-aggregate-base")
            if elf_layout.empty_base(self.types, self.types.nodes[parent]):
                require(not self.types.nodes[parent]["specialMembers"], "nontrivial-empty-base")
            else:
                parents.append(parent)
        require(not parents or len(parents) == 1 and not fields, "mixed-aggregate-base-members")
        chain = (*stack, key)
        arguments, initializers = [], []
        if parents:
            parent, = parents
            require(node["size"] == self.types.nodes[parent]["size"], "base-extent-mismatch")
            _, (signature, arguments) = self.record(parent, offset, chain)
            fields = [dict(type=arg) for arg in signature]
        choices = []
        for m in node["specialMembers"]:
            if m["role"] != "constructor" or m.get("deleted") or m.get("transferKind"):
                continue
            if root and m["die"] != root[0]["die"]:
                continue
            order = _mapping(m["parameters"], fields)
            if order is not None:
                choices.append((m, order))
        require(len(choices) == 1, "ambiguous-memberwise-constructor")
        ctor, order = choices[0]
        method = _declaration(self.types, ctor)
        require(ident(method["selector"]) and not method.get("linkage"), "external-memberwise-constructor")
        formals = [self.types.spell(a, Declarations()) + f" input_{i}"
                   for i, a in enumerate(ctor["parameters"])]
        args = [f"input_{order.index(i)}" for i in range(len(fields))]
        if parents:
            initializers.append(f'::{self.types.names[parent]}({", ".join(args)})')
        else:
            for field, arg in zip(fields, args, strict=True):
                require(ident(field["name"]) and type(field.get("size")) is int
                        and field["byteOffset"] + field["size"] <= node["size"], "invalid-aggregate-field")
                arguments.append(self.argument(field, offset, chain))
                initializers.append(f'{field["name"]}({arg})')
        params = [arguments[i] for i in order]
        if root:
            for obs in root[1].get("constantArguments", ()):
                pos = obs.get("position")
                if obs.get("count") == len(params) and pos in range(len(params)):
                    width = self.types.width(ctor["parameters"][pos])
                    require(obs["value"] % (1 << (8 * width)) == params[pos][1], "aggregate-value-conflict")
        self.defaulted(key, copy=not root)
        typ = self.types.names[key]
        body = _packed_transfer(node, typ, fields, args, transfer) or f'\n    : {", ".join(initializers)} {{}}'
        source = f'inline {typ}::{method["selector"]}({", ".join(formals)})' + body
        _add(self.out, method, source)
        return f'::{typ}({", ".join(text for text, _ in params)})', (ctor["parameters"], params)


def _unbox(types, spec, expr):
    """Resolve a full-width integer wrapper, including empty policy bases."""
    width = types.width(spec)
    seen = set()
    while key := spec.get("record"):
        node = types.nodes[key]
        require(key not in seen and key in types.names and node["tag"] in elf_layout.RECORDS
                and node["layout"] == "dwarf-exact" and node["size"] == width and not node["virtualMethods"],
                "unsupported-integral-argument")
        seen.add(key)
        field, base = elf_layout.subobject(node, types, 0)
        if base:
            require(base["offset"] == 0, "partial-parameter-base")
            spec = base["type"]
        else:
            require(field["size"] == width and ident(field["name"]), "partial-parameter-field")
            expr += "." + field["name"]
            spec = field["type"]
    require(not spec["indirect"] and not canonical(spec) and spec.get("size") == width
            and spec.get("encoding") in (7, 8), "unknown-integral-argument")
    return expr, spec


def _delegated(builder, construction, key, matches, pcs, written):
    """One receiver, same argument values throughout the inlined call chain.

    Use a field only if its exact bit interval is written. A parameter must
    have a unique representation-compatible destination. Constant fields
    are taken from the scalar writes attributed to the innermost method.
    """
    types = builder.types
    node = types.nodes[key]
    require(node["layout"] == "dwarf-exact" and node["tag"] in elf_layout.RECORDS
            and not node["virtualMethods"] and not node["bases"]
            and not any(m["role"] == "destructor" for m in node["specialMembers"]),
            "nontrivial-scalar-record")
    chain, previous = [], None
    for identifier, ref in sorted(matches, key=lambda item: len(item[1]["callChain"])):
        origin = types.nodes[identifier]
        method = _declaration(types, origin["declaration"])
        require(origin["origin"] == "project" and origin["linkage"]
                and origin["linkage"] not in builder.storage.defined
                and "type:{cu:x}:{owner:x}".format(**method) == key
                and method["role"] == ("constructor" if previous is None else "method")
                and not method["static"] and not method["qualifiers"] and ident(method["selector"])
                and not method.get("specialization") and not method.get("conversion")
                and is_void(builder.storage.method_result(method))
                and all(any(a <= p < b for a, b in ref["ranges"]) for p in pcs)
                and elf_accessors._effects(builder.storage, ref, pcs), "unrelated-inline-initializer")
        args = elf_accessors.parameters(builder.storage, method)
        require(args and all(not a["indirect"] and not canonical(a) and types.width(a) in (1, 2, 4, 8)
                             for a in args), "noninteger-initializer-argument")
        values = elf_bitflow._actuals(ref, args)
        if previous is not None:
            require(previous in ref["callChain"] and values == actuals and len(args) == len(params)
                    and all(elf_accessors.same_type(a, b) for a, b in zip(args, params)),
                    "unknown-initializer-forwarding")
        previous, actuals, params = ref["instance"], values, args
        chain.append(method)
    projections, formal, inputs, actual = [], [], [], []
    for i, (spec, value) in enumerate(zip(params, actuals, strict=True)):
        name, size = f"input_{i}", types.width(spec)
        value %= 1 << (size * 8)
        expr, scalar = _unbox(types, spec, name)
        projections.append((expr, scalar, value))
        formal.append(types.spell(spec, Declarations()) + " " + name)
        inputs.append(name)
        temp = Construction(builder, value)
        source, _ = temp.argument(dict(type=spec, size=size, byteOffset=0), 0, ())
        require(temp.used == set(range(size)), "partial-temporary")
        for k, code in temp.out.items():
            require(construction.out.setdefault(k, code) == code, "conflicting-temporary")
        construction.defaults.update(temp.defaults)
        actual.append(source)
    # A field may span stores and a store may set several fields.
    # Keep disjoint effects in observed order. Within one store, use the
    # DWARF field order. Only independent RHS projections are eligible.
    writes = {offset: row["pc"] for row in builder.rows if row["pc"] in pcs
              for start in (row["write"]["displacement"],)
              for offset in range(start, start + row["width"])}
    used, occupied, assignments = set(), set(), []
    for field in node["members"]:
        spec, start, size = field["type"], field["bitOffset"], field["size"]
        require(ident(field["name"]) and type(start) is int and size in (1, 2, 4, 8)
                and not spec["indirect"] and not canonical(spec) and spec.get("encoding") in (7, 8)
                and size == spec["size"] and not field["artificial"], "unsupported-bitfield")
        bits = field["bits"] or size * 8
        require(0 < bits <= size * 8 and 0 <= start and start + bits <= node["size"] * 8,
                "invalid-bitfield")
        span = set(range(start, start + bits))
        require(not occupied.intersection(span), "overlapping-bitfields")
        occupied.update(span)
        value = (construction.bits >> start) % (1 << bits)
        choices = [expr for expr, typ, v in projections
                   if elf_accessors.same_type(typ, spec) and value == v % (1 << bits)]
        require(len(choices) <= 1, "ambiguous-bitfield-input")
        source = choices[0] if choices else f"{value}ULL"
        used.update(choices)
        require(all(bit // 8 in writes for bit in span), "missing-field-write")
        order = min(writes[bit // 8] for bit in span)
        assignments.append((order, f'this->{field["name"]} = {source};'))
    require(occupied == {p * 8 + b for p in written for b in range(8)} and len(used) == len(params),
            "incomplete-bitfield-initialization")
    typ = types.names[key]
    body = " ".join(line for _, line in sorted(assignments, key=lambda pair: pair[0]))
    for method in reversed(chain):
        result = "" if method["role"] == "constructor" else "void "
        selector = method["selector"]
        source = f'inline {result}{typ}::{selector}({", ".join(formal)}) {{ {body} }}'
        _add(construction.out, method, source)
        body = f'this->{selector}({", ".join(inputs)});'
    return f'::{typ}({", ".join(actual)})'


def lift(builder, index):
    end, symbol, var, bits, written = elf_value_ctors.stores(builder, index)
    require(symbol not in builder.declared and not builder.covered.intersection(range(index, end)),
            "repeated-aggregate-initialization")
    pcs = {r["pc"] for r in builder.rows[index:end]}
    matches = [(k, ref) for k, ref in builder.types.instances["func:" + builder.key]
               if any(lo <= pc < hi for pc in pcs for lo, hi in ref["ranges"])]
    require(matches, "unknown-aggregate-origin")
    construction = Construction(builder, bits)
    if len(matches) > 1 or any(m["bits"] for m in builder.types.nodes[var["type"]]["members"]):
        expr = _delegated(builder, construction, var["type"], matches, pcs, written)
    else:
        identifier, ref = matches[0]
        origin = builder.types.nodes[identifier]
        require(origin["origin"] == "project" and origin["role"] == "constructor"
                and origin["linkage"] and origin["linkage"] not in builder.storage.defined
                and all(any(lo <= pc < hi for lo, hi in ref["ranges"]) for pc in pcs), "unknown-aggregate-origin")
        expr, _ = construction.record(var["type"], 0, (), (origin["declaration"], ref))
        require(construction.used == written, "incomplete-aggregate-construction")
    if not hasattr(builder, "aggregate_members"):
        builder.aggregate_members = {}
    previous = builder.aggregate_members
    require(all(k not in previous or previous[k] == code for k, code in construction.out.items()),
            "conflicting-aggregate-member")
    builder.output.extend(code for k, code in construction.out.items() if k not in previous)
    previous.update(construction.out)
    builder.result.defaults.update(construction.defaults)
    builder.result.inlines.update(k for k, _ in matches)
    elf_writes.define(builder, symbol, var, expr)
    return end
