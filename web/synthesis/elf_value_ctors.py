"""Recover integer-valued, non-polymorphic constructor chains.

One initialization can comprise multiple stores, or a single merged
store, after inlining. Match the observed formal values against the disjoint scalar
subobjects over *all* occurrences, not against a presumed parameter order.
An ambiguous mapping is left to the ordinary source generator.
"""
from collections import defaultdict
from dataclasses import dataclass

from synthesis import elf_accessors, elf_writes
from synthesis.elf_types import Declarations, Unsupported, canonical, ident, require


@dataclass(frozen=True)
class Field:
    offset: int
    size: int
    encoding: int

    def value(self, bits):
        return (bits >> (8 * self.offset)) & ((1 << (8 * self.size)) - 1)


def _fields(types, key, path=()):
    n = types.nodes[key]
    require(key not in path and n["layout"] == "dwarf-exact" and 0 < (n.get("size") or 0) <= 256
            and not n["virtualMethods"] and n["tag"] in ("DW_TAG_structure_type", "DW_TAG_class_type")
            and not any(m["role"] == "destructor" for m in n["specialMembers"]),
            "unknown-integer-wrapper")
    slots, own, parents = [], [], []
    for b in n["bases"]:
        off = b["offset"]
        require(not b["virtual"] and type(off) is int and off >= 0, "virtual-wrapper-base")
        base = require(b["type"].get("record"), "unresolved-wrapper-base")
        nested, _, _ = _fields(types, base, (*path, key))
        if not nested:
            require(not types.nodes[base]["specialMembers"], "unknown-empty-base-effects")
            continue
        parents.append((off, base))
        slots.extend(Field(off + f.offset, f.size, f.encoding) for f in nested)
    for m in n["members"]:
        spec = m["type"]
        require(not spec["indirect"] and not canonical(spec) and not m["bits"]
                and ident(m["name"]) and m["size"] in (1, 2, 4, 8)
                and type(m.get("byteOffset")) is int and m["byteOffset"] >= 0
                and spec.get("encoding") in (2, 5, 6, 7, 8) and m["size"] == spec.get("size"),
                "not-a-scalar-wrapper")
        field = Field(m["byteOffset"], m["size"], spec["encoding"])
        own.append((m["name"], field))
        slots.append(field)
    if slots:
        occupied = sorted(p for f in slots for p in range(f.offset, f.offset + f.size))
        require(len(occupied) == len(set(occupied)) and max(occupied) < n["size"],
                "wrapper-overlapping-or-out-of-range")
    return slots, own, parents


@dataclass(frozen=True)
class Binding:
    slot: Field
    other: int | None = None
    sign: int = 0

    def expression(self, index):
        if self.other is None:
            return f"input_{index}"
        op = "+" if self.sign > 0 else "-"
        return f"input_{index} {op} input_{self.other}"

    def inverse(self, bindings, bits):
        n = self.slot.value(bits)
        if self.other is not None:
            n -= self.sign * bindings[self.other].slot.value(bits)
        return n % (1 << (8 * self.slot.size))


def _matching(parameters, slots, samples):
    """Find a unique mapping, including reversible changes of unsigned basis.

    A direct assignment has priority. Infer a sum or difference only for a
    slot without a direct match. Both operands must have variable, complete
    DWARF observations and one must already be a directly stored field.
    """
    count = len(parameters)
    require(count == len(slots) and 0 < count <= 32, "non-positional-wrapper")
    options, available, observations = {}, {}, []
    for ref, value in samples:
        actual = {}
        for arg in ref.get("constantArguments", ()):
            i = arg.get("position")
            if arg.get("count") != count or i not in range(count):
                continue
            require(actual.setdefault(i, arg["value"]) == arg["value"], "conflicting-constant-arguments")
        observations.append((actual, value))
    for i, arg in enumerate(parameters):
        available[i] = [f for f in slots if f.encoding == arg.get("encoding") and f.size == arg.get("size")]
        options[i] = [Binding(f) for f in available[i]
                      if all(i not in args or f.value(bits) == args[i] % (1 << (8 * f.size))
                             for args, bits in observations)]
    assignments = {}
    while options:
        chosen = next((i for i, choices in options.items() if len(choices) == 1), None)
        if chosen is None:
            for i, choices in options.items():
                if choices or parameters[i].get("encoding") != 7:
                    continue
                for j, direct in assignments.items():
                    if direct.other is not None or direct.slot not in available[i]:
                        continue
                    if any(i not in args or j not in args for args, _ in observations):
                        continue
                    modulus = 1 << (8 * direct.slot.size)
                    if any(len({a[k] % modulus for a, _ in observations}) < 2 for k in (i, j)):
                        continue
                    for f in available[i]:
                        if any(b.slot == f for b in assignments.values()):
                            continue
                        for sign in (1, -1):
                            if all((a[i] + sign * a[j]) % modulus == f.value(v) for a, v in observations):
                                choices.append(Binding(f, j, sign))
            chosen = next((i for i, choices in options.items() if len(choices) == 1), None)
        require(chosen is not None, "ambiguous-wrapper-parameters")
        match, = options.pop(chosen)
        assignments[chosen] = match
        for i in options:
            options[i] = [b for b in options[i] if b.slot != match.slot]
    return [assignments[i] for i in range(count)]


def stores(builder, index):
    row = builder.rows[index]
    pc = row["pc"]
    effects = builder.effects[pc]
    require(len(effects) == 1 and effects[0], "unknown-wrapper-effects")
    pcs, = effects
    end = index + len(pcs)
    rows = builder.rows[index:end]
    require({r["pc"] for r in rows} == pcs, "interleaved-wrapper-initialization")
    symbol = (row.get("write") or {}).get("symbol")
    var = require(builder.fn.get("objectStores", {}).get(symbol), "unknown-object-store")
    key = var["type"]
    require(key and builder.types.names.get(key) == var["name"]
            and builder.types.visible[key]["size"] == var["width"], "unknown-wrapper-extent")
    require(0 < var["width"] <= 4096, "large-initializer-object")
    value, written, starts = 0, set(), set()
    for part in rows:
        addr = part.get("write") or {}
        offset, width = addr.get("displacement"), part.get("width")
        require(type(part.get("value")) is int and addr.get("symbol") == symbol
                and type(offset) is int and 0 <= offset and width in (1, 2, 4, 8)
                and offset + width <= var["width"] == addr.get("size")
                and builder.effects[part["pc"]] == effects, "conflicting-wrapper-store")
        elf_writes.check_store(builder, part)
        starts.add((addr["section"], addr["offset"] - offset))
        span = set(range(offset, offset + width))
        require(not span.intersection(written), "repeated-wrapper-store")
        written.update(span)
        value |= (part["value"] % (1 << (8 * width))) << (8 * offset)
    require(len(starts) == 1, "inconsistent-wrapper-base")
    return end, symbol, var, value, written


def _record(builder, index):
    end, symbol, var, value, written = stores(builder, index)
    pcs, = builder.effects[builder.rows[index]["pc"]]
    key = var["type"]
    slots, _, _ = _fields(builder.types, key)
    required = {p for f in slots for p in range(f.offset, f.offset + f.size)}
    require(required == written, "incomplete-wrapper")
    require(all(f.encoding != 2 or f.value(value) in (0, 1) for f in slots), "invalid-bool")
    hierarchy = {}
    for identifier, ref in builder.types.instances["func:" + builder.key]:
        covered = {p for p in pcs if any(a <= p < b for a, b in ref["ranges"])}
        if not covered:
            continue
        n = builder.types.nodes[identifier]
        require(covered == pcs and n["role"] == "constructor" and n["origin"] == "project"
                and n["linkage"] and n["linkage"] not in builder.storage.defined, "unbound-value-constructor")
        decl = n["declaration"]
        method = builder.types.methods.get((decl["cu"], decl["die"]))
        require(method and method["status"] == "proposed" and not method.get("deleted")
                and ident(method["selector"]), "unavailable-value-constructor")
        owner = "type:{cu:x}:{owner:x}".format(**method)
        require(owner in builder.types.names and owner not in hierarchy, "missing-value-constructor-layout")
        hierarchy[owner] = (identifier, method, ref)
    require(key in hierarchy, "missing-constructor-origin")
    return end, symbol, var, value, hierarchy


def _prepass(builder):
    records, observed = {}, defaultdict(list)
    for i, row in enumerate(builder.rows):
        if (not row.get("write") or type(row.get("value")) is not int
                or not any(lo <= row["pc"] < hi for _, spans in builder.constructors for lo, hi in spans)):
            continue
        try:
            end, symbol, var, bits, hierarchy = _record(builder, i)
            tree = {}
            def visit(key, value, instance=None):
                require(key in hierarchy and key not in tree, "disconnected-wrapper-chain")
                identifier, method, ref = hierarchy[key]
                if instance:
                    require(instance in ref.get("callChain", ()), "unknown-wrapper-parent")
                slots, own, parents = _fields(builder.types, key)
                children = [(off, base, visit(base, value >> (off * 8), ref["instance"]))
                            for off, base in parents]
                tree[key] = (identifier, ref, value, (key, method, slots, own, children))
                return identifier
            root = visit(var["type"], bits)
            require(hierarchy.keys() == tree.keys(), "unrelated-wrapper-constructor")
        except Unsupported as exc:
            records[i] = str(exc)
            continue
        specs = {}
        for identifier, ref, value, spec in tree.values():
            observed[identifier].append((ref, value))
            specs[identifier] = spec
        records[i] = end, symbol, var, bits, root, specs
    return records, observed, {}


def lift(builder, index):
    types = builder.types
    if not hasattr(builder, "value_ctors"):
        builder.value_ctors = _prepass(builder)
    records, observed, emitted = builder.value_ctors
    record = require(records.get(index), "unknown-constructor-chain")
    if isinstance(record, str):
        try:
            return _default_chain(builder, index)
        except Unsupported:
            pass
        if record == "conflicting-wrapper-store":
            from synthesis import elf_member_init
            return elf_member_init.lift(builder, index)
        if record in ("unknown-integer-wrapper", "not-a-scalar-wrapper"):
            from synthesis import elf_aggregate_ctors
            return elf_aggregate_ctors.lift(builder, index)
        raise Unsupported(record)
    end, symbol, var, bits, root, specs = record
    require(symbol not in builder.declared and not builder.covered.intersection(range(index, end)),
            "repeated-object-store")
    declarations, parameters = {}, {}
    for identifier, (key, method, slots, own, children) in specs.items():
        args = elf_accessors.parameters(builder.storage, method)
        require(all(not canonical(a) and not a["indirect"] for a in args), "indirect-wrapper-argument")
        mapping = _matching(args, slots, observed[identifier])
        typed = [types.spell(a, Declarations()) for a in args]
        parameters[identifier] = mapping, typed
        formals = ", ".join(f"{typ} input_{i}" for i, typ in enumerate(typed))
        bindings = {b.slot: b.expression(i) for i, b in enumerate(mapping)}
        init = []
        for off, base, child in children:
            actual = []
            for b in parameters[child][0]:
                require(b.other is None, "non-direct-wrapper-base")
                f = b.slot
                actual.append(bindings[Field(off + f.offset, f.size, f.encoding)])
            init.append(f'::{types.names[base]}({", ".join(actual)})')
        init.extend(f"{member}({bindings[field]})" for member, field in own)
        name = f'{types.names[key]}::{method["selector"]}'
        definition = (f'inline __attribute__((always_inline)) {name}({formals})\n'
                      f'    : {", ".join(init)} {{}}')
        if identifier in builder.result.inlines:
            require(emitted.get(identifier) == definition, "conflicting-wrapper-definition")
        else:
            declarations[identifier] = definition
    bindings, typed = parameters[root]
    args = [f"static_cast<{typ}>({b.inverse(bindings, bits)}ULL)"
            for b, typ in zip(bindings, typed, strict=True)]
    builder.output.extend(declarations.values())
    emitted.update(declarations)
    builder.result.inlines.update(declarations)
    elf_writes.define(builder, symbol, var, f'::{var["name"]}({", ".join(args)})')
    return end


def _scalar_paths(types, key, width, ancestors=()):
    """A full-width scalar view may be nested inside a union."""
    n = types.nodes[key]
    if (key in ancestors or key not in types.names or n["layout"] != "dwarf-exact"
            or n["size"] != width or n["bases"] or n["virtualMethods"]
            or any(m["role"] == "destructor" for m in n["specialMembers"])):
        return
    for member in n["members"]:
        spec = member["type"]
        if (not ident(member["name"]) or member["size"] != width or member.get("bits")
                or member.get("bitOffset") != 0 or canonical(spec) or spec["indirect"]):
            continue
        if child := spec.get("record"):
            for path, leaf, nested in _scalar_paths(types, child, width, (*ancestors, key)):
                yield [member["name"], *path], leaf, [child, *nested]
        elif spec.get("encoding") in (7, 8) and spec.get("size") == width:
            yield [member["name"]], spec, []


def _default_chain(builder, index):
    """Recover a default constructor delegating its entire effect to methods."""
    from synthesis.elf_types import is_void

    row = builder.rows[index]
    symbol, var = elf_writes.destination(builder, row)
    pc, key, types = row["pc"], var["type"], builder.types
    require(key and builder.effects[pc] == [{pc}], "multiple-default-effects")
    options = list(_scalar_paths(types, key, var["width"]))
    require(len(options) == 1, "ambiguous-scalar-view")
    fields, scalar, nested = options[0]
    chain = []
    for identifier, ref in types.instances["func:" + builder.key]:
        if not any(a <= pc < b for a, b in ref["ranges"]):
            continue
        node = types.nodes[identifier]
        d = node["declaration"]
        m = types.methods.get((d["cu"], d["die"]))
        require(node["origin"] == "project" and node.get("linkage") and node["linkage"] not in builder.storage.defined
                and m and m["status"] == "proposed" and m["role"] in ("method", "constructor")
                and "type:{cu:x}:{owner:x}".format(**m) == key and ident(m["selector"])
                and not m.get("static") and not m.get("qualifiers") and not m.get("deleted")
                and not elf_accessors.parameters(builder.storage, m)
                and is_void(builder.storage.method_result(m)) and elf_accessors._effects(builder.storage, ref, pc),
                "non-scalar-default-call")
        chain.append((identifier, ref, m))
    chain.sort(key=lambda r: len(r[1].get("callChain", ())))
    require(chain and chain[0][2]["role"] == "constructor" and
            all(b[2]["role"] == "method" and a[1]["instance"] in b[1]["callChain"]
                for a, b in zip(chain, chain[1:])), "unknown-default-call-chain")
    definitions = {}
    initializer = ""
    for child in reversed(nested):
        record = types.nodes[child]
        ctors = [x for x in record["specialMembers"] if x["role"] == "constructor"]
        if not ctors:
            continue
        # A union with a nontrivial alternative may have a deleted implicit
        # default constructor. Give the direct subobject an initial value
        # of the right size. The observed scalar assignment starts the
        # active member's lifetime and overwrites its entire storage before
        # any read. The compiler additionally requires trivial copying.
        default = [c for c in ctors if not c["parameters"] and not c.get("deleted")]
        require(record["tag"] == "DW_TAG_union_type" and len(default) == 1
                and record.get("callingConvention") == 5 and child == nested[0]
                and len(fields) == 2 and not initializer, "unknown-subobject-construction")
        d, = default
        m = types.methods.get((d["cu"], d["die"]))
        require(m and m["status"] == "proposed" and ident(m["selector"]) and not m.get("linkage"),
                "unavailable-default-constructor")
        storage = types.spell(scalar, Declarations())
        initializer = (f" : {fields[0]}(__builtin_bit_cast(::{types.names[child]}, "
                       f"static_cast<{storage}>(0)))")
    typ = types.spell(scalar, Declarations())
    val = row["value"] % (1 << (8 * var["width"]))
    text = f'this->{".".join(fields)} = static_cast<{typ}>({val}ULL);'
    for identifier, _, method in reversed(chain):
        prefix = "void " if method["role"] == "method" else ""
        name = method["selector"]
        init = initializer if method["role"] == "constructor" else ""
        definition = f'inline {prefix}{types.names[key]}::{name}(){init} {{ {text} }}'
        require(definitions.setdefault(identifier, definition) == definition, "recursive-default-constructor")
        text = f"this->{name}();"
    if not hasattr(builder, "default_definitions"):
        builder.default_definitions = {}
    previous = builder.default_definitions
    require(all(previous.get(k) == v if k in previous else k not in builder.result.inlines
                for k, v in definitions.items()), "conflicting-default-construction")
    builder.output.extend(v for k, v in definitions.items() if k not in previous)
    previous.update(definitions)
    builder.result.inlines.update(c[0] for c in chain)
    elf_writes.define(builder, symbol, var, f'::{var["name"]}()')
    return index + 1
