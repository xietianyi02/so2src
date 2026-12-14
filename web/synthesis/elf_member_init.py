"""Recover default constructions whose writes belong to distinct subobjects.

Inlined constructors can consist entirely of default constructions of their
members and bases. Associate each original store with its deepest inlined
owner, then walk back to the complete object using DWARF subobject offsets.
An implicit constructor remains implicit. Unwritten bytes, including padding,
are never read back from the ELF to fill a hole.
"""
from dataclasses import dataclass, field

from forensics import dwarf
from synthesis import elf_accessors, elf_bitflow, elf_layout, elf_writes
from synthesis.elf_types import Declarations, canonical, ident, is_void, require


@dataclass
class Call:
    identifier: str
    ref: dict
    owner: str
    method: dict | None
    args: list
    values: tuple
    covered: list
    children: list = field(default_factory=list)

    @property
    def constructor(self):
        return not self.method or self.method["role"] == "constructor"

    @property
    def interval(self):
        return self.ref["ranges"][0]


def _calls(builder, rows, owner):
    types = builder.types
    cu = builder.storage.debug_unit()
    nodes = {}
    for identifier, ref in types.instances["func:" + builder.key]:
        covered = [r for r in rows if any(a <= r["pc"] < b for a, b in ref["ranges"])]
        if not covered:
            continue
        node = types.nodes[identifier]
        decl = node["declaration"]
        require(len(ref["ranges"]) == 1 and node["origin"] == "project" and node["linkage"]
                and decl["cu"] == cu.cu_offset and node["linkage"] not in builder.storage.defined,
                "unresolved-member-initializer")
        die = cu.get_DIE_from_refaddr(decl["die"])
        receiver = require(dwarf.method_owner(die), "unconfirmed-initializer-owner")
        key = "type:" + dwarf.uid(receiver)
        record = types.nodes[key]
        require(key in types.names and record["layout"] == "dwarf-exact"
                and record["tag"] in elf_layout.RECORDS and not record["virtualMethods"]
                and not any(m["role"] == "destructor" for m in record["specialMembers"]),
                "incomplete-initializer-layout")
        method = types.methods.get((decl["cu"], decl["die"]))
        if method:
            require(method["status"] == "proposed" and not method["static"] and not method["qualifiers"]
                    and not method.get("deleted") and not method.get("specialization")
                    and method["role"] in ("constructor", "method") and ident(method["selector"])
                    and is_void(builder.storage.method_result(method)), "unsupported-initializer-call")
            args = elf_accessors.parameters(builder.storage, method)
        else:
            require(any(m["die"] == die.offset and m["role"] == "constructor"
                        and m["artificial"] and not m["parameters"] for m in record["specialMembers"]),
                    "missing-initializer-method")
            args = []
        require(all(types.simple(s) and not canonical(s) and not s["indirect"] for s in args)
                and (node["role"] != "constructor" or not args), "nondefault-construction")
        nodes[ref["instance"]] = Call(identifier, ref, key, method, args, elf_bitflow._actuals(ref, args), covered)
    roots = []
    for item in nodes.values():
        parent = next((nodes[k] for k in reversed(item.ref["callChain"]) if k in nodes), None)
        if parent:
            a, b = item.interval
            require(parent.interval[0] <= a < b <= parent.interval[1], "crossing-initializer-calls")
            parent.children.append(item)
        else:
            roots.append(item)
    require(len(roots) == 1, "ambiguous-member-initializer")
    root, = roots
    require(root.owner == owner and root.constructor and root.covered == rows, "unknown-default-initializer")
    return root


def _receiver(types, parent, child, offset):
    if parent.owner == child.owner:
        require(not child.constructor, "recursive-construction")
        return "this->", offset
    record = types.nodes[parent.owner]
    options = []
    for member in record["members"]:
        spec = member["type"]
        if (not spec["indirect"] and not canonical(spec) and not member["bits"]
                and spec.get("record") == child.owner and ident(member["name"])):
            options.append(("this->" + member["name"] + ".", member["byteOffset"]))
    for base in record["bases"]:
        if base["type"].get("record") == child.owner and not base["virtual"] and child.constructor:
            options.append(("", base["offset"]))
    size = types.nodes[child.owner]["size"]
    choices = [(path, offset + pos) for path, pos in options
               if type(pos) is int and 0 <= pos and pos + size <= record["size"]
               and all(0 <= r["write"]["displacement"] - offset - pos <= size - r["width"]
                       for r in child.covered)]
    require(len(choices) == 1, "ambiguous-initializer-subobject")
    return choices[0]


def _expression(types, item, spec, value, bits):
    possible = [i for i, a in enumerate(item.args)
                if elf_accessors.same_type(a, spec) and item.values[i] % (1 << bits) == value]
    require(len(possible) <= 1, "ambiguous-initializer-value")
    if possible:
        return f"input_{possible[0]}"
    if spec.get("encoding") == 2:
        require(value in (0, 1), "noncanonical-initializer-boolean")
        return "true" if value else "false"
    typ = types.spell(spec, Declarations())
    return f"static_cast<{typ}>({value}ULL)"


def _assignment(image, item, offset):
    """A leaf must describe one ordinary assignment, including a masked store."""
    require(len(item.covered) == 1, "multiple-member-effects")
    row, = item.covered
    lo, hi = item.interval
    pc, width = row["pc"], row["width"]
    ins = image.instructions[pc]
    require(lo <= pc and ins.next_ip == hi and elf_accessors._effects(image.builder.storage, item.ref, pc),
            "split-member-update")
    word = elf_bitflow.Word(image, item.owner, ("global", ins.ip_rel_memory_address), width)
    _, (keep, value) = word.run(lo, hi, False, None)
    require(word.written and not keep & value, "unconfirmed-member-store")
    changed = elf_bitflow.mask(width) ^ keep
    start = 8 * (row["write"]["displacement"] - offset)
    types = image.types
    matches = []
    for member in types.nodes[item.owner]["members"]:
        spec = member["type"]
        pos, size = member.get("bitOffset"), member.get("size")
        if (not ident(member["name"]) or type(pos) is not int or size not in (1, 2, 4, 8)
                or member.get("artificial") or spec["indirect"] or canonical(spec)):
            continue
        bits = member["bits"] or 8 * size
        shift = pos - start
        if (0 <= shift < width * 8 and 0 < bits <= size * 8
                and ((1 << bits) - 1) << shift == changed):
            matches.append((member, bits, value >> shift))
    require(len(matches) == 1, "unknown-member-assignment")
    member, bits, value = matches[0]
    spec = member["type"]
    scalar = types.nodes.get(spec.get("record"), {}).get("underlying") if spec.get("record") else spec
    require(scalar and scalar.get("encoding") in (2, 7, 8) and scalar.get("size") == member["size"],
            "unknown-member-encoding")
    source = _expression(types, item, spec, value, bits)
    return f'this->{member["name"]} = {source};'


def _emit(image, item, offset, definitions):
    types, method = image.types, item.method
    lines, previous, seen, constructed = [], item.interval[0], set(), set()
    for child in sorted(item.children, key=lambda n: n.interval):
        lo, hi = child.interval
        require(previous == lo, "unowned-member-instructions")
        previous = hi
        seen.update(r["pc"] for r in child.covered)
        path, position = _receiver(types, item, child, offset)
        _emit(image, child, position, definitions)
        if child.constructor:
            require(item.constructor and not lines and (child.owner, position) not in constructed,
                    "invalid-default-lifetime")
            constructed.add((child.owner, position))
            continue
        inputs = []
        for spec, v in zip(child.args, child.values, strict=True):
            width = types.width(spec) * 8
            inputs.append(_expression(types, item, spec, v % (1 << width), width))
        lines.append(f'{path}{child.method["selector"]}({", ".join(inputs)});')
    if item.children:
        require(previous == item.interval[1] and seen == {r["pc"] for r in item.covered},
                "incomplete-member-effects")
    else:
        lines.append(_assignment(image, item, offset))
    if method is None:
        require(not lines, "nonimplicit-construction")
        return
    formals = [f"{types.spell(a, Declarations())} input_{i}" for i, a in enumerate(item.args)]
    prefix = "template<> " if method.get("dependentOwner") else ""
    result = "" if item.constructor else "void "
    name = types.names[item.owner] + "::" + method["selector"]
    text = f'{prefix}inline {result}{name}({", ".join(formals)}) {{ {" ".join(lines)} }}'
    require(definitions.setdefault(item.identifier, text) == text, "conflicting-member-initializers")


def lift(builder, index):
    """Consume only a complete, recorded effect group for one object."""
    first = builder.rows[index]
    symbol = first["write"]["symbol"]
    var = require(builder.fn.get("objectStores", {}).get(symbol), "unavailable-member-storage")
    effects = builder.effects[first["pc"]]
    require(symbol not in builder.declared and var["type"] in builder.types.names and len(effects) == 1,
            "ambiguous-member-storage")
    pcs, = effects
    end = index + len(pcs)
    rows = builder.rows[index:end]
    require({r["pc"] for r in rows} == pcs and not builder.covered.intersection(range(index, end)),
            "noncontiguous-member-effects")
    bases = set()
    for row in rows:
        addr, width = row.get("write") or {}, row.get("width")
        pos = addr.get("displacement")
        require(addr.get("symbol") == symbol and width in (1, 2, 4, 8)
                and type(pos) is int and 0 <= pos and pos + width <= var["width"] == addr["size"]
                and builder.effects[row["pc"]] == effects, "unknown-member-range")
        elf_writes.check_store(builder, row)
        bases.add((addr["section"], addr["offset"] - pos))
    require(len(bases) == 1, "multiple-member-objects")
    root = _calls(builder, rows, var["type"])
    if not hasattr(builder, "factory_image"):
        builder.factory_image = elf_bitflow.FactoryImage(builder)
    definitions = {}
    _emit(builder.factory_image, root, 0, definitions)
    if not hasattr(builder, "member_initializers"):
        builder.member_initializers = {}
    old = builder.member_initializers
    require(all(old.get(k) == code if k in builder.result.inlines else k not in old
                for k, code in definitions.items()), "inconsistent-member-definitions")
    builder.output.extend(code for k, code in definitions.items() if k not in old)
    old.update(definitions)
    builder.result.inlines.update(definitions)
    builder.result.ranges.append(list(root.interval))
    elf_writes.define(builder, symbol, var, f'::{var["name"]}()')
    return end
