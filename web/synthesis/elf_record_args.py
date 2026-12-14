"""Typed SysV MEMORY arguments and complete copies out of incoming stack slots.

XMM registers here are transfer vehicles only. A set of disjoint transfers
can denote an assignment only when it covers one complete, trivial object
and maps every destination byte to the same offset in its source.
"""
from collections import defaultdict
from dataclasses import dataclass

from elftools.dwarf.dwarf_expr import DWARFExprParser
from iced_x86 import MemorySizeExt, Mnemonic as M, OpKind as K, Register as R, RegisterExt

from forensics import graph_types, dwarf
from synthesis import elf_accessors, elf_layout
from synthesis.elf_types import canonical, is_void, require


def ordinary(types, key, seen=(), *, constructing=False):
    node = types.nodes.get(key)
    if (not node or key not in types.names or key in seen or node["tag"] not in elf_layout.RECORDS
            or node["layout"] != "dwarf-exact" or node["callingConvention"] == 4
            or node["virtualMethods"] or not node["size"] or node["size"] > 4096
            or any(not constructing or m["role"] != "constructor" for m in node["specialMembers"])):
        return False
    for base in node["bases"]:
        parent = types.nodes.get(base["type"].get("record"))
        if (base["virtual"] or base["offset"] != 0 or not elf_layout.empty_base(types, parent)
                or parent["specialMembers"]):
            return False
    end = 0
    for member in elf_layout.members(node):
        t = member["type"]
        width = member["size"]
        if (not width or member["byteOffset"] < end or width != types.width(t)
                or not member.get("name") or not set(canonical(t)) <= {"pointer_type", "const_type"}
                or canonical(t)[:1] == ["const_type"] or "array" in t):
            return False
        if types.simple(t):
            if member["byteOffset"] % width:
                return False
        elif not ordinary(types, t.get("record"), (*seen, key)):
            return False
        end = member["byteOffset"] + width
    return end <= node["size"]


def incoming(fn):
    """Only classify homogeneous, large, normally aligned memory arguments.

    An object with vector members or an invisible reference does not satisfy
    this classification. A register-passed scalar prefix is harmless.
    """
    if not fn.types.cpp or not fn.node.get("signature") or not getattr(fn, "args", ()):
        return {}
    offset, registers = 8, 6 - int(bool(fn.receiver))
    slots = {}
    for spec, name in zip(fn.args, fn.variables, strict=True):
        if fn.types.simple(spec):
            if registers:
                registers -= 1
            else:
                offset += 8
            continue
        size = fn.types.width(spec)
        if not (size and size > 16 and not canonical(spec) and ordinary(fn.types, spec.get("record"))):
            return {}
        slots[offset] = (name, spec)
        offset += (size + 7) & -8
    return slots


def local_parameters(state, ref, params):
    """Bind the callee's memory formals by their original, fixed frame expressions."""
    cu = state.data.debug_unit()
    parser = DWARFExprParser(cu.structs)

    def single(die, key):
        attr = die.attributes.get("DW_AT_" + key)
        require(attr and attr.form == "DW_FORM_exprloc", "nonconstant-inline-frame")
        ops = parser.parse_expr(attr.value)
        require(len(ops) == 1, "complex-frame-location")
        return ops[0]

    die = cu.get_DIE_from_refaddr(state.fn.node["signatureRef"]["die"])
    base = single(die, "frame_base")
    require(base.op_name == "DW_OP_reg6" and state.frame is not None, "unsupported-inline-frame")
    cu_off, off = (int(n, 16) for n in ref["instance"].split(":"))
    require(cu.cu_offset == cu_off, "foreign-frame-instance")
    scope = cu.get_DIE_from_refaddr(off)
    children = [p for p in scope.iter_children()
                if p.tag == "DW_TAG_formal_parameter" and not dwarf.inherited(p, "artificial")]
    require(len(children) == len(params), "incomplete-memory-formals")
    positions = {}
    for i, (child, spec) in enumerate(zip(children, params, strict=True)):
        loc = single(child, "location")
        original = next((dwarf.target(p) for p in dwarf.chain(child) if dwarf.target(p)), None)
        require(loc.op_name == "DW_OP_fbreg" and original and
                elf_accessors.same_type(graph_types.describe(original), spec), "unproved-stack-formal")
        slot = state.frame + loc.args[0]
        size = state.fn.types.width(spec)
        require(size and state.sp <= slot and slot + size <= 0 and not any(
            start < slot+size and slot < start + state.fn.types.width(params[j])
            for start, j in positions.items()), "unbounded-inline-temporary")
        positions[slot] = i
    return positions


@dataclass(frozen=True)
class Copy:
    base: str
    offset: int
    source: int


MOVES = {M.MOV, M.MOVAPS, M.MOVUPS, M.MOVDQA, M.MOVDQU, M.MOVAPD, M.MOVUPD}


def copy_block(state, pc, end):
    from synthesis.elf_expressions import displacement

    transfers, registers = defaultdict(set), {}
    while pc < end:
        ins = state.instructions[pc]
        if ins.mnemonic == M.NOP:
            pc = ins.next_ip
            continue
        if ins.mnemonic not in MOVES or K.MEMORY not in (ins.op0_kind, ins.op1_kind):
            break
        width = MemorySizeExt.size(ins.memory_size)
        require(not ins.memory_index and not ins.segment_prefix and width in (1, 2, 4, 8, 16),
                "unclassified-record-transfer")
        slot = state.stack_offset(ins)
        load = ins.op1_kind == K.MEMORY
        pos = 0 if load else 1
        require(ins.op_kind(pos) == K.REGISTER, "untyped-record-transfer")
        reg = ins.op_register(pos)
        require(RegisterExt.size(reg) == width and (RegisterExt.is_gpr(reg) or RegisterExt.is_xmm(reg)),
                "partial-record-register")
        reg = RegisterExt.full_register(reg)
        if load:
            require(slot is not None, "nonlocal-record-source")
            choices = [a for a, (_, t) in state.incoming.items()
                       if a <= slot and slot + width <= a + state.fn.types.width(t)]
            require(len(choices) == 1, "unknown-memory-argument")
            source, = choices
            registers[reg] = source, slot - source, width
        else:
            source, delta, count = require(registers.get(reg), "unknown-copy-register")
            require(count == width, "resized-record-transfer")
            if slot is not None:
                require(state.sp <= slot and slot+width <= 0 and all(
                    not (a < slot+width and slot < a + 8) for a in state.stack), "overlapping-record-save")
                dest = Copy("frame", slot-delta, source)
            else:
                require(ins.memory_base and ins.memory_base not in registers, "lost-copy-receiver")
                obj = state.get(ins.memory_base)
                require(obj.kind == "pointer" and obj.spec == state.fn.receiver
                        and obj.text == "this", "unknown-copy-destination")
                dest = Copy("member", displacement(ins)-delta, source)
            region = set(range(delta, delta + width))
            require(not transfers[dest].intersection(region), "overwritten-object-copy")
            transfers[dest].update(region)
        pc = ins.next_ip
    require(transfers, "missing-record-copies")
    for dest, bytes_ in transfers.items():
        require(len(bytes_) == state.fn.types.width(state.incoming[dest.source][1]), "partial-record-copy")
    return pc, list(transfers), registers


def signature(state, identifier):
    types = state.fn.types
    node = types.nodes[identifier]
    method = types.imports.get(node.get("linkage"))
    require(node.get("role") == "method" and method and node["origin"] == "project"
            and not method.get("specialization") and not method["conversion"]
            and node["linkage"] not in state.data.defined and state.fn.owner in types.names
            and "type:{cu:x}:{owner:x}".format(**method) == state.fn.owner
            and method["die"] == node["declaration"]["die"] and method["cu"] == node["declaration"]["cu"],
            "unknown-copy-method")
    return method, elf_accessors.parameters(state.data, method)


def regions(state):
    scopes = {}
    if not state.incoming:
        return scopes
    for key, ref in state.fn.types.instances[state.fn.node["id"]]:
        if (not ref["ranges"] or len(ref.get("callChain", ())) != 1
                or state.fn.types.nodes[key].get("role") != "method"):
            continue
        lo = min(x for x, _ in ref["ranges"])
        if lo in state.instructions and state.instructions[lo].mnemonic in MOVES:
            scopes[lo] = key, ref
    return scopes


def publish(state, identifier, method, params, lines):
    types = state.fn.types
    args = ", ".join(types.spell(p, state.fn.props) + f" input_{i}" for i, p in enumerate(params))
    result = types.spell(state.data.method_result(method), state.fn.props)
    name = types.names[state.fn.owner] + "::" + method["selector"]
    head = f'inline __attribute__((always_inline)) {result} {name}({args}){method["qualifiers"]}'
    code = "\n".join((head + " {", *("    " + line for line in lines), "}"))
    require(state.fn.props.inlines.setdefault(identifier, code) == code, "inconsistent-record-method")


def assign(state, identifier, method, params, copies):
    owner = state.fn.types.nodes[state.fn.owner]
    require(not method["static"] and state.fn.receiver and is_void(state.data.method_result(method)),
            "unknown-by-value-assignment")
    inputs = sorted(set(d.source for d in copies))
    require(len(inputs) == len(params) and all(
        elf_accessors.same_type(spec, state.incoming[key][1]) for spec, key in zip(params, inputs)),
        "unbound-by-value-formal")
    defined, statements = set(), []
    for copy in sorted(copies, key=lambda c: c.offset):
        field, _ = elf_layout.subobject(owner, state.fn.types, copy.offset)
        spec = state.incoming[copy.source][1]
        require(copy.base == "member" and field and field["byteOffset"] == copy.offset
                and field["name"] not in defined and elf_layout.field_spelling(state.fn, field)
                and elf_accessors.same_type(field["type"], spec), "untyped-assignment-target")
        state.copyable(spec)
        defined.add(field["name"])
        statements.append(f'this->{field["name"]} = input_{inputs.index(copy.source)};')
    publish(state, identifier, method, params, statements)
    args = ", ".join(state.incoming[i][0] for i in inputs)
    state.body.append(f'this->{method["selector"]}({args});')
    state.memory_version += 1


def factor(state, pc):
    identifier, ref = state.record_regions[pc]
    method, params = signature(state, identifier)
    if not params or not all(not canonical(p) and ordinary(state.fn.types, p.get("record")) for p in params):
        return
    end = min(b for a, b in ref["ranges"] if a == pc)
    cursor, copies, changed = copy_block(state, pc, end)
    require(not any(pc < p < cursor for p in state.joins | state.exits), "copy-side-entry")
    for reg in changed:
        state.regs.pop(reg, None)
    state.zero_vectors = frozenset()
    if all(d.base == "member" for d in copies):
        require(cursor == end and len(ref["ranges"]) == 1, "incomplete-assignment")
        assign(state, identifier, method, params, copies)
        return cursor
    from synthesis.elf_compare import Region
    branch = Region(state, identifier, ref, method, params, copies).finish(cursor)
    branch.covered.update(p for p in state.instructions if pc <= p < cursor)
    return branch
