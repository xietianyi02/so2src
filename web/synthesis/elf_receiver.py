"""Bounded access to an incomplete primary base in an inlined method.

Partial class debug info can retain a method DIE, its receiver locations,
an independently sized derived object, and direct field reads in the
original caller. Those facts can propose a pointer-only receiver view.
They never supply an exact DWARF layout, object construction or by-value ABI.
"""
from elftools.common.exceptions import DWARFError, ELFError
from iced_x86 import FlowControl, OpKind

from dwarf_header_gen import attribute
from forensics import dwarf, graph_types
from forensics.constraints import ARGS
from forensics.locations import InlineArguments
from synthesis import elf_accessors, elf_virtuals
from synthesis.elf_types import canonical, require, Unsupported


def signature(state, node, abi):
    fn = state.fn
    owner = fn.types.nodes.get(fn.owner)
    schema = fn.types.virtuals.get(fn.owner)
    require(owner and fn.surface and fn.receiver and fn.owner not in fn.types.surfaces
            and schema and schema.get("ordered") and schema["parent"] == fn.owner
            and node["declaration"]["cu"] == owner["cu"] == fn.types.tu["cuOffset"]
            and abi["name"][:-1] == fn.path[:-1] and not abi["ref"]
            and not abi["parameters"] and node["linkage"] not in schema["methods"],
            "unbound-primary-inline")
    cu = state.data.debug_unit()
    decl = cu.get_DIE_from_refaddr(node["declaration"]["die"])
    formals = [p for p in decl.iter_children() if p.tag == "DW_TAG_formal_parameter"]
    require(decl.tag == "DW_TAG_subprogram" and decl.get_parent().offset == owner["die"]
            and dwarf.linkage(decl) == node["linkage"] and attribute(decl, "declaration")
            and not any(attribute(decl, k) for k in ("deleted", "virtuality", "artificial"))
            and len(formals) == 1 and attribute(formals[0], "artificial"),
            "unconfirmed-inline-method")
    spec = graph_types.describe(dwarf.target(formals[0]))
    require(spec.get("record") == fn.owner and canonical(spec) == (
        ["pointer_type", "const_type"] if abi["cv"] == 1 else ["pointer_type"] if not abi["cv"] else []),
        "wrong-inline-receiver-type")
    return dict(cu=owner["cu"], signatureDie=decl.offset, qualifiers=elf_virtuals._suffix(abi))


def enter(state, inner, node, ref, start):
    """The enclosing receiver and the location of the implicit formal must agree."""
    fn, cu = inner.fn, state.data.debug_unit()
    try:
        unit, offset = (int(v, 16) for v in ref["instance"].split(":"))
        require(unit == cu.cu_offset, "cross-cu-receiver")
        instance = cu.get_DIE_from_refaddr(offset)
        receiver, = (p for p in instance.iter_children() if p.tag == "DW_TAG_formal_parameter"
                     and dwarf.inherited(p, "artificial"))
        require(dwarf.linkage(instance) == node["linkage"]
                and graph_types.describe(dwarf.target(receiver)).get("record") == fn.owner,
                "wrong-inline-instance")
        registers = {elf_accessors.DWARF_GPRS[r] for r, spans in
                     InlineArguments(cu).values(receiver, ref["ranges"], registers=True)
                     if any(a <= start < b for a, b in spans)}
    except (DWARFError, ELFError, AttributeError, ValueError, IndexError, KeyError, TypeError) as exc:
        raise Unsupported("unavailable-inline-receiver") from exc
    actual = state.receiver_value
    aliases = {r: val for r, val in state.regs.items() if val == actual}
    require(actual and registers and registers <= aliases.keys(), "unproved-receiver-location")
    inner.regs.update(aliases)
    schema = fn.types.virtuals[fn.owner]
    path, size = elf_virtuals.primary(fn, schema)
    inner.receiver_uses = {}
    inner.receiver_extent = size
    fn.props.receiver_uses.setdefault(node["id"], set()).add(ref["instance"])
    fn.props.declare(path, f'{fn.ret} {node["name"]}(void){fn.qualifiers};')


def load(state, base, offset):
    from synthesis.elf_expressions import Value

    if not hasattr(state, "receiver_uses"):
        return
    if base.kind == "interface-object" and offset == 0:
        return Value(base.text, 8, "interface-table", spec=dict(object=base))
    if base != state.receiver_value or offset < 8 or offset % 8:
        return
    fn, pc = state.fn, state.active.ip
    node = fn.types.nodes.get(f'access:{fn.node["address"]:#x}:0')
    require(node and node["layout"] == "access-lower-bound" and node["tu"] == fn.node["tu"]
            and offset + 8 <= node["minBytes"] <= state.receiver_extent
            and any(a["span"] == [offset, offset+8] and not a["ambiguous"] and hex(pc) in a["pcs"]
                    for a in node["observed"]), "unconfirmed-receiver-read")
    state.receiver_uses[pc] = None
    return Value(f"this->so2src_receiver_{offset}", 8, "interface-object", spec=dict(pc=pc, offset=offset))


def dispatch(state, ins):
    from synthesis import elf_calls
    from synthesis.elf_expressions import displacement

    if (not hasattr(state, "receiver_uses") or ins.flow_control != FlowControl.INDIRECT_CALL
            or ins.op0_kind != OpKind.MEMORY or ins.memory_index or ins.segment_prefix):
        return False
    table = state.regs.get(ins.memory_base)
    if not table or table.kind != "interface-table":
        return False
    fn = state.fn
    obj, disp = table.spec["object"], displacement(ins)
    require(state.regs.get(ARGS[0]) == obj and not any(r in state.regs for r in ARGS[1:])
            and 0 <= disp <= 8 * 256 and not disp % 8 and not fn.result.get("indirect")
            and fn.result.get("encoding") in (5, 7) and fn.result["size"] == 8,
            "unresolved-interface-slot")
    slot = disp // 8
    state.receiver_uses[obj.spec["pc"]] = (obj.spec["offset"], slot, fn.ret)
    elf_calls.emit(state, f"{obj.text}->so2src_method_{slot}()", "number", spec=fn.result)
    return True


def finish(inner):
    fn = inner.fn
    for key, value in inner.receiver_uses.items():
        offset, slot, ret = require(value, "unused-receiver-read")
        fact = fn.props.interface_fields.setdefault(fn.path[:-1], {}).setdefault(offset, {})
        require(fact.setdefault(slot, ret) == ret, "conflicting-slot-types")
        fn.props.receiver_reads[key] = offset
    fn.props.receiver_extent = inner.receiver_extent


def layout_of(layout, fields):
    """Replace a hypothesized base extent with checked, typed field declarations."""
    start, end = layout["region"]
    result = []
    for offset, slots in sorted(fields.items()):
        require(start <= offset and offset + 8 <= end, "overlapping-receiver-view")
        if start < offset:
            result.append(f"unsigned char so2src_storage_{start}[{offset-start}];")
        result.append(f"struct so2src_interface_{offset} {{")
        for i in range(max(slots)+1):
            # Slots outside the observed set are never called or defined.
            result.append(f'    virtual {slots.get(i, "void")} so2src_method_{i}() = 0;')
        result.append(f"}} *so2src_receiver_{offset};")
        start = offset + 8
    if start < end:
        result.append(f"unsigned char so2src_storage_{start}[{end-start}];")
    return dict(layout, fields=[*layout["prefix"], *result])


def constraint(fn):
    fields = {f"so2src_receiver_{o}": o for o in fn.props.receiver_reads.values()}
    return dict(record="receiver:" + fn.node["id"], qualified="::".join(fn.path[:-1]), kind="STRUCT_DECL",
                minimum=max(fields.values(), default=0) + 8, size=fn.props.receiver_extent,
                offsets=fields, widths={f: 8 for f in fields})


def measured(fact, proposal, snapshot, file, key):
    """Require the current TU's target observations, never a layout assertion alone."""
    functions, result = snapshot.declaration_probes.get(file, ((), {}))
    if key not in functions or not result.get("ok") or not fact or not proposal.method_abi:
        return False
    seen = {(c["kind"], c.get("member"), c.get("actual")) for c in result["checks"]
            if c.get("ok") and c.get("type") == fact["record"]}
    if (("sizeof", None, proposal.receiver_extent) not in seen
            or not any(c["kind"] == "member-abi" and c.get("key") == key and c["ok"]
                       for c in result["checks"])):
        return False
    return all(("offsetof", field, off) in seen and ("field-size", field, 8) in seen
               for field, off in fact["offsets"].items())
