"""Re-lift straight-line inline expressions from formal locations and live exits.

No source pattern is needed. An inline boundary is usable only if every
live output has one common scalar value and no non-formal register is read.
"""
from collections import defaultdict
from copy import copy, deepcopy
from itertools import count

from iced_x86 import (FlowControl as F, InstructionInfoFactory, OpAccess, Register as R, RegisterExt)

from dwarf_header_gen import wrapped
from forensics import itanium
from forensics.constraints import ARGS, VOLATILE, WRITES
from synthesis import elf_accessors, elf_fp, elf_receiver
from synthesis.elf_types import Unsupported, canonical, is_void, require


def candidates(fn):
    by_entry = defaultdict(list)
    if not fn.types.cpp or not fn.node.get("id"):
        return by_entry
    for identifier, ref in fn.types.instances[fn.node["id"]]:
        n = fn.types.nodes[identifier]
        if (n.get("role") not in ("function", "method") or n["origin"] != "project" or not n.get("external")
                or not n.get("itanium") or n.get("templateArguments") or len(ref["ranges"]) != 1):
            continue
        lo, hi = ref["ranges"][0]
        by_entry[lo].append((hi, identifier, ref))
    for group in by_entry.values():
        group.sort(key=lambda row: len(row[2].get("callChain", ())))
    return by_entry


def _live(instructions, pc, changed, returns_value, *, terminal_pc=None):
    factory = InstructionInfoFactory()
    affected = set()
    work, visited = [(pc, frozenset(changed))], set()
    while work:
        pc, live = work.pop()
        if not live or (pc, live) in visited:
            continue
        require(pc in instructions and len(visited) < 1024, "unknown-scalar-exit")
        visited.add((pc, live))
        ins = instructions[pc]
        flow = ins.flow_control
        if flow == F.RETURN:
            if returns_value and R.RAX in live:
                affected.add(R.RAX)
            continue
        kills = set()
        for reg in factory.info(ins).used_registers():
            name = RegisterExt.full_register(reg.register)
            if name not in live:
                continue
            if reg.access not in (OpAccess.WRITE, OpAccess.COND_WRITE):
                affected.add(name)
            if reg.access == OpAccess.WRITE and RegisterExt.size(reg.register) >= 4:
                kills.add(name)
        if flow in (F.CALL, F.INDIRECT_CALL):
            affected.update(live.intersection(ARGS))
            kills.update(VOLATILE)
            if ins.next_ip == terminal_pc:
                # Like the outer call lifter, recognize that this call
                # has no continuation inside the actual function extent.
                continue
        elif flow not in (F.NEXT, F.UNCONDITIONAL_BRANCH, F.CONDITIONAL_BRANCH):
            raise Unsupported("unknown-scalar-successor")
        live = live - kills
        if flow != F.UNCONDITIONAL_BRANCH:
            work.append((ins.next_ip, live))
        if flow in (F.CONDITIONAL_BRANCH, F.UNCONDITIONAL_BRANCH):
            work.append((ins.near_branch_target, live))
    return affected


def _signature(state, n):
    fn = state.fn
    types = fn.types
    symbol = n["linkage"]
    abi = itanium.function(n["itanium"])
    require(symbol not in state.data.defined and abi and abi["name"] and not abi["result"]
            and "::".join(abi["name"]) == n["qualified"], "unusable-scalar-linkage")
    method = n["role"] == "method"
    if method:
        record = types.imports.get(symbol)
        if fn.surface and not record:
            record = elf_receiver.signature(state, n, abi)
        else:
            require(record and not record.get("deleted") and not record.get("specialization")
                    and not record.get("conversion") and fn.receiver and not record["static"]
                    and fn.owner in types.names and "type:{cu:x}:{owner:x}".format(**record) == fn.owner
                    and abi["name"][:-1] == fn.path[:-1], "nonlocal-inline-receiver")
    else:
        require(abi["name"][:-1] == tuple(n["namespace"]) and not abi["cv"] and not abi["ref"],
                "unbound-inline-namespace")
        d = n["declaration"]
        record = dict(cu=d["cu"], signatureDie=d["die"])
    params = elf_accessors.parameters(state.data, record)
    result = state.data.method_result(record)
    require(len(params) == len(abi["parameters"]) and not is_void(result)
            and all(types.simple(t) and not t.get("record") and
                    canonical(t) in ([], ["pointer_type"], ["pointer_type", "const_type"])
                    for t in [*params, result]), "nonscalar-inline-signature")
    return params, result, record.get("qualifiers", "")


def _lift(state, start, end, identifier, ref, stack):
    from synthesis.elf_expressions import Value

    fn, code = state.fn, state.instructions
    types = fn.types
    n = types.nodes[identifier]
    params, result, qualifiers = _signature(state, n)
    inner = state.fork()
    inner.fn = copy(fn)
    inner.fn.props = deepcopy(fn.props)
    inner.results = deepcopy(state.results)
    inner.fn.result = result
    inner.fn.ret = types.spell(result, inner.fn.props)
    inner.regs, inner.stack, inner.slots = {}, {}, {}
    inner.fp = {}
    if n["role"] == "method" and fn.surface:
        require(not stack, "nested-primary-inline")
        inner.fn.qualifiers = qualifiers
        elf_receiver.enter(state, inner, n, ref, start)
    inner.flags = inner.flag_conditions = inner.comparison = inner.last_assignment = inner.equality = None
    inner.zero_vectors = frozenset()
    inner.names = count()
    actual = {}
    formals = [types.spell(t, inner.fn.props) + f" input_{i}" for i, t in enumerate(params)]
    for loc in ref.get("registerArguments", ()):
        if not any(a <= start < b for a, b in loc["ranges"]):
            continue
        pos, reg = loc["position"], loc["register"]
        require(0 <= reg < len(elf_accessors.DWARF_GPRS) and loc["count"] == len(params)
                and pos in range(len(params)), "unknown-scalar-formal")
        reg = elf_accessors.DWARF_GPRS[reg]
        arg = state.get(reg)
        typ = params[pos]
        width = types.width(typ)
        require(arg.width >= width and arg.kind == ("pointer" if typ["indirect"] else "number")
                and actual.setdefault(pos, arg) == arg, "ambiguous-inline-value")
        val = Value(f"input_{pos}", width, arg.kind, spec=typ)
        require(inner.regs.setdefault(reg, val) == val, "ambiguous-inline-register")
    require(len(actual) == len(params), "incomplete-scalar-formals")
    factory = InstructionInfoFactory()
    changed, pos = set(), start
    while pos < end:
        ins = code.get(pos)
        require(ins and ins.next_ip <= end and (pos == start or pos not in state.joins)
                and ins.flow_control in (F.NEXT, F.CALL, F.INDIRECT_CALL)
                and ins.memory_base not in (R.RSP, R.RBP) and not ins.segment_prefix, "nonlocal-inline-range")
        info = factory.info(ins)
        if ins.flow_control != F.NEXT:
            changed.update(VOLATILE)
        else:
            require(not any(m.access in WRITES for m in info.used_memory()), "scalar-inline-store")
        changed.update(RegisterExt.full_register(r.register) for r in info.used_registers()
                       if RegisterExt.is_gpr(r.register) and r.access in WRITES and r.register != R.RSP)
        pos = ins.next_ip
    pos = start
    while pos < end:
        nested = factor(inner, pos, stack + (ref["instance"],), end)
        if nested:
            pos = nested
            continue
        inner.step(code[pos])
        pos = code[pos].next_ip
    require(not inner.finished and inner.sp == state.sp and not inner.stack and not inner.slots,
            "unbalanced-scalar-frame")
    live = _live(code, end, changed, not is_void(fn.result) and not elf_fp.width(fn.result),
                 terminal_pc=state.end)
    # A call also kills volatile registers that carry no result. Do not
    # expose them as outputs. They remain undefined in the outer state.
    if hasattr(inner, "receiver_uses"):
        live -= set(VOLATILE) - inner.regs.keys()
        elf_receiver.finish(inner)
    outputs = [inner.regs.get(reg) for reg in live]
    require(outputs and outputs[0] and all(v == outputs[0] for v in outputs), "ambiguous-inline-result")
    inner.body.append(f"return {inner.result(outputs[0])};")
    leaf = n["name"]
    member = n["role"] == "method"
    func = n["qualified"] if member else leaf
    name = "this->" + leaf if member else "::" + n["qualified"]
    scope = () if member else tuple(n["namespace"])
    decl = f'inline __attribute__((always_inline)) {inner.fn.ret} {func}({", ".join(formals)}){qualifiers}'
    body = wrapped(scope, "\n".join([decl + " {", *("    " + line for line in inner.body), "}"]))
    if not member:
        inner.fn.props.forwards.append(wrapped(scope, decl + ";"))
    require(inner.fn.props.inlines.setdefault(identifier, body) == body, "conflicting-scalar-inline")
    call = name + "(" + ", ".join(actual[i].text for i in range(len(params))) + ")"
    bound = state.fresh("inline")
    state.body.append(f"auto {bound} = {call};")
    value = Value(bound, types.width(result), "pointer" if result["indirect"] else "number", spec=result)
    for reg in changed:
        state.regs.pop(reg, None)
    state.regs.update(dict.fromkeys(live, value))
    fn.props = inner.fn.props
    state.results = inner.results
    state.flags = state.comparison = state.last_assignment = None
    state.memory_version = inner.memory_version
    if set(VOLATILE) <= changed:
        state.zero_vectors = frozenset()
        state.fp.clear()


def factor(state, start, stack=(), stop=None):
    if state.loop or len(stack) >= 8:
        return
    for end, identifier, ref in state.scalar_regions.get(start, ()):
        if (end <= start or ref["instance"] in stack or stop and end > stop
                or stack and stack[-1] not in ref.get("callChain", ())):
            continue
        try:
            _lift(state, start, end, identifier, ref, stack)
        except Unsupported as exc:
            if state.fn.types.nodes[identifier].get("role") == "method" and state.fn.surface:
                state.position.setdefault("receiverProposals", {})[identifier] = str(exc)
            continue
        return end
