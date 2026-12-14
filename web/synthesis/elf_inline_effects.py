"""Factor straight-line method effects at proven DWARF inline boundaries.

An equality edge can substitute a loaded member for a pointer that is
live in the caller but is not an argument of the inlined method. Re-lift
the region using only the declared parameters and that equality. Do not
substitute the member after a possible mutation.
"""
from copy import copy, deepcopy

from iced_x86 import FlowControl as Flow, InstructionInfoFactory, Mnemonic as M, OpKind, Register as R, RegisterExt

from forensics.constraints import WRITES
from synthesis import elf_accessors
from synthesis.elf_types import Unsupported, canonical, require


def returned(instructions, pc, registers):
    """Follow pointer copies from an inline exit to the caller's normal returns."""
    factory = InstructionInfoFactory()
    work = [(pc, frozenset(registers))]
    seen = set()
    exits = 0
    while work:
        pos, aliases = work.pop()
        if (pos, aliases) in seen:
            continue
        seen.add((pos, aliases))
        ins = instructions.get(pos)
        if not ins or not aliases or len(seen) > 2048:
            return False
        if ins.flow_control == Flow.RETURN:
            if R.RAX not in aliases or ins.mnemonic != M.RET:
                return False
            exits += 1
            continue
        if ins.flow_control not in (Flow.NEXT, Flow.CONDITIONAL_BRANCH, Flow.UNCONDITIONAL_BRANCH):
            return False
        killed = {RegisterExt.full_register(reg.register)
                  for reg in factory.info(ins).used_registers() if reg.access in WRITES}
        outgoing = aliases - killed
        if (ins.mnemonic == M.MOV and ins.op0_kind == ins.op1_kind == OpKind.REGISTER
                and RegisterExt.is_gpr64(ins.op0_register) and ins.op1_register in aliases):
            outgoing = outgoing | {ins.op0_register}
        if ins.flow_control != Flow.UNCONDITIONAL_BRANCH:
            work.append((ins.next_ip, outgoing))
        if ins.flow_control != Flow.NEXT:
            work.append((ins.near_branch_target, outgoing))
    return exits > 0


def _factor(state, identifier, ref, method, instructions, pc, end):
    from synthesis.elf_expressions import Value

    fn, data = state.fn, state.data
    result = data.method_result(method)
    require(result.get("record") and canonical(result) == ["pointer_type"]
            and fn.result.get("record") == result["record"] and canonical(fn.result) == canonical(result),
            "non-forwarded-inline-result")
    params = elf_accessors.parameters(data, method)
    actual = {}
    for item in ref.get("registerArguments", ()):
        if not any(lo <= pc < hi for lo, hi in item["ranges"]):
            continue
        pos = item["position"]
        val = state.regs.get(elf_accessors.DWARF_GPRS[item["register"]])
        require(item["count"] == len(params) and 0 <= pos < len(params) and val and val.spec
                and val.kind == "pointer" and params[pos].get("record")
                and canonical(params[pos]) == canonical(val.spec) == ["pointer_type"]
                and params[pos]["record"] == val.spec.get("record")
                and actual.setdefault(pos, val) == val, "unknown-effect-parameter")
    require(params and len(actual) == len(params), "incomplete-effect-arguments")
    args = [actual[i] for i in range(len(params))]
    choices = [(a, b) for a, b in (state.equality, state.equality[::-1])
               if a.source_field and a.read_version == state.memory_version
               and args.count(a.source_field[0]) == 1 and b not in args
               and all(v.spec and v.spec.get("record") == result["record"]
                       and canonical(v.spec) == canonical(result) for v in (a, b))]
    require(len(choices) == 1, "ambiguous-guard-substitution")
    field, captured = choices[0]
    parent, leaf = field.source_field
    alias = [reg for reg, value in state.regs.items() if value == captured]
    require(alias, "no-live-guard-value")
    nested = state.fork()
    nested.fn = copy(fn)
    nested.fn.props = deepcopy(fn.props)
    nested.results = deepcopy(state.results)
    nested.regs = {}
    nested.stack, nested.slots = {}, {}
    nested.flags = nested.comparison = nested.equality = nested.last_assignment = None
    formal = [Value(f"input_{i}", 8, "pointer", spec=p) for i, p in enumerate(params)]
    binding = Value("original_member", 8, "pointer", spec=result)
    nested.body.append(f"auto {binding.text} = {formal[args.index(parent)].text}->{leaf};")
    for reg, value in state.regs.items():
        if not value:
            continue
        if value == captured:
            nested.regs[reg] = binding
        elif args.count(value) == 1:
            nested.regs[reg] = formal[args.index(value)]
        elif value.kind == "pointer" and value.spec == fn.receiver and value.text == "this":
            nested.regs[reg] = value
    pos = pc
    while pos < end:
        ins = instructions.get(pos)
        require(ins and ins.next_ip <= end and ins.flow_control in (Flow.NEXT, Flow.CALL, Flow.INDIRECT_CALL)
                and not ins.segment_prefix and ins.memory_base not in (R.RBP, R.RSP),
                "nonlocal-inline-effect")
        nested.step(ins)
        pos = ins.next_ip
    require(not nested.finished and nested.sp == state.sp and not nested.stack and not nested.slots
            and nested.last_assignment, "unknown-inline-exit")
    survivors = [reg for reg in alias if nested.regs.get(reg) is binding]
    require(returned(instructions, end, survivors), "no-guard-result-flow")
    stored, target = nested.last_assignment
    require(target.source_field and target.source_field[0] in formal and stored.kind == "pointer",
            "no-typed-store-output")
    nested.body.append(f"return {binding.text};")
    call = elf_accessors._inline(nested, (identifier, method, params, args), "\n    ".join(nested.body))
    output = Value(state.fresh("result"), 8, "pointer", spec=result)
    lines = [f"auto {output.text} = {call};"]
    replacements = [(binding, output), *zip(formal, args, strict=True)]
    if any(value is stored for value in nested.regs.values()):
        obj, name = target.source_field
        saved = Value(state.fresh("stored"), stored.width, stored.kind, spec=stored.spec)
        lines.append(f"auto {saved.text} = {args[formal.index(obj)].text}->{name};")
        replacements.append((stored, saved))
    regs = {}
    for reg, value in nested.regs.items():
        if not value:
            continue
        for inner, outer in replacements:
            if value is inner:
                regs[reg] = outer
                break
            if value.address_of and value.address_of[0] is inner:
                regs[reg] = data.access(nested.fn, outer, value.address_of[1], 0, None, 1, True)
                break
        else:
            if value is state.regs.get(reg):
                regs[reg] = value
    # Commit after every required expression, type and copy has been resolved.
    fn.props = nested.fn.props
    state.results = nested.results
    state.body.extend(lines)
    state.regs = regs
    state.flags = state.comparison = state.last_assignment = None
    state.memory_version = nested.memory_version


def factor(state, instructions, pc):
    fn = state.fn
    if not state.equality or state.loop or not fn.receiver or fn.owner not in fn.types.names:
        return
    for identifier, ref in fn.types.instances[fn.node["id"]]:
        if len(ref["ranges"]) != 1 or ref["ranges"][0][0] != pc:
            continue
        end = ref["ranges"][0][1]
        origin = fn.types.nodes[identifier]
        method = fn.types.imports.get(origin.get("linkage"))
        if (not method or method["static"] or method.get("specialization") or method.get("conversion")
                or origin["origin"] != "project" or origin["linkage"] in state.data.defined
                or "type:{cu:x}:{owner:x}".format(**method) != fn.owner):
            continue
        try:
            _factor(state, identifier, ref, method, instructions, pc, end)
            return end
        except Unsupported:
            continue
