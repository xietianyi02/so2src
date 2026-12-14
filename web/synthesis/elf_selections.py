"""Recover scalar switch expressions from affine unsigned range tests.

Compilers combine adjacent case labels into one comparison of (x - k)
modulo the width of x. Keep the original arm computations, including the
default. Only fold a region with one postdominator and no memory effects.
"""

from iced_x86 import FlowControl as F, Mnemonic as M, OpKind as K, Register as R, RegisterExt

from init_evidence import IMMEDIATES
from synthesis.elf_types import Unsupported, require


def _partition(branch, width, offset, limit):
    stop = 1 << (width * 8)
    if branch.mnemonic in (M.JE, M.JNE):
        values, taken = range(limit, limit + 1), branch.mnemonic == M.JE
    else:
        require(branch.mnemonic in (M.JA, M.JAE, M.JB, M.JBE), "ordered-switch-test")
        bound = limit + int(branch.mnemonic in (M.JA, M.JBE))
        taken = branch.mnemonic in (M.JB, M.JBE)
        if bound <= stop - bound:
            require(0 < bound <= 64, "wide-switch-range")
            values = range(bound)
        else:
            require(0 < stop - bound <= 64, "wide-switch-range")
            values, taken = range(bound, stop), not taken
    a, b = branch.near_branch_target, branch.next_ip
    return {(x - offset) % stop for x in values}, (a, b) if taken else (b, a)


def _project(ins, forms, width):
    """Track the low width bytes of a copied or displaced selector."""
    from synthesis.elf_expressions import gpr

    reg = gpr(ins.op0_register)
    value = None
    if RegisterExt.size(ins.op0_register) >= width:
        if (ins.mnemonic in (M.MOV, M.MOVZX, M.MOVSX, M.MOVSXD)
                and ins.op1_kind == K.REGISTER and RegisterExt.size(ins.op1_register) >= width):
            value = forms.get(gpr(ins.op1_register))
        elif ins.mnemonic == M.LEA and not ins.memory_index and ins.memory_base in forms:
            value = forms[ins.memory_base] + ins.memory_displacement
        elif (ins.mnemonic in (M.ADD, M.SUB) and reg in forms and ins.op1_kind in IMMEDIATES):
            value = forms[reg] + ins.immediate(1) * (1 if ins.mnemonic == M.ADD else -1)
    if value is None:
        forms.pop(reg, None)
    else:
        forms[reg] = value


def _arms(state, branch, join, seen, left, right, root):
    from synthesis.elf_expressions import BINARY, CONDITIONS, gpr

    width = left.width
    forms = {gpr(root.op0_register): 0}
    compare = 0, right.constant
    covered, assigned, arms = set(), set(), []
    cursor = state.fork()
    pc = branch.ip
    local = set()
    while True:
        if pc == join:
            arms.append((None, cursor))
            break
        require(pc in state.instructions and (pc not in seen or pc == branch.ip)
                and pc not in local and len(covered) < 256, "nonlinear-case")
        local.add(pc)
        ins = state.instructions[pc]
        if pc != branch.ip:
            covered.add(pc)
        if ins.flow_control == F.UNCONDITIONAL_BRANCH:
            pc = ins.near_branch_target
            continue
        if ins.flow_control == F.CONDITIONAL_BRANCH:
            require(compare and len(assigned) < 64 and state.postdom.get(pc) == join, "nonuniform-selection")
            values, (match, rest) = _partition(ins, width, *compare)
            values.difference_update(assigned)
            require(values, "redundant-switch-edge")
            assigned.update(values)
            arms.append((values, _leaf(cursor, match, join, seen | local, covered)))
            compare = None
            pc = rest
            continue
        if ins.mnemonic != M.NOP:
            _pure_step(cursor, ins, BINARY, CONDITIONS)
            if ins.mnemonic == M.CMP:
                source = gpr(ins.op0_register)
                if (source in forms and RegisterExt.size(ins.op0_register) == width
                        and ins.op1_kind in IMMEDIATES):
                    compare = forms[source], ins.immediate(1) % (1 << (width * 8))
                else:
                    compare = None
            else:
                if ins.rflags_modified:
                    compare = None
                _project(ins, forms, width)
        pc = ins.next_ip
    require(len(arms) > 2 and any(labels and len(labels) > 1 for labels, _ in arms),
            "simple-comparison-tree")
    return arms, covered


def _pure_step(state, ins, binary, conditions):
    require(ins.flow_control == F.NEXT and ins.op0_kind == K.REGISTER
            and RegisterExt.is_gpr(ins.op0_register)
            and RegisterExt.full_register(ins.op0_register) not in (R.RBP, R.RSP)
            and (ins.mnemonic in (M.LEA, M.MOV, M.MOVZX, M.MOVSX, M.MOVSXD, M.CMP)
                 or ins.mnemonic in binary or ins.mnemonic in conditions)
            and (ins.mnemonic == M.LEA and not ins.is_ip_rel_memory_operand
                 or all(ins.op_kind(i) != K.MEMORY for i in range(ins.op_count))),
            "effectful-selection")
    state.step(ins)
    require(not state.body, "materialized-selection")


def _leaf(parent, pc, join, visited, covered):
    from synthesis.elf_expressions import BINARY, CONDITIONS

    state = parent.fork()
    while pc != join:
        require(pc in state.instructions and pc not in visited and len(covered) < 256, "cyclic-case")
        visited.add(pc)
        covered.add(pc)
        ins = state.instructions[pc]
        if ins.flow_control == F.UNCONDITIONAL_BRANCH:
            pc = ins.near_branch_target
        else:
            if ins.mnemonic != M.NOP:
                _pure_step(state, ins, BINARY, CONDITIONS)
            pc = ins.next_ip
    return state


def lift(state, branch, seen, used, remaining):
    from synthesis.elf_expressions import Value, literal, numeric, scalar

    join = state.postdom.get(branch.ip)
    if (not join or state.loop or not state.comparison or not state.flags
            or state.comparison[1] != branch.ip or join in seen):
        return
    root = state.instructions[state.comparison[0]]
    left, right = state.flags
    if (root.mnemonic != M.CMP or root.op0_kind != K.REGISTER or root.op1_kind not in IMMEDIATES
            or left.kind != "number" or left.constant is not None or left.member
            or right.constant is None or left.width != RegisterExt.size(root.op0_register)):
        return
    try:
        arms, covered = _arms(state, branch, join, seen, left, right, root)
        require(remaining[0] >= len(covered), "selection-budget")
        result, declarations = {}, []
        for reg in sorted(set.intersection(*(set(child.regs) for _, child in arms))):
            values = [child.regs[reg] for _, child in arms]
            first = values[0]
            if not first or not all(values):
                continue
            if all(value == first for value in values):
                result[reg] = first
            elif reg in state.live[join]:
                require(all(value.kind == "number" for value in values), "noninteger-selection")
                width = min(v.width for v in values)
                name = state.fresh("selection")
                declarations.append(f"{scalar(width)} {name};")
                for (_, child), value in zip(arms, values, strict=True):
                    child.body.append(f"{name} = {numeric(value, width)};")
                result[reg] = Value(name, width)
        require(declarations, "unused-selection")
    except Unsupported:
        return
    state.body.extend(declarations)
    selector = numeric(left, left.width)
    # A direct hit from the root to the join skips all further comparisons.
    # Without weights LLVM can prioritize a later (larger) interval instead.
    # This is an ordering hint only, and conversion to long must preserve
    # every possible unsigned selector value.
    if (left.width < 8 and root.op1_kind in IMMEDIATES and branch.mnemonic == M.JE
            and branch.near_branch_target == join):
        preferred = right.constant % (1 << (8 * left.width))
        selector = f"__builtin_expect({selector}, {literal(preferred, left.width).text})"
    state.body.append(f"switch ({selector}) {{")
    for labels, child in arms:
        if labels:
            state.body.extend(f"case {literal(v, left.width).text}:" for v in sorted(labels))
        else:
            state.body.append("default:")
        state.body.extend("    " + line for line in child.body)
        state.body.append("    break;")
    state.body.append("}")
    state.regs = result
    state.flags = state.comparison = state.flag_conditions = state.equality = None
    remaining[0] -= len(covered)
    used.update(covered)
    seen.update(covered)
    return join
