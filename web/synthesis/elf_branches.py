"""Factor shared branch destinations before expanding an acyclic function.

Compilers can duplicate a decision to avoid jumping twice on a cold path.
An identical read/test with identical successors can be evaluated once
*after* the two predecessor states join. Earlier effects remain conditional.
"""
from collections import defaultdict

from iced_x86 import FlowControl as F, Mnemonic as M, OpKind, Register

from init_evidence import IMMEDIATES
from synthesis.elf_types import is_void, require


def _target(code, pc):
    skipped = set()
    while pc in code and pc not in skipped:
        ins = code[pc]
        if ins.flow_control == F.UNCONDITIONAL_BRANCH:
            skipped.add(pc)
            pc = ins.near_branch_target
        elif ins.mnemonic == M.NOP:
            skipped.add(pc)
            pc = ins.next_ip
        else:
            break
    return pc, skipped


def _operands(ins):
    values = [ins.mnemonic]
    for i in range(ins.op_count):
        kind = ins.op_kind(i)
        if kind == OpKind.REGISTER:
            value = ins.op_register(i)
        elif kind in IMMEDIATES:
            value = ins.immediate(i)
        elif kind == OpKind.MEMORY:
            value = (ins.memory_size, ins.memory_base, ins.memory_index, ins.memory_index_scale,
                     ins.memory_displacement, ins.memory_segment)
        else:
            return
        values.append((kind, value))
    return tuple(values)


def cold_edges(code, first_return):
    """Estimate unlikely taken edges from the placement of outlined blocks.

    A target beyond a return can also be a warm successor left out of
    the fallthrough chain. If it is ordered *ahead* of a previously
    encountered outlined successor, avoid assigning it the same low
    probability. The condition and the control edges are never changed.
    """
    result = set()
    furthest = first_return
    for pc in sorted(code):
        ins = code[pc]
        if pc >= first_return:
            break
        if ins.flow_control != F.CONDITIONAL_BRANCH:
            continue
        target = ins.near_branch_target
        if target in code and first_return < target and target >= furthest:
            result.add(pc)
            furthest = target
    if result:
        # A guard can skip the complete normal path and branch to the
        # common epilogue itself, without a separate outlined return.
        epilogue = {first_return}
        for pc in sorted(code, reverse=True):
            ins = code[pc]
            if ins.next_ip in epilogue and (
                ins.mnemonic in (M.LEAVE, M.NOP)
                or ins.mnemonic == M.POP and ins.op0_kind == OpKind.REGISTER
                or ins.mnemonic == M.ADD and ins.op0_register == Register.RSP and ins.op1_kind in IMMEDIATES
            ):
                epilogue.add(pc)
        first_guard = min(result)
        result.update(pc for pc, ins in code.items() if pc < first_guard
                      and ins.flow_control == F.CONDITIONAL_BRANCH and ins.near_branch_target in epilogue)
    return result


def shared_tests(state):
    from synthesis.elf_expressions import BRANCHES, CONDITIONS

    inverse = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
    code = state.instructions
    choices, redirects = defaultdict(list), {}
    for pc, ins in code.items():
        if ins.mnemonic not in (M.CMP, M.TEST) or ins.segment_prefix or ins.has_lock_prefix:
            continue
        branch = code.get(ins.next_ip)
        if not branch or branch.mnemonic not in BRANCHES or branch.mnemonic in (M.JS, M.JNS):
            continue
        taken, a = _target(code, branch.near_branch_target)
        other, b = _target(code, branch.next_ip)
        if (taken == other or taken not in code or other not in code or pc in {taken, other}
                or not (operands := _operands(ins))):
            continue
        # No byte-level comparison. Register identity, memory geometry,
        # signedness, condition and both outgoing edges must all agree.
        op, signed = CONDITIONS[BRANCHES[branch.mnemonic]]
        if taken > other:
            op, taken, other = inverse[op], other, taken
        choices[operands, op, signed, taken, other].append((pc, {pc, branch.ip} | a | b))
    for group in choices.values():
        if len(group) > 1:
            canonical = min(p for p, _ in group)
            for pc, cover in group:
                if pc != canonical:
                    redirects[pc] = canonical, cover
    return redirects


def _straight(state, pc, seen):
    code = state.instructions
    reached = set()
    while pc in code and pc not in seen and pc not in reached and pc not in state.exits:
        ins = code[pc]
        if ins.flow_control not in (F.NEXT, F.CALL, F.INDIRECT_CALL, F.UNCONDITIONAL_BRANCH):
            return ins, reached
        if pc in state.redirects:
            return None, set()
        reached.add(pc)
        pc = ins.near_branch_target if ins.flow_control == F.UNCONDITIONAL_BRANCH else ins.next_ip
    return None, set()


def guard(state, ins, predicate, seen, used, remaining, depth):
    """Factor a short-circuit edge whose other continuation is a real return.

    Execute the entire gated path, including calls and its return epilogue,
    with ordinary lifting rules. Join only the two paths reaching the shared
    destination. An incompatible stack or register state rejects the proposal.
    """
    from synthesis.elf_expressions import BRANCHES

    if state.loop or not state.merge_regions or state.exits or depth >= 8:
        return
    for direct, gate, normal in ((True, ins.near_branch_target, ins.next_ip),
                                 (False, ins.next_ip, ins.near_branch_target)):
        decision, prefix = _straight(state, gate, seen | {normal})
        if not decision or decision.mnemonic not in BRANCHES or not prefix:
            continue
        if decision.near_branch_target == normal:
            escape, negate = decision.next_ip, True
        elif decision.next_ip == normal:
            escape, negate = decision.near_branch_target, False
        else:
            continue
        stop, _ = _straight(state, escape, seen | {normal, decision.ip} | prefix)
        if not stop or stop.flow_control != F.RETURN or normal not in state.live:
            continue
        child, bypass = state.fork(), state.fork()
        child.exits = {decision.ip}
        child.path(gate, state.instructions, seen.copy(), used, remaining, depth+1)
        require(child.stopped_at == decision.ip and child.flags and remaining[0] > 0,
                "unknown-short-circuit-predicate")
        remaining[0] -= 1
        used.add(decision.ip)
        cond = child.predicate(BRANCHES[decision.mnemonic]).text
        exit_path = child.fork()
        exit_path.finished, exit_path.stopped_at, exit_path.exits = False, None, set()
        exit_path.path(escape, state.instructions, seen | prefix | {decision.ip}, used, remaining, depth+1)
        require(exit_path.finished and exit_path.stopped_at is None, "unterminated-short-circuit-return")
        if is_void(state.fn.result):
            exit_path.body.append("return;")
        child.body.append(f'if ({"!(" + cond + ")" if negate else cond}) {{')
        child.body.extend("    " + line for line in exit_path.body)
        child.body.append("}")
        child.stopped_at = bypass.stopped_at = normal
        bypass.finished = True
        yes, no = (child, bypass) if direct else (bypass, child)
        state.merge(normal, predicate, yes, no)
        seen.update(prefix | {decision.ip})
        return normal
