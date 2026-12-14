"""Immediate postdominators and live GPRs on original ELF paths."""
from collections import defaultdict, deque

from iced_x86 import FlowControl as F, InstructionInfoFactory, OpAccess, Register as R, RegisterExt

from forensics.constraints import ARGS, VOLATILE


def _common(a, b, parents, depth):
    while a != b:
        if depth[a] >= depth[b]:
            a = parents[a]
        else:
            b = parents[b]
    return a


def successors(instructions, normal_edges=None, tail_exits=()):
    edges = {}
    for pc, ins in instructions.items():
        flow = ins.flow_control
        if normal_edges and pc in normal_edges:
            targets = (normal_edges[pc],)
        elif flow in (F.NEXT, F.CALL, F.INDIRECT_CALL):
            targets = (ins.next_ip,)
        elif flow == F.CONDITIONAL_BRANCH:
            targets = (ins.next_ip, ins.near_branch_target)
        elif flow == F.UNCONDITIONAL_BRANCH:
            targets = (ins.near_branch_target,) if ins.near_branch_target in instructions else ()
        elif flow == F.RETURN or flow == F.INDIRECT_BRANCH and pc in tail_exits:
            targets = ()
        else:
            continue
        edges[pc] = targets
    return edges


def natural_loops(instructions, entry, *, normal_edges=None):
    """Find single-entry regions whose conditional latch repeats the body.

    Backwards closure of a latch at its header includes branches placed
    outside the address interval. If the entry is reached while avoiding
    the header, it cannot dominate this latch. Incomplete exits, overlapping
    loops and multiple latches stay unsupported.
    """
    edges = successors(instructions, normal_edges)
    preds, visited = defaultdict(set), set()
    pending = [entry]
    while pending:
        pc = pending.pop()
        if pc in visited:
            continue
        visited.add(pc)
        for target in edges.get(pc, ()):
            preds[target].add(pc)
            pending.append(target)
    candidates = [(ins.near_branch_target, pc) for pc, ins in instructions.items()
                  if ins.flow_control == F.CONDITIONAL_BRANCH and pc in visited
                  and ins.near_branch_target <= pc and ins.near_branch_target in instructions
                  and ins.next_ip in instructions and len(edges.get(pc, ())) == 2]
    if len(candidates) > 32:
        return {}
    loops = {}
    for header, latch in candidates:
        body = {header}
        pending = [latch]
        while pending:
            pc = pending.pop()
            if pc in body:
                continue
            body.add(pc)
            pending.extend(preds[pc] - body)
        if entry != header and entry in body or preds[header] & body != {latch}:
            continue
        end = instructions[latch].next_ip
        if end in body or any(not edges.get(p) or any(t not in body for t in edges[p])
                              for p in body if p != latch):
            continue
        loops[header] = latch, frozenset(body)
    return {h: (p, region) for h, (p, region) in loops.items()
            if all(not region & other or region <= other or region >= other for _, other in loops.values())}


def analyze(instructions, *, normal_edges=None, tail_exits=(), loops=None):
    """Propagate backwards from real exits.

    For verified single-exit loops compute the postdominators within one
    traversal. Liveness still includes the back edges. A cycle without a
    known loop, indirect jump or missing edge blocks the joins upstream.
    """
    users = defaultdict(list)
    pending, parents, depth, live = {}, {}, {None: 0}, {}
    ready = deque()
    edges = successors(instructions, normal_edges, tail_exits)
    latches = {pc: header for header, (pc, _) in (loops or {}).items()}
    for pc, targets in edges.items():
        if pc in latches:
            targets = edges[pc] = (instructions[pc].next_ip,)
        pending[pc] = len(targets)
        if not targets:
            ready.append(pc)
        for t in targets:
            users[t].append(pc)
    factory = InstructionInfoFactory()
    kills = {}
    joins = {}
    while ready:
        pc = ready.popleft()
        ins, targets = instructions[pc], edges[pc]
        parent = targets[0] if targets else None
        if len(targets) > 1:
            parent = _common(*targets, parents, depth)
            if parent is not None:
                joins[pc] = parent
        parents[pc], depth[pc] = parent, 1 + depth[parent]
        needed = set().union(*(live[t] for t in targets))
        reads, writes = set(), set()
        for use in factory.info(ins).used_registers():
            if not RegisterExt.is_gpr(use.register):
                continue
            reg = RegisterExt.full_register(use.register)
            if use.access == OpAccess.WRITE and RegisterExt.size(use.register) >= 4:
                writes.add(reg)
            elif use.access != OpAccess.NO_MEM_ACCESS:
                reads.add(reg)
        if ins.flow_control in (F.CALL, F.INDIRECT_CALL):
            writes.update(VOLATILE)
            reads.update(ARGS)
        if not targets:
            reads.update((R.RAX,) if ins.flow_control == F.RETURN else ARGS)
        kills[pc] = writes
        live[pc] = (needed - writes) | reads
        for caller in users[pc]:
            pending[caller] -= 1
            if not pending[caller]:
                ready.append(caller)
    # The acyclic pass seeded all individual uses. Propagate only new
    # live values around the cycles, stopping at complete definitions.
    for pc, header in latches.items():
        if pc in live and header in live:
            users[header].append(pc)
            ready.append(header)
    while ready:
        pc = ready.popleft()
        for caller in users[pc]:
            if caller in live and (added := live[pc] - kills[caller] - live[caller]):
                live[caller].update(added)
                ready.append(caller)
    return joins, live
