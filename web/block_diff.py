"""Bounded x86-64 alignment for choosing repairs. Never used as proof of equality."""

from collections import Counter
from difflib import SequenceMatcher
from itertools import zip_longest

from iced_x86 import (ConditionCode, Decoder, FlowControl, InstructionInfoFactory, MemorySizeExt,
                      Mnemonic, OpAccess, OpKind, Register, RegisterExt)

_COND = FlowControl.CONDITIONAL_BRANCH
_JUMP = FlowControl.UNCONDITIONAL_BRANCH
_STOPS = {_COND, _JUMP, FlowControl.RETURN, FlowControl.INDIRECT_BRANCH, FlowControl.EXCEPTION}


def _blocks(rows):
    starts = {r.target for r in rows if r.insn.flow_control in (_COND, _JUMP)}
    blocks, cut = [], True
    for row in rows:
        if cut or row.insn.ip in starts:
            blocks.append([])
        blocks[-1].append(row)
        cut = row.insn.flow_control in _STOPS
    ids = {b[0].insn.ip: i for i, b in enumerate(blocks)}
    edges = set()
    for i, block in enumerate(blocks):
        last = block[-1]
        flow = last.insn.flow_control
        if flow in (_COND, _JUMP) and last.target in ids:
            edges.add((i, "branch", ids[last.target]))
        if (flow == _COND or flow not in _STOPS) and i+1 < len(blocks):
            edges.add((i, "next", i+1))
    return blocks, edges


def _shape(block):
    return tuple(row.insn.mnemonic for row in block)


def _pair(left, right):
    a, b = [_shape(x) for x in left], [_shape(x) for x in right]
    pairs = {}
    for kind, lo, hi, start, end in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if kind == "equal":
            pairs.update(zip(range(lo, hi), range(start, end)))
        elif kind == "replace" and hi-lo == end-start:
            # Keep a changed block paired only between stable neighbors and
            # when its terminator still has the same control-flow class.
            for i, j in zip(range(lo, hi), range(start, end)):
                if left[i][-1].insn.flow_control == right[j][-1].insn.flow_control:
                    pairs[i] = j
    return pairs


_CALLS = {FlowControl.CALL, FlowControl.INDIRECT_CALL}
_UNKNOWN = "<unknown>"
_READ = {OpAccess.READ, OpAccess.COND_READ, OpAccess.READ_WRITE, OpAccess.READ_COND_WRITE}
_WRITE = {OpAccess.WRITE, OpAccess.COND_WRITE, OpAccess.READ_WRITE, OpAccess.READ_COND_WRITE}
_SCALARS = ("widening", "declarations", "_indices", "_operands", "_expressions")
OPERATORS = (*_SCALARS, "_branches")


def _registers(factory, insn, access):
    return {RegisterExt.full_register(r.register) for r in factory.info(insn).used_registers()
            if r.access in access}


def _memory(factory, insn, access):
    return {(m.segment, m.base, m.index, m.scale, m.displacement_i64, MemorySizeExt.size(m.memory_size))
            for m in factory.info(insn).used_memory() if m.access in access}


def _origin(factory, predecessors, registers, loads):
    """Follow the last address-producing writes, not just the final register name."""
    pending = {RegisterExt.full_register(r) for r in registers if r != Register.NONE}
    trace = []
    for row in predecessors:
        if not pending and not loads:
            break
        if row is None:
            return None  # multiple reaching definitions or a loop
        insn = row.insn
        if insn.flow_control in _CALLS:
            # A prior call is an ABI clobber boundary. Do not attribute the
            # value to a coincidentally identical writer before it.
            return None
        writes = _registers(factory, insn, _WRITE)
        stores = _memory(factory, insn, _WRITE)
        for store in stores:
            for load in loads:
                if (load[:4] == store[:4] and store != load
                        and load[4] < store[4]+store[5] and store[4] < load[4]+load[5]):
                    return None  # partial overwrite of a reaching pointer
        if not pending.intersection(writes) and not loads.intersection(stores):
            continue
        if insn.is_ip_rel_memory_operand:
            return None  # an unverified pointer loaded through a relocation
        trace.append(row.raw)
        loads.difference_update(stores)
        loads.update(_memory(factory, insn, _READ))
        pending.difference_update(writes)
        pending.update(_registers(factory, insn, _READ))
    return tuple(trace), tuple(sorted(pending)), tuple(sorted(loads))


def _indirect(factory, row, predecessors):
    insn = row.insn
    if insn.flow_control != FlowControl.INDIRECT_CALL:
        return None
    if insn.op0_kind == OpKind.REGISTER:
        shape = ("register", insn.op0_register)
        registers = [insn.op0_register]
    elif (insn.op0_kind == OpKind.MEMORY and not insn.is_ip_rel_memory_operand
          and insn.memory_base != Register.NONE):
        registers = [insn.memory_base, insn.memory_index]
        decoder = Decoder(64, row.raw)
        width = decoder.get_constant_offsets(decoder.decode()).displacement_size
        shape = ("memory", insn.memory_segment, *registers, insn.memory_index_scale,
                 insn.memory_displacement, width, MemorySizeExt.size(insn.memory_size))
    else:
        return None
    origin = _origin(factory, predecessors, registers, _memory(factory, insn, _READ))
    if origin is not None:
        return shape, origin, tuple((r.register, r.access) for r in factory.info(insn).used_registers())


def _sites(blocks, edges, resolver, factory):
    incoming = {i: set() for i in range(len(blocks))}
    for i, _, j in edges:
        incoming[j].add(i)

    def predecessors(i, stop):
        seen = set()
        while i not in seen:
            seen.add(i)
            yield from reversed(blocks[i][:stop])
            if i == 0 and not incoming[i]:
                return
            if i == 0 or len(incoming[i]) != 1:
                break
            i, = incoming[i]
            stop = len(blocks[i])
        yield None

    labels, by_ip, by_block = [], {}, {}
    for i, block in enumerate(blocks):
        row_sites = []
        for j, row in enumerate(block):
            flow = row.insn.flow_control
            if flow not in _CALLS:
                continue
            label = resolver(row) or _UNKNOWN
            labels.append(label)
            shape = _indirect(factory, row, predecessors(i, j)) if label == _UNKNOWN else None
            site = (flow, label, shape)
            by_ip[row.insn.ip] = site
            row_sites.append((row, site))
        by_block[i] = row_sites
    return labels, by_ip, by_block


def _pair_sites(left, right, pairs):
    paired = []
    for sites in (left, right):
        for rows in sites.values():
            for _, (flow, name, shape) in rows:
                if name == _UNKNOWN:
                    if flow != FlowControl.INDIRECT_CALL:
                        return [], "unresolved-direct-call"
                    if shape is None:
                        return [], "ambiguous-indirect-call"
    for i in left:
        if i not in pairs:
            return [], "unpaired-block"
        a, b = left[i], right[pairs[i]]
        if len(a) != len(b):
            return [], "call-site-count"
        for ordinal, ((x, old), (y, new)) in enumerate(zip(a, b, strict=True)):
            if old != new:
                return [], "indirect-site-mismatch" if old[1] == new[1] == _UNKNOWN else "call-target-mismatch"
            if old[1] == _UNKNOWN:
                paired.append(dict(original=hex(x.insn.ip), candidate=hex(y.insn.ip),
                                   block=i, ordinal=ordinal, kind=old[2][0][0], operand=old[2][0][1:]))
    return paired, None


def _successors(rows):
    ids = {r.insn.ip for r in rows}
    result = {}
    for row in rows:
        insn = row.insn
        flow = insn.flow_control
        if flow == _COND:
            if insn.condition_code == ConditionCode.NONE or row.target not in ids or insn.next_ip not in ids:
                return {}
            result[insn.ip] = (row.target, insn.next_ip)
        elif flow == _JUMP:
            if row.target not in ids:
                return {}
            result[insn.ip] = (row.target,)
        elif flow == FlowControl.RETURN:
            result[insn.ip] = ()
        elif (flow == FlowControl.NEXT or flow in _CALLS) and insn.next_ip in ids:
            result[insn.ip] = (insn.next_ip,)
        else:
            return {}
    return result


def _trace(path, calls, factory):
    """Compare each arm's operations in execution order, ignoring only proven dead zeroing.

    Clang can hoist a zero return value above a test. A full-register XOR may
    cross that test only when the flags are killed and the register is not
    read before the matching use or an unconditional overwrite.
    """
    result, pending = [], {}
    for row in path:
        insn = row.insn
        flow = insn.flow_control
        if flow == _JUMP or insn.mnemonic == Mnemonic.NOP:
            continue
        if insn.rflags_read and any(insn.rflags_read & flags for _, flags in pending.values()):
            return None
        reads = _registers(factory, insn, _READ)
        if (insn.mnemonic == Mnemonic.XOR and insn.op0_kind == insn.op1_kind == OpKind.REGISTER
                and insn.op0_register == insn.op1_register and RegisterExt.size(insn.op0_register) >= 4):
            pending[RegisterExt.full_register(insn.op0_register)] = row.raw, insn.rflags_modified
            continue
        for reg, (raw, flags) in list(pending.items()):
            if reg in reads or flow in _CALLS or flow == FlowControl.RETURN:
                result.append(raw)
                del pending[reg]
            elif reg in _registers(factory, insn, _WRITE):
                if not any(r.access == OpAccess.WRITE and RegisterExt.full_register(r.register) == reg
                           and RegisterExt.size(r.register) >= 4 for r in factory.info(insn).used_registers()):
                    return None
                del pending[reg]
            else:
                pending[reg] = raw, flags & ~insn.rflags_modified
        if flow in _CALLS:
            result.append(calls[insn.ip])
        elif flow == _COND:
            result.append("condition")
        elif insn.is_ip_rel_memory_operand:
            return None  # the two traces do not prove the identity of this data
        else:
            result.append(row.raw)
    return result


def _branches(a, b, calls, factory):
    """Pair a bounded acyclic CFG by condition truth, allowing jump-only splits and shared exits."""
    if not any(r.insn.flow_control == _COND for r in a):
        return [], "no-conditional-branch"
    edges = _successors(a), _successors(b)
    if not all(edges):
        return [], "unresolved-branch-exit"
    images = [{r.insn.ip: r for r in rows} for rows in (a, b)]
    covered = set(), set()
    anchors = {}
    work = [((a[0].insn.ip, b[0].insn.ip), ([], []))]
    steps = 0
    while work:
        starts, paths = work.pop()
        exits = []
        for side, pc in enumerate(starts):
            seen = {r.insn.ip for r in paths[side]}
            while True:
                steps += 1
                if pc in seen or steps > 16384:
                    return [], "ambiguous-branch-path"
                seen.add(pc)
                covered[side].add(pc)
                row = images[side][pc]
                paths[side].append(row)
                following = edges[side][pc]
                if len(following) != 1:
                    exits.append((row.insn, following))
                    break
                pc, = following
        (x, ex), (y, ey) = exits
        if len(ex) != len(ey):
            return [], "branch-successor-mismatch"
        if not ex:
            left = _trace(paths[0], calls[0], factory)
            if left is None or left != _trace(paths[1], calls[1], factory):
                return [], "branch-effects-mismatch"
            continue
        flip = x.condition_code != y.condition_code
        if flip:
            opposite = x.copy()
            opposite.negate_condition_code()
            if opposite.condition_code != y.condition_code:
                return [], "noncomplementary-condition"
            ey = ey[::-1]
        anchors[x.ip, y.ip] = dict(original=hex(x.ip), candidate=hex(y.ip), flipped=flip,
                                    arms=[[hex(u), hex(v)] for u, v in zip(ex, ey)])
        for pair in zip(ex, ey, strict=True):
            work.append((pair, (list(paths[0]), list(paths[1]))))
    if any(r.insn.mnemonic != Mnemonic.NOP and r.insn.ip not in covered[i]
           for i, rows in enumerate((a, b)) for r in rows):
        return [], "unpaired-cleanup-or-unreachable"
    return list(anchors.values()), None


def compare(left, right, resolve_left, resolve_right, *, cleanup=False):
    if not left or not right or max(len(left), len(right)) > 4096:
        return None
    a, b = list(left.values()), list(right.values())
    ab, ae = _blocks(a)
    bb, be = _blocks(b)
    pairs = _pair(ab, bb)
    edges = sum((pairs.get(i), kind, pairs.get(j)) in be for i, kind, j in ae)
    factory = InstructionInfoFactory()
    ac, ai, sites_a = _sites(ab, ae, resolve_left, factory)
    bc, bi, sites_b = _sites(bb, be, resolve_right, factory)
    calls = ac, bc
    indirect, call_error = _pair_sites(sites_a, sites_b, pairs)
    first = next((dict(index=i, original=x, candidate=y)
                  for i, (x, y) in enumerate(zip_longest(*calls), 1) if x != y), None)
    differences = Counter(calls[0])
    differences.subtract(calls[1])
    sequence = SequenceMatcher(None, _shape(a), _shape(b), autojunk=max(len(a), len(b)) > 1024)
    def regs(row):
        return [(r.register, r.access) for r in factory.info(row.insn).used_registers()]
    aligned = register_changes = aligned_encodings = 0
    changes = []
    for kind, i, end, j, stop in sequence.get_opcodes():
        if kind == "equal":
            aligned += end - i
            for x, y in zip(a[i:end], b[j:stop]):
                aligned_encodings += x.raw == y.raw
                if x.raw != y.raw and regs(x) != regs(y):
                    register_changes += 1
        elif len(changes) < 12:
            changes.append(dict(kind=kind, originalIndex=i, candidateIndex=j, removed=end-i, added=stop-j))
    edge_gap = len(ae) + len(be) - 2*edges
    gap = len(a) + len(b) - 2*aligned
    known = all(t != _UNKNOWN for seq in calls for t in seq)
    reasons = []
    if call_error:
        reasons.append(call_error)
    if first is not None:
        reasons.append("call-order-mismatch")
    if edge_gap or len(pairs) != len(ab) or len(pairs) != len(bb):
        reasons.append("unstable-cfg")
    elif any(ab[i][-1].insn.condition_code != bb[j][-1].insn.condition_code for i, j in pairs.items()):
        reasons.append("changed-condition")
    if gap > max(6, (len(a) + len(b)) // 10):
        reasons.append("instruction-gap")
    eligible = {operator: not reasons for operator in _SCALARS}
    rejected = {operator: list(reasons) for operator in _SCALARS if reasons}
    anchors = []
    if cleanup:
        branch_error = "exception-cleanup-unproven"
    elif call_error in ("unresolved-direct-call", "ambiguous-indirect-call"):
        branch_error = call_error
    elif any(differences.values()):
        branch_error = "call-target-mismatch"
    else:
        anchors, branch_error = _branches(a, b, (ai, bi), factory)
    eligible["_branches"] = not branch_error
    if branch_error:
        rejected["_branches"] = [branch_error]
    block_pairs = [dict(original=[hex(ab[i][0].insn.ip), hex(ab[i][-1].insn.next_ip)],
                        candidate=[hex(bb[j][0].insn.ip), hex(bb[j][-1].insn.next_ip)])
                   for i, j in sorted(pairs.items())]
    return dict(originalBlocks=len(ab), candidateBlocks=len(bb), pairedBlocks=len(pairs),
                originalEdges=len(ae), candidateEdges=len(be), pairedEdges=edges,
                originalCalls=len(calls[0]), candidateCalls=len(calls[1]), firstCallDifference=first,
                callCountDifferences={k: n for k, n in differences.items() if n},
                unknownCalls=not known, alignedMnemonics=aligned, alignedEncodings=aligned_encodings,
                registerChanges=register_changes, sequenceEdits=changes,
                structuralGap=edge_gap + gap + sum(abs(v) for v in differences.values()) + int(first is not None),
                localCandidate=any(eligible.values()), eligibleOperators=eligible, rejectionReasons=rejected,
                indirectCallPairs=indirect, branchAnchors=anchors, blockPairs=block_pairs)
