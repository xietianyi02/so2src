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
    ambiguous = False
    for sites in (left, right):
        for rows in sites.values():
            for _, (flow, name, shape) in rows:
                if name == _UNKNOWN:
                    if flow != FlowControl.INDIRECT_CALL:
                        return [], "unresolved-direct-call"
                    if shape is None:
                        ambiguous = True
    if ambiguous:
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


_LOCAL_SCALARS = ("widening", "declarations", "_indices")
_EXTENSIONS = {Mnemonic.MOVSX, Mnemonic.MOVSXD, Mnemonic.MOVZX}


def _range(block):
    return [hex(block[0].insn.ip), hex(block[-1].insn.next_ip)]


def _scalar_evidence(left, right, factory):
    """A different relocation field or a changed branch displacement is insufficient."""
    def signature(row):
        insn = row.insn
        if insn.flow_control != FlowControl.NEXT:
            return None
        regs = tuple((r.register, r.access) for r in factory.info(insn).used_registers())
        return (insn.mnemonic, regs) if regs else None

    old = [s for r in left if (s := signature(r))]
    new = [s for r in right if (s := signature(r))]
    if not old or not new or old == new:
        return False

    def spills(rows):
        # Materialization can introduce a full-width stack store/load
        # even with unchanged surrounding registers. Aligning a run of
        # MOVs by mnemonic may split that pair, so inspect the whole block.
        slots, count = set(), 0
        for row in rows:
            insn = row.insn
            if insn.mnemonic != Mnemonic.MOV or insn.memory_base not in (Register.RBP, Register.RSP):
                continue
            if insn.op1_kind == OpKind.REGISTER:
                slots.update(_memory(factory, insn, _WRITE))
            if insn.op0_kind == OpKind.REGISTER and slots.intersection(_memory(factory, insn, _READ)):
                count += 1
        return count

    common = SequenceMatcher(None, _shape(left), _shape(right), autojunk=False)
    if common.ratio() < 0.7:
        return False
    for kind, i, end, j, stop in common.get_opcodes():
        a, b = left[i:end], right[j:stop]
        if kind == "equal":
            if any(signature(x) != signature(y) for x, y in zip(a, b, strict=True)):
                return True
        elif any(r.insn.mnemonic in _EXTENSIONS or r.insn.mnemonic == Mnemonic.MOV and
                 r.insn.op0_kind == r.insn.op1_kind == OpKind.REGISTER for r in (*a, *b)):
            return True
    return spills(left) != spills(right)


def _scalar_pairs(ab, bb, ae, be, pairs, sites_a, sites_b, factory, regions):
    """Local evidence survives a remote CFG or indirect-call ambiguity only."""
    def neighborhood(edges, count):
        neighbors = [[] for _ in range(count)]
        for i, kind, j in edges:
            neighbors[i].append((kind, j))
            neighbors[j].append(("in:" + kind, i))
        return neighbors

    def protected(block, ranges):
        return any(block[0].insn.ip < hi and lo < block[-1].insn.next_ip
                   or block[0].insn.ip <= pad < block[-1].insn.next_ip for lo, hi, pad, _ in ranges)

    left = neighborhood(ae, len(ab))
    right = neighborhood(be, len(bb))
    result = []
    for i, j in sorted(pairs.items()):
        a, b = ab[i], bb[j]
        x, y = a[-1].insn, b[-1].insn
        if ((i == 0) != (j == 0) or x.flow_control != y.flow_control
                or x.condition_code != y.condition_code or x.flow_control == FlowControl.INDIRECT_BRANCH
                or Counter((k, pairs.get(n)) for k, n in left[i]) != Counter(right[j])
                or protected(a, regions[0]) or protected(b, regions[1])):
            continue
        _, error = _pair_sites({i: sites_a[i]}, {j: sites_b[j]}, {i: j})
        if not error and _scalar_evidence(a, b, factory):
            result.append(dict(original=_range(a), candidate=_range(b)))
    return result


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


def _diamonds(blocks, edges, calls, regions, factory):
    """Find branch windows bounded by a common join, outside protected code.

    The suffix after the join need not be pairable (e.g. a remote cleanup
    pad). Follow only single-successor corridors, with no loop or extra entry.
    """
    outgoing, incoming = {}, Counter()
    for i, kind, j in edges:
        outgoing.setdefault(i, {})[kind] = j
        incoming[j] += 1
    handlers = {pad for _, _, pad, _ in regions}
    unsafe = {i for i, block in enumerate(blocks) if any(
        r.insn.ip in handlers or any(lo <= r.insn.ip < hi for lo, hi, _, _ in regions)
        or r.insn.ip in calls and calls[r.insn.ip][1] == _UNKNOWN for r in block)}
    reachable, todo = set(), [0]
    while todo:
        i = todo.pop()
        if i not in reachable and blocks[i][0].insn.ip not in handlers:
            reachable.add(i)
            todo.extend(outgoing.get(i, {}).values())

    def arm(i):
        path, seen = [], set()
        while i not in seen and i not in unsafe:
            if incoming[i] > 1:
                return i, _trace(path, calls, factory)
            seen.add(i)
            path.extend(blocks[i])
            links = outgoing.get(i, {})
            if len(links) != 1:
                break
            i, = links.values()
        return None, None

    windows = {}
    for i in sorted(reachable - unsafe):
        links = outgoing.get(i, {})
        branch = blocks[i][-1].insn
        if branch.flow_control != _COND or branch.condition_code == ConditionCode.NONE or len(links) != 2:
            continue
        taken, other = links["branch"], links["next"]
        join, yes = arm(taken)
        end, no = arm(other)
        if (join is None or join == i or end != join or incoming[join] != 2
                or yes is None or no is None or yes == no):
            continue
        header = _trace(blocks[i], calls, factory)
        after = _trace(blocks[join], calls, factory)
        if header and after:
            windows[i] = (branch, join, header, after, (yes, no), (blocks[taken], blocks[other]))
    return windows


def _paired_diamonds(ab, bb, ae, be, pairs, ai, bi, regions, factory):
    left = _diamonds(ab, ae, ai, regions[0], factory)
    right = _diamonds(bb, be, bi, regions[1], factory)
    result = []
    for i, (x, end, prefix, suffix, arms, blocks) in left.items():
        if pairs.get(i) not in right:
            continue
        y, join, before, after, swapped, targets = right[pairs[i]]
        opposite = x.copy()
        opposite.negate_condition_code()
        if (pairs.get(end) == join and opposite.condition_code == y.condition_code
                and prefix == before and suffix == after and arms == swapped[::-1]):
            result.append(dict(original=hex(x.ip), candidate=hex(y.ip), flipped=True,
                               arms=[[hex(u[0].insn.ip), hex(v[0].insn.ip)]
                                     for u, v in zip(blocks, targets[::-1], strict=True)],
                               join=[hex(ab[end][0].insn.ip), hex(bb[join][0].insn.ip)]))
    return result


def _cleanup_view(rows, calls, regions):
    """Split off bounded, straight-line landing pads and label each protected call.

    Unknown layouts (shared normal/exception blocks, missing PCs or an indirect
    exit from a pad) do not provide evidence for a branch rewrite.
    """
    pcs = {r.insn.ip for r in rows}
    pads = sorted({pad for _, _, pad, _ in regions})
    if not pads or set(pads) - pcs:
        return None
    normal = [r for r in rows if r.insn.ip < pads[0]]
    if not normal or not _successors(normal):
        return None
    effects = {}
    for pad, end in zip(pads, pads[1:] + [rows[-1].insn.next_ip], strict=True):
        trace = []
        for row in rows:
            if not pad <= row.insn.ip < end:
                continue
            if row.insn.ip in calls:
                if calls[row.insn.ip][1] == _UNKNOWN:
                    return None
                trace.append(calls[row.insn.ip])
            elif row.insn.flow_control != FlowControl.NEXT or row.insn.is_ip_rel_memory_operand:
                return None
            elif row.insn.mnemonic != Mnemonic.NOP:
                trace.append(row.raw)
        effects[pad] = tuple(trace)
    protected = {}
    limits = pcs | {rows[-1].insn.next_ip}
    for lo, hi, pad, filters in regions:
        if lo not in pcs or hi not in limits or lo >= hi:
            return None
        for row in rows:
            if lo <= row.insn.ip < hi:
                if row.insn.ip in protected or row.insn.ip >= pads[0]:
                    return None
                protected[row.insn.ip] = filters, effects[pad]
    labelled = {ip: (site, protected.get(ip)) for ip, site in calls.items()}
    return normal, labelled, protected, Counter(effects.values())


def _arm_effects(path, calls, factory):
    """Compare normal paths split at a common call, including its cleanup.

    After the first paired call a shared epilogue may use a different return
    register. Only ignore register copies and normalize the destination of
    register-only immediate arithmetic. All memory operations, call identities,
    exception actions and immediates must still match in execution order.
    This is a routing heuristic. The AST and real compiler remain mandatory.
    """
    prefix, suffix = [], []
    anchored = False
    for row in path:
        insn = row.insn
        if not anchored:
            prefix.append(row)
            anchored = insn.ip in calls
            continue
        if insn.ip in calls:
            suffix.append(calls[insn.ip])
        elif insn.flow_control == _JUMP or insn.mnemonic == Mnemonic.NOP:
            continue
        elif insn.is_ip_rel_memory_operand:
            return None
        elif (insn.op0_kind == OpKind.REGISTER and RegisterExt.is_gpr32(insn.op0_register)
              and insn.op0_register != Register.ESP):
            if (insn.mnemonic == Mnemonic.MOV and insn.op1_kind == OpKind.REGISTER
                    and insn.op1_register != Register.ESP):
                continue
            if insn.mnemonic in (Mnemonic.INC, Mnemonic.DEC):
                suffix.append((insn.code,))
            elif insn.mnemonic in (Mnemonic.ADD, Mnemonic.SUB) and insn.op1_kind in (
                    OpKind.IMMEDIATE32, OpKind.IMMEDIATE8TO32):
                suffix.append((insn.code, insn.immediate(1)))
            else:
                suffix.append(row.raw)
        else:
            suffix.append(row.raw)
    start = _trace(prefix, calls, factory)
    if anchored and start is not None:
        return start, suffix


def _branches(a, b, calls, factory, protected=None):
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
                if protected is None:
                    return [], "branch-effects-mismatch"
                old = _arm_effects(paths[0], calls[0], factory)
                if old is None or old != _arm_effects(paths[1], calls[1], factory):
                    return [], "branch-effects-mismatch"
            continue
        flip = x.condition_code != y.condition_code
        if flip:
            opposite = x.copy()
            opposite.negate_condition_code()
            if opposite.condition_code != y.condition_code:
                return [], "noncomplementary-condition"
            ey = ey[::-1]
        if protected is None or (flip and not protected[0].keys() & {x.ip, *ex}
                                  and not protected[1].keys() & {y.ip, *ey}):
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
    local_ranges = {}
    # Never authorize a known target discrepancy or unresolved direct
    # transfer. An ambiguous indirect site itself is never an edit anchor.
    if (reasons and not set(reasons) - {"unstable-cfg", "instruction-gap", "unpaired-block",
                                        "ambiguous-indirect-call"} and not any(differences.values())
            and cleanup is not True and aligned * 3 >= 2 * max(len(a), len(b))):
        scoped = _scalar_pairs(ab, bb, ae, be, pairs, sites_a, sites_b, factory, cleanup or ((), ()))
        if scoped:
            for operator in _LOCAL_SCALARS:
                eligible[operator] = True
                rejected.pop(operator, None)
                local_ranges[operator] = scoped
    anchors = []
    if cleanup:
        branch_error = "exception-cleanup-unproven"
        if (cleanup is not True and call_error not in ("ambiguous-indirect-call", "unresolved-direct-call")
                and not any(differences.values())):
            av, bv = _cleanup_view(a, ai, cleanup[0]), _cleanup_view(b, bi, cleanup[1])
            if av and bv and av[3] == bv[3]:
                anchors, _ = _branches(av[0], bv[0], (av[1], bv[1]), factory, (av[2], bv[2]))
            if not anchors:
                anchors = _paired_diamonds(ab, bb, ae, be, pairs, ai, bi, cleanup, factory)
            if anchors:
                branch_error = None
                ends = [{hex(r.insn.ip): hex(r.insn.next_ip) for r in rows} for rows in (a, b)]
                local_ranges["_branches"] = [dict(original=[r["original"], ends[0][r["original"]]],
                                                   candidate=[r["candidate"], ends[1][r["candidate"]]])
                                             for r in anchors]
    elif call_error in ("unresolved-direct-call", "ambiguous-indirect-call"):
        branch_error = call_error
    elif any(differences.values()):
        branch_error = "call-target-mismatch"
    else:
        anchors, branch_error = _branches(a, b, (ai, bi), factory)
    eligible["_branches"] = not branch_error
    if branch_error:
        rejected["_branches"] = [branch_error]
    elif not cleanup and {r["flipped"] for r in anchors} == {True, False}:
        # Once effects pair by truth, the changed fallthroughs are the only
        # positive evidence for hinting. Recompute these PCs after each edit.
        ends = [{hex(r.insn.ip): hex(r.insn.next_ip) for r in rows} for rows in (a, b)]
        local_ranges["_branches"] = [
            dict(original=[r["original"], ends[0][r["original"]]],
                 candidate=[r["candidate"], ends[1][r["candidate"]]])
            for r in anchors if r["flipped"]]
    block_pairs = [dict(original=_range(ab[i]), candidate=_range(bb[j]))
                   for i, j in sorted(pairs.items())]
    return dict(originalBlocks=len(ab), candidateBlocks=len(bb), pairedBlocks=len(pairs),
                originalEdges=len(ae), candidateEdges=len(be), pairedEdges=edges,
                originalCalls=len(calls[0]), candidateCalls=len(calls[1]), firstCallDifference=first,
                callCountDifferences={k: n for k, n in differences.items() if n},
                unknownCalls=not known, alignedMnemonics=aligned, alignedEncodings=aligned_encodings,
                registerChanges=register_changes, sequenceEdits=changes,
                structuralGap=edge_gap + gap + sum(abs(v) for v in differences.values()) + int(first is not None),
                localCandidate=any(eligible.values()), eligibleOperators=eligible, rejectionReasons=rejected,
                indirectCallPairs=indirect, branchAnchors=anchors, blockPairs=block_pairs,
                localRanges=local_ranges, globalRejections=reasons)


def anchored_window(left, right, alignment, exact):
    """Keep only contiguous exact pairs at both ends. A mnemonic pair is a hint."""
    old = _blocks(list(left.values()))[0]
    new = _blocks(list(right.values()))[0]
    pairs = {(tuple(p["original"]), tuple(p["candidate"])) for p in alignment.get("blockPairs", ())}

    def paired(a, b):
        # Functions beyond the sequence aligner's complexity limit have
        # no middle alignment. Only lock independently confirmed end blocks.
        if pairs and (tuple(_range(a)), tuple(_range(b))) not in pairs:
            return False
        return _shape(a) == _shape(b) and exact(a, b)

    first = last = 0
    limit = min(len(old), len(new))
    while first < limit and paired(old[first], new[first]):
        first += 1
    while first + last < limit and paired(old[-last-1], new[-last-1]):
        last += 1
    if not first or not last or first + last >= limit:
        raise ValueError("no-stable-two-sided-window")
    def middle(blocks):
        return [row for block in blocks[first:-last] for row in block]

    a, b = middle(old), middle(new)
    # Refine a changed block to the actual changed instructions. Never
    # infer a source byte from a call ordinal or line number alone.
    lo = hi = 0
    while lo < min(len(a), len(b)) and exact([a[lo]], [b[lo]]):
        lo += 1
    while lo + hi < min(len(a), len(b)) and exact([a[-hi-1]], [b[-hi-1]]):
        hi += 1
    if lo + hi >= min(len(a), len(b)):
        raise ValueError("missing-corresponding-instruction")
    return (old[:first], old[-last:]), (new[:first], new[-last:]), a[lo:len(a)-hi], b[lo:len(b)-hi]
