"""Bounded x86-64 alignment for choosing repairs. Never used as proof of equality."""

from collections import Counter
from difflib import SequenceMatcher
from itertools import zip_longest

from iced_x86 import FlowControl, InstructionInfoFactory, Mnemonic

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


def compare(left, right, resolve_left, resolve_right):
    if not left or not right or max(len(left), len(right)) > 4096:
        return None
    a, b = list(left.values()), list(right.values())
    ab, ae = _blocks(a)
    bb, be = _blocks(b)
    pairs = _pair(ab, bb)
    edges = sum((pairs.get(i), kind, pairs.get(j)) in be for i, kind, j in ae)
    calls = [[resolve(r) for r in rows if r.insn.mnemonic == Mnemonic.CALL]
             for rows, resolve in ((a, resolve_left), (b, resolve_right))]
    first = next((dict(index=i, original=x, candidate=y)
                  for i, (x, y) in enumerate(zip_longest(*calls), 1) if x != y), None)
    differences = Counter(calls[0])
    differences.subtract(calls[1])
    sequence = SequenceMatcher(None, _shape(a), _shape(b), autojunk=max(len(a), len(b)) > 1024)
    factory = InstructionInfoFactory()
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
    known = all(t != "<unknown>" for seq in calls for t in seq)
    # Equal counts alone cannot justify a local transformation.
    local = (known and first is None and not edge_gap and len(pairs) == len(ab) == len(bb)
             and gap <= max(2, (len(a)+len(b)) // 20))
    # A tiny leaf with one conditional and two returns can swap its arms
    # under a likelihood hint, losing the ordinal block pairing entirely.
    if not any(calls) and max(len(a), len(b)) <= 24 and gap <= 10 and all(
        [block[-1].insn.flow_control for block in blocks] == [_COND, FlowControl.RETURN, FlowControl.RETURN]
        for blocks in (ab, bb)
    ):
        local = True
    return dict(originalBlocks=len(ab), candidateBlocks=len(bb), pairedBlocks=len(pairs),
                originalEdges=len(ae), candidateEdges=len(be), pairedEdges=edges,
                originalCalls=len(calls[0]), candidateCalls=len(calls[1]), firstCallDifference=first,
                callCountDifferences={k: n for k, n in differences.items() if n},
                unknownCalls=not known, alignedMnemonics=aligned, alignedEncodings=aligned_encodings,
                registerChanges=register_changes, sequenceEdits=changes,
                structuralGap=edge_gap + gap + sum(abs(v) for v in differences.values()) + int(first is not None),
                localCandidate=local)
