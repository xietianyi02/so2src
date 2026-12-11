"""Diagnose linked x86-64 function bodies at offsets relative to their own entries."""

from dataclasses import dataclass

from iced_x86 import Decoder, FlowControl, Instruction, Mnemonic, OpKind, Register


NEAR_BRANCH = (OpKind.NEAR_BRANCH16, OpKind.NEAR_BRANCH32, OpKind.NEAR_BRANCH64)


@dataclass(slots=True)
class Row:
    insn: Instruction
    raw: bytes
    field: tuple[int, int] | None
    target: int | None
    block: int

    def same_reference_form(self, other):
        if self.field is None or self.field != other.field or self.insn.code != other.insn.code:
            return False
        start, width = self.field
        end = start + width
        return width > 0 and self.raw[:start] == other.raw[:start] and self.raw[end:] == other.raw[end:]


def decode(raw, base):
    decoder = Decoder(64, raw, ip=base)
    rows = {}
    leaders = {base}
    for insn in decoder:
        if insn.is_invalid:
            return None
        offset = insn.ip - base
        field = target = None
        if insn.op0_kind in NEAR_BRANCH:
            parts = decoder.get_constant_offsets(insn)
            field = (parts.immediate_offset, parts.immediate_size)
            target = insn.near_branch_target
            leaders.add(target)
        elif insn.is_ip_rel_memory_operand:
            parts = decoder.get_constant_offsets(insn)
            field = (parts.displacement_offset, parts.displacement_size)
            target = insn.ip_rel_memory_address
        if insn.flow_control != FlowControl.NEXT:
            leaders.add(insn.next_ip)
        rows[offset] = Row(insn, raw[offset:offset + insn.len], field, target, base)

    block = base
    for row in rows.values():
        if row.insn.ip in leaders:
            block = row.insn.ip
        row.block = block
    return rows


def describe(row, base, size, rows):
    if row is None:
        return None
    info = dict(
        address=hex(row.insn.ip), block=hex(row.block),
        encoding=row.raw.hex(" "), instruction=str(row.insn),
        blockOffset=hex(row.block-base), blockStart=row.block == row.insn.ip,
    )
    if row.insn.stack_pointer_increment:
        info["stackDelta"] = row.insn.stack_pointer_increment
    ins = row.insn
    if ins.op0_kind == OpKind.REGISTER and ins.op0_register == Register.RSP:
        if ins.mnemonic in (Mnemonic.SUB, Mnemonic.ADD) and ins.op1_kind in (
            OpKind.IMMEDIATE8TO64, OpKind.IMMEDIATE32TO64
        ):
            value = int(ins.immediate(1))
            if value >= 1 << 63:
                value -= 1 << 64
            info["stackDelta"] = -value if ins.mnemonic == Mnemonic.SUB else value
        elif ins.mnemonic in (Mnemonic.MOV, Mnemonic.LEA, Mnemonic.AND):
            info["stackAssignment"] = str(ins)
    if row.insn.flow_control in (FlowControl.INDIRECT_BRANCH, FlowControl.UNCONDITIONAL_BRANCH):
        if row.target is None or not base <= row.target < base + size:
            info["exit"] = "outgoing-jump"
            info["tailCallCandidate"] = True
    if row.target is not None:
        info["target"] = hex(row.target)
        if base <= row.target < base + size:
            info["targetOffset"] = hex(row.target - base)
            successor = rows.get(row.target - base)
            if row.insn.op0_kind in NEAR_BRANCH and successor:
                info["targetInstruction"] = str(successor.insn)
    if row.insn.flow_control == FlowControl.CONDITIONAL_BRANCH:
        info["fallthrough"] = hex(row.insn.next_ip)
        successor = rows.get(row.insn.next_ip - base)
        if successor:
            info["fallthroughInstruction"] = str(successor.insn)
    return info


def difference(left, right, old_base, new_base, old_size, new_size):
    if left is None or right is None:
        return "instruction-boundary"
    old, new = left.insn, right.insn
    if (
        old.flow_control == new.flow_control == FlowControl.CONDITIONAL_BRANCH
        and old.mnemonic != new.mnemonic
    ):
        return "branch-condition"
    if not left.same_reference_form(right):
        return None if left.raw == right.raw else "instruction-encoding"

    local = old_base <= left.target < old_base + old_size
    new_local = new_base <= right.target < new_base + new_size
    if local and new_local:
        if left.target - old_base != right.target - new_base:
            return "local-branch-target" if old.op0_kind in NEAR_BRANCH else "reference-target"
    elif local != new_local or left.target != right.target:
        return "reference-target"
    return None if left.raw == right.raw else "pc-displacement"


def diagnose(old, old_base, new, new_base):
    """The moved verdict describes byte identity. Target comparisons describe virtual addresses."""
    if old is None or new is None:
        return dict(classification="unpaired")
    delta = new_base - old_base
    result = dict(addressDelta=delta)
    if old == new and not delta:
        total = 0
        for insn in Decoder(64, old, ip=old_base):
            if insn.is_invalid:
                return dict(result, classification="undecoded")
            total += 1
        return dict(
            result, classification="same-address",
            matchedAtOffset=total, originalInstructions=total,
        )
    left, right = decode(old, old_base), decode(new, new_base)
    if left is None or right is None:
        return dict(result, classification="undecoded")

    counts = {}
    evidence = []
    assembly = []
    matched = 0
    for offset in sorted(left.keys() | right.keys()):
        a, b = left.get(offset), right.get(offset)
        if a and b and a.raw == b.raw:
            matched += 1
        kind = difference(a, b, old_base, new_base, len(old), len(new))
        line = dict(kind=kind or "same", offset=hex(offset),
                    original=describe(a, old_base, len(old), left),
                    candidate=describe(b, new_base, len(new), right))
        assembly.append(line)
        if kind is None:
            continue
        evidence.append(line)
        counts[kind] = counts.get(kind, 0) + 1
    if not counts:
        status = "moved"
    elif counts.keys() <= {"pc-displacement", "reference-target"} and len(old) == len(new):
        status = "reference-unresolved" if "reference-target" in counts else "pc-relative-only"
    else:
        status = "body-difference"
    result.update(classification=status, matchedAtOffset=matched, originalInstructions=len(left))
    if counts:
        result.update(differences=counts, evidence=evidence, assembly=assembly,
                      byteLengthDelta=len(new)-len(old))
    return result
