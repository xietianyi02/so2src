"""Definite stack and data origins at SysV call sites.

Offsets are relative to RSP on function entry. The payload of a copied
data object is represented by its origins, so relocation identity survives
partial and vector copies. An absent byte is unknown, never a zero.
"""
from collections import deque
from dataclasses import dataclass

from iced_x86 import (FlowControl as F, InstructionInfoFactory, MemorySizeExt,
                      Mnemonic as M, OpKind, Register as R, RegisterExt)

from forensics.constraints import WRITES
from init_evidence import IMMEDIATES


def displacement(ins):
    value = ins.memory_displacement
    return value - (1 << 64) if value >> 63 else value


def frames(instructions, entry):
    factory = InstructionInfoFactory()
    states = {entry: {R.RSP: 0}}
    todo = deque([entry])
    while todo:
        pc = todo.popleft()
        ins = instructions[pc]
        before = states[pc]
        after = before.copy()
        flow = ins.flow_control
        if flow not in (F.CALL, F.INDIRECT_CALL):
            for use in factory.info(ins).used_registers():
                if use.access in WRITES:
                    after.pop(RegisterExt.full_register(use.register), None)
            if ins.mnemonic in (M.PUSH, M.POP) and R.RSP in before and ins.op0_register != R.RSP:
                after[R.RSP] = before[R.RSP] + ins.stack_pointer_increment
            if ins.op0_kind == OpKind.REGISTER and ins.op0_register in (R.RSP, R.RBP):
                reg = ins.op0_register
                if ins.mnemonic == M.MOV and ins.op1_register in before:
                    after[reg] = before[ins.op1_register]
                elif (ins.mnemonic == M.LEA and ins.memory_base in before
                      and not ins.memory_index and not ins.segment_prefix):
                    after[reg] = before[ins.memory_base] + displacement(ins)
                elif (ins.mnemonic in (M.SUB, M.ADD) and reg in before and ins.op1_kind in IMMEDIATES):
                    delta = ins.immediate(1)
                    delta = delta - (1 << 64) if delta >> 63 else delta
                    after[reg] = before[reg] + (delta if ins.mnemonic == M.ADD else -delta)
        targets = []
        if flow in (F.CONDITIONAL_BRANCH, F.UNCONDITIONAL_BRANCH):
            targets.append(ins.near_branch_target)
        if flow in (F.NEXT, F.CONDITIONAL_BRANCH, F.CALL, F.INDIRECT_CALL):
            targets.append(ins.next_ip)
        for target in targets:
            if target not in instructions:
                continue
            old = states.get(target)
            meet = after if old is None else {k: v for k, v in old.items() if after.get(k) == v}
            if old != meet:
                states[target] = meet
                todo.append(target)
    return states


@dataclass(frozen=True)
class Data:
    va: int


@dataclass(frozen=True)
class Address:
    stack: bool
    offset: int


MOVES = {M.MOV, M.MOVAPS, M.MOVAPD, M.MOVUPS, M.MOVUPD, M.MOVDQU, M.MOVDQA}


class Copies:
    """Track straight-line argument staging between original effect boundaries."""

    def __init__(self, frame):
        self.frame = frame
        self.memory = {}
        self.regs = {}
        self.writes = set()
        self.consumed = set()
        self.alignments = {}

    def location(self, ins):
        if ins.memory_index or ins.segment_prefix:
            return
        if ins.is_ip_rel_memory_operand:
            return Address(False, ins.ip_rel_memory_address)
        if ins.memory_base in self.frame:
            return Address(True, self.frame[ins.memory_base] + displacement(ins))

    def read(self, offset, length):
        self.consumed.update(range(offset, offset+length))
        return tuple(self.memory.get(k) for k in range(offset, offset+length))

    def apply(self, ins):
        if ins.flow_control != F.NEXT or ins.has_lock_prefix:
            return False
        if ins.mnemonic == M.NOP:
            return True
        if ins.mnemonic not in MOVES | {M.LEA}:
            return False
        register = ins.op0_kind == OpKind.REGISTER
        dst = ins.op0_register if register else None
        if register and (dst in (R.AH, R.BH, R.CH, R.DH)
                         or RegisterExt.full_register(dst) in (R.RSP, R.RBP)):
            return False
        width = RegisterExt.size(dst) if register else MemorySizeExt.size(ins.memory_size)
        if width not in (1, 2, 4, 8, 16):
            return False
        if ins.mnemonic == M.LEA:
            value = self.location(ins)
            if not register or width != 8 or not value:
                return False
        elif ins.op1_kind == OpKind.MEMORY:
            address = self.location(ins)
            if not address or MemorySizeExt.size(ins.memory_size) != width:
                return False
            if address.stack:
                value = self.read(address.offset, width)
            else:
                value = tuple(Data(address.offset + i) for i in range(width))
        elif ins.op1_kind == OpKind.REGISTER:
            src = ins.op1_register
            value = self.regs.get(RegisterExt.full_register(src))
            if value is None or src in (R.AH, R.BH, R.CH, R.DH):
                return False
            if isinstance(value, Address):
                if width != 8:
                    return False
            elif len(value) < width:
                return False
            else:
                value = value[:width]
        elif ins.op1_kind in IMMEDIATES:
            value = tuple((ins.immediate(1) >> (8*i)) & 255 for i in range(width))
        else:
            return False
        if register:
            if width == 4:
                value += (0,) * 4
            self.regs[RegisterExt.full_register(dst)] = value
            return True
        address = self.location(ins)
        if (not address or not address.stack or isinstance(value, Address)
                or not self.frame[R.RSP] <= address.offset <= -width):
            return False
        for i, byte in enumerate(value, address.offset):
            if i in self.memory:
                return False
            self.memory[i] = byte
        if ins.mnemonic in (M.MOVAPS, M.MOVAPD, M.MOVDQA):
            # SysV starts the callee one return address below a 16-byte
            # boundary. Preserve alignment only for a proven aligned store.
            if width <= 16 and (address.offset + 8) % width == 0:
                self.alignments[address.offset] = width
        self.writes.add(ins.ip)
        return True
