"""Definite bindings at original x86-64 SysV call sites.

A scalar constant, GOT value or address of a stack slot may travel through several
callee-saved registers. Retain only values agreed on by every incoming
edge. No guessed register contents are exposed to the source generator.
"""
from collections import deque

from iced_x86 import FlowControl as F, InstructionInfoFactory, Mnemonic as M, OpKind, Register as R, RegisterExt

from forensics.constraints import VOLATILE, WRITES


def _import(ins, relocations):
    if ins.is_ip_rel_memory_operand and not ins.segment_prefix:
        ref = relocations.get(ins.ip_rel_memory_address)
        if ref and ref.kind == 6 and ref.name and not ref.addend:
            return ref.name


def _update(ins, before, relocations, info):
    state = dict(before)
    changed = {RegisterExt.full_register(use.register) for use in info.info(ins).used_registers()
               if use.access in WRITES and RegisterExt.is_gpr(use.register)}
    call = ins.flow_control in (F.CALL, F.INDIRECT_CALL)
    if call:
        changed.update(VOLATILE)
        changed.discard(R.RSP)  # The return restores the caller's stack pointer.
    for reg, item in before.items():
        if reg in changed or item[0] == "stack" and item[1] in changed:
            state.pop(reg, None)
    dest = ins.op0_register
    if (ins.mnemonic == M.MOV and ins.op0_kind == OpKind.REGISTER
            and (RegisterExt.is_gpr32(dest) or RegisterExt.is_gpr64(dest))
            and ins.op1_kind in (OpKind.IMMEDIATE32, OpKind.IMMEDIATE32TO64, OpKind.IMMEDIATE64)):
        # A 32-bit GPR destination also defines its upper half.
        state[RegisterExt.full_register(dest)] = ("integer", ins.immediate(1) % (1 << (8 * RegisterExt.size(dest))))
        return state
    if not RegisterExt.is_gpr64(dest):
        return state
    if ins.mnemonic == M.MOV:
        if symbol := _import(ins, relocations):
            state[dest] = ("import", symbol)
        elif ins.op1_kind == OpKind.REGISTER and ins.op1_register in before:
            item = before[ins.op1_register]
            if item[0] != "stack" or item[1] not in changed:
                state[dest] = item
    if (ins.mnemonic == M.LEA and ins.memory_base in (R.RBP, R.RSP) and not ins.memory_index
            and ins.memory_base != dest and not ins.segment_prefix):
        state[dest] = ("stack", ins.memory_base, ins.memory_displacement)
    return state


def call_bindings(instructions, entry, relocations, *, constants=None):
    """Return call bindings and optionally the integer values at entry to each instruction."""
    info = InstructionInfoFactory()
    queue, visited = deque([entry]), {entry: {}}
    while queue:
        pc = queue.popleft()
        ins = instructions.get(pc)
        if not ins:
            continue
        state = _update(ins, visited[pc], relocations, info)
        flow = ins.flow_control
        targets = []
        if flow in (F.NEXT, F.CALL, F.INDIRECT_CALL, F.CONDITIONAL_BRANCH):
            targets.append(ins.next_ip)
        if flow in (F.CONDITIONAL_BRANCH, F.UNCONDITIONAL_BRANCH):
            targets.append(ins.near_branch_target)
        for target in targets:
            if target not in instructions:
                continue
            old = visited.get(target)
            if old is not None:
                meet = {r: v for r, v in old.items() if state.get(r) == v}
                if meet == old:
                    continue
                visited[target] = meet
            else:
                visited[target] = state
            queue.append(target)
    bindings = {}
    for pc, state in visited.items():
        if constants is not None:
            values = {r: item[1] for r, item in state.items() if item[0] == "integer"}
            if values:
                constants[pc] = values
        ins = instructions[pc]
        if ins.flow_control != F.INDIRECT_CALL:
            continue
        symbol = _import(ins, relocations)
        if ins.op0_kind == OpKind.REGISTER:
            item = state.get(ins.op0_register)
            if item and item[0] == "import":
                symbol = item[1]
        if symbol:
            receiver = state.get(R.RDI)
            bindings[pc] = symbol, receiver if receiver and receiver[0] == "stack" else None
    return bindings
