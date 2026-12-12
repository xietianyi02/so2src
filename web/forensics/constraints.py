"""Conservative x86-64 SysV pointer constraints. Hypotheses never become verifier inputs."""

from collections import defaultdict, deque

from iced_x86 import (
    Decoder,
    FlowControl,
    InstructionInfoFactory,
    MemorySizeExt,
    Mnemonic,
    OpAccess,
    OpKind,
    Register,
    RegisterExt,
)

ARGS = (Register.RDI, Register.RSI, Register.RDX, Register.RCX, Register.R8, Register.R9)
VOLATILE = (*ARGS, Register.RAX, Register.R10, Register.R11)
WRITES = {OpAccess.WRITE, OpAccess.COND_WRITE, OpAccess.READ_WRITE, OpAccess.READ_COND_WRITE}
INDIRECT = {FlowControl.INDIRECT_CALL, FlowControl.INDIRECT_BRANCH}
MAX_INSNS = 4096
MAX_OFFSET = 65536


def _signed(value):
    return value - (1 << 64) if value >> 63 else value


def _address(i, state):
    if (
        i.memory_index
        or i.segment_prefix
        or i.memory_base not in state
        or not RegisterExt.is_gpr64(i.memory_base)
    ):
        return None
    arg, path, off = state[i.memory_base]
    return arg, path, off + _signed(i.memory_displacement)


def _transfer(i, state, factory):
    """A register denotes arg + offset, or a short chain of pointer loads."""
    result = state.copy()
    for reg in factory.info(i).used_registers():
        if reg.access in WRITES:
            result.pop(RegisterExt.full_register(reg.register), None)
    if i.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
        for reg in VOLATILE:
            result.pop(reg, None)
    if i.op_count != 2 or i.op0_kind != OpKind.REGISTER or not RegisterExt.is_gpr64(i.op0_register):
        return result
    dst = i.op0_register
    if i.mnemonic == Mnemonic.MOV and i.op1_kind == OpKind.REGISTER and i.op1_register in state:
        result[dst] = state[i.op1_register]
    elif i.op1_kind == OpKind.MEMORY and (ptr := _address(i, state)):
        arg, path, off = ptr
        if i.mnemonic == Mnemonic.LEA:
            result[dst] = ptr
        elif i.mnemonic == Mnemonic.MOV and len(path) < 2 and 0 <= off < MAX_OFFSET:
            result[dst] = (arg, (*path, off), 0)
    elif (
        dst in state
        and i.mnemonic in (Mnemonic.ADD, Mnemonic.SUB)
        and i.op1_kind in (OpKind.IMMEDIATE8TO64, OpKind.IMMEDIATE32TO64)
    ):
        arg, path, off = state[dst]
        result[dst] = (arg, path, off + (1 if i.mnemonic == Mnemonic.ADD else -1) * _signed(i.immediate(1)))
    return result


def _states(insns, start, factory):
    # Meet at CFG joins by retaining only facts that agree on all incoming edges.
    states = {start: {r: (n, (), 0) for n, r in enumerate(ARGS)}}
    todo = deque([start])
    while todo:
        pc = todo.popleft()
        ins = insns[pc]
        out = _transfer(ins, states[pc], factory)
        targets = []
        if ins.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH):
            targets.append(ins.near_branch_target)
        if ins.flow_control in (
            FlowControl.NEXT,
            FlowControl.CONDITIONAL_BRANCH,
            FlowControl.CALL,
            FlowControl.INDIRECT_CALL,
        ):
            targets.append(ins.next_ip)
        for nxt in targets:
            if nxt not in insns:
                continue
            before = states.get(nxt)
            after = out if before is None else {k: v for k, v in before.items() if out.get(k) == v}
            if before != after:
                states[nxt] = after
                todo.append(nxt)
    return states


def _layout(base, arg, fields):
    """Overlapping accesses give a byte interval, never two incompatible C members."""
    merged = []
    for (off, width), uses in sorted(fields.items()):
        if merged and off < merged[-1]["end"]:
            row = merged[-1]
            row["end"] = max(row["end"], off + width)
            row["ambiguous"] = True
        else:
            row = dict(offset=off, end=off + width, uses=[], ambiguous=False)
            merged.append(row)
        row["uses"].extend(uses)
    lines = [f"struct __attribute__((packed)) so2src_{base:x}_arg{arg} {{"]
    end = 0
    for row in merged:
        off = row["offset"]
        if off > end:
            lines.append(f"    unsigned char gap_{end:x}[{off - end}];")
        end = row["end"]
        width = end - off
        typ = {1: "char", 2: "short", 4: "int", 8: "long long"}.get(width)
        if typ and not row["ambiguous"]:
            lines.append(f"    unsigned {typ} field_{off:x};")
        else:
            lines.append(f"    unsigned char bytes_{off:x}[{width}];")
    return dict(
        argument=arg,
        register=("rdi", "rsi", "rdx", "rcx", "r8", "r9")[arg],
        minBytes=end,
        fields=merged,
        skeleton="\n".join(lines + ["};"]),
    )


def analyze(raw, base, *, max_insns=MAX_INSNS):
    insns = {}
    for i in Decoder(64, raw, ip=base):
        if len(insns) >= max_insns or i.is_invalid:
            break
        insns[i.ip] = i
    partial = not insns or insns[next(reversed(insns))].next_ip != base + len(raw)
    fields = defaultdict(lambda: defaultdict(list))
    slots, indirect = [], []
    factory = InstructionInfoFactory()
    for pc, state in _states(insns, base, factory).items() if insns else ():
        ins = insns[pc]
        ptr = (
            _address(ins, state)
            if any(ins.op_kind(n) == OpKind.MEMORY for n in range(ins.op_count))
            else None
        )
        if ptr and ins.mnemonic != Mnemonic.LEA:
            arg, path, off = ptr
            width = MemorySizeExt.size(ins.memory_size)
            if not path and width and 0 <= off <= MAX_OFFSET - width:
                mem = next(iter(factory.info(ins).used_memory()), None)
                if mem:
                    fields[arg][off, width].append(
                        dict(pc=hex(pc), width=width, offset=off, writes=mem.access in WRITES)
                    )
        if ins.flow_control in INDIRECT:
            indirect.append(hex(pc))
            # Either call [vptr + n] or load a slot and call the loaded register.
            if ins.op0_kind == OpKind.REGISTER:
                loc = state.get(ins.op0_register)
                ptr = (loc[0], loc[1][:-1], loc[1][-1]) if loc and loc[1] and not loc[2] else None
            if ptr:
                arg, path, off = ptr
                if len(path) == 1 and 0 <= off < MAX_OFFSET and off % 8 == 0:
                    slots.append(dict(pc=hex(pc), argument=arg, pointerOffset=path[0], slot=off // 8))
    return dict(
        layouts=[_layout(base, k, v) for k, v in sorted(fields.items())],
        possibleVtableSlots=slots,
        indirect=indirect,
        truncated=partial,
    ), insns
