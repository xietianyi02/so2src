"""Recognize bounded memory fills from the decoded address and value flow."""
from iced_x86 import (Decoder, FlowControl, InstructionInfoFactory, MemorySizeExt,
                      Mnemonic as M, OpKind, Register as R, RegisterExt)

from forensics.constraints import VOLATILE, WRITES
from init_evidence import IMMEDIATES
from synthesis.elf_types import canonical


def address_results(data, units, keys):
    """Infer missing pointer returns from dereferences across the CU.

    If one endpoint of a byte distance is independently used as an
    address, the other can take the same pointer type. Track only whole
    register copies in one basic block, killing all call-clobbered values.
    No signature with a known return type can be reclassified this way.
    """
    info = InstructionInfoFactory()
    known, distances = set(), set()
    for key in keys:
        sites = {int(s["pc"], 16): s["target"] for s in
                 units.get(key, {}).get("callEvidence", {}).get("calls", ())
                 if s.get("encoding") in ("got", "plt") and s["target"] not in data.types.imports}
        node = data.types.nodes["func:" + key]
        if not sites or not 0 < node["size"] <= 65536:
            continue
        section, start = data.image.locate(node["address"])
        if section is None:
            continue
        raw = data.image.data(section)[start:start+node["size"]]
        code = list(Decoder(64, raw, ip=node["address"]))
        if any(i.is_invalid or i.flow_control == FlowControl.INDIRECT_BRANCH for i in code):
            continue
        entries = {i.near_branch_target for i in code if i.flow_control in (
            FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)}
        live = {}
        for ins in code:
            if ins.ip in entries:
                live.clear()
            ops = info.info(ins)
            if ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
                for r in VOLATILE:
                    live.pop(r, None)
                if ins.ip in sites:
                    live[R.RAX] = sites[ins.ip]
                continue
            if ins.flow_control != FlowControl.NEXT:
                live.clear()
                continue
            if not ins.segment_prefix and ins.mnemonic != M.LEA:
                known.update(live[m.base] for m in ops.used_memory() if m.base in live)
            source, dest = ins.op1_register, ins.op0_register
            origin = live.get(source)
            if (origin and ins.mnemonic == M.SUB and dest in live and live[dest] != origin):
                distances.add((live[dest], origin))
            for r in ops.used_registers():
                if r.access in WRITES:
                    live.pop(RegisterExt.full_register(r.register), None)
            if origin and ins.mnemonic == M.MOV and RegisterExt.is_gpr64(dest):
                live[dest] = origin
    result = set(known)
    for left, right in distances:
        if {left, right}.isdisjoint(known):
            continue
        a, b = data.types.import_abi(left), data.types.import_abi(right)
        if (a and b and a["name"] and b["name"] and a["name"][:-1] == b["name"][:-1]
                and not a["result"] and not b["result"]):
            result.update((left, right))
    return result


def pointer_use(state, pc):
    """A use as a memory base, while still live, constrains a SysV return.

    A displacement, arithmetic operation or comparison alone does not.
    Don't follow register reuse, calls, address-size overrides or merges.
    """
    factory = InstructionInfoFactory()
    live = {R.RAX}
    while live and (ins := state.instructions.get(pc)) and pc not in state.joins:
        if ins.flow_control != FlowControl.NEXT:
            break
        if ins.memory_base in live and ins.segment_prefix == R.NONE and ins.mnemonic != M.LEA:
            if any(m.base in live for m in factory.info(ins).used_memory()):
                return True
        copy = (ins.mnemonic == M.MOV and ins.op0_kind == ins.op1_kind == OpKind.REGISTER
                and ins.op1_register in live and RegisterExt.size(ins.op0_register) == 8
                and RegisterExt.is_gpr(ins.op0_register))
        for used in factory.info(ins).used_registers():
            if used.access in WRITES:
                live.discard(RegisterExt.full_register(used.register))
        if copy:
            live.add(ins.op0_register)
        pc = ins.next_ip
    return False


def clear_register(ins):
    if (ins.mnemonic in (M.XORPS, M.XORPD, M.PXOR) and ins.op0_kind == ins.op1_kind == OpKind.REGISTER
            and ins.op0_register == ins.op1_register and RegisterExt.is_xmm(ins.op0_register)):
        return ins.op0_register


def _zero_store(state, ins):
    if (ins.op0_kind != OpKind.MEMORY or ins.memory_index != R.NONE or ins.has_lock_prefix
            or ins.segment_prefix != R.NONE or ins.memory_base == R.NONE):
        return False
    if ins.mnemonic in (M.MOVAPS, M.MOVUPS, M.MOVDQA, M.MOVDQU, M.MOVAPD, M.MOVUPD):
        return ins.op1_kind == OpKind.REGISTER and ins.op1_register in state.zero_vectors
    if ins.mnemonic == M.MOV:
        if ins.op1_kind in IMMEDIATES:
            return ins.immediate(1) == 0
        if ins.op1_kind == OpKind.REGISTER:
            operand = state.regs.get(RegisterExt.full_register(ins.op1_register))
            return operand and operand.constant == 0
    return False


def fill(state, pc):
    """Merge a disjoint contiguous cover through an untyped byte pointer.

    Do not replace typed fields, vptrs or storage of unknown extent in a
    named record. Volatile and segmented stores require different semantics.
    """
    first = state.instructions[pc]
    if not _zero_store(state, first):
        return
    base = state.regs.get(first.memory_base)
    if not base or base.kind != "pointer" or not base.spec:
        return
    spec = base.spec
    if canonical(spec) != ["pointer_type"] or spec.get("size") not in (None, 1):
        return
    record = state.fn.types.nodes.get(spec.get("record"))
    if not spec.get("size") and spec.get("typeRef") and not record:
        return
    start = first.memory_displacement
    lo = hi = start
    limit = pc
    vector = False
    while (ins := state.instructions.get(limit)) and (limit == pc or limit not in state.joins):
        if not _zero_store(state, ins) or ins.memory_base != first.memory_base:
            break
        off, size = ins.memory_displacement, MemorySizeExt.size(ins.memory_size)
        if off > 0x7fffffff or not size or off not in (hi, lo - size):
            break
        vector |= size > 8
        lo, hi = min(lo, off), max(hi, off + size)
        limit = ins.next_ip
    if not vector:
        return
    if record:
        if (lo or record["layout"] != "dwarf-exact" or record["size"] != hi
                or record["bases"] or record["specialMembers"] or record["virtualMethods"]):
            return
    dest = f"((unsigned char *)({base.text}) + {lo})" if lo else base.text
    state.body.append(f"__builtin_memset({dest}, 0, {hi - lo});")
    state.last_assignment = None
    state.memory_version += 1
    return limit
