"""Addressable C locals and compiler-owned frame operations on x86-64.

Use the original CFG's frame coordinates. Never copy a guard, emit a
platform register access, or manually synthesize the failure routine. The
target toolchain must supply the observed protection in the rebuilt body.
"""
from math import gcd

from iced_x86 import FlowControl as F, MemorySizeExt, Mnemonic as M, OpKind as K, Register as R, RegisterExt

from forensics.stack_values import displacement, frames
from synthesis.elf_types import require


def tls_word(ins):
    return (ins.segment_prefix == R.FS and not ins.memory_base and not ins.memory_index
            and MemorySizeExt.size(ins.memory_size) == 8)


def coordinate(ins, frame):
    if not ins.memory_index and ins.memory_base in frame and not ins.segment_prefix:
        return frame[ins.memory_base] + displacement(ins)


class Frame:
    def __init__(self, state, code, entry):
        self.controls, self.branches = {}, {}
        self.buffers, self.addresses = {}, {}
        self.saved = None
        self.loads = set()
        exits = {pc for pc, site in state.sites.items() if site.get("target") == "__stack_chk_fail"
                 and site.get("encoding") in ("got", "plt") and pc in code
                 and code[pc].flow_control in (F.CALL, F.INDIRECT_CALL)}
        if not exits or "__stack_chk_fail" in state.data.defined:
            return
        offsets = set()
        for pc, ins in code.items():
            if not tls_word(ins):
                continue
            if ins.mnemonic == M.MOV and ins.op0_kind == K.REGISTER and RegisterExt.is_gpr64(ins.op0_register):
                self.loads.add(pc)
            elif ins.mnemonic in (M.SUB, M.XOR, M.CMP) and ins.op0_kind == K.REGISTER:
                jump = code.get(ins.next_ip)
                if not jump or jump.mnemonic not in (M.JNE, M.JE):
                    continue
                normal, fail = jump.next_ip, jump.near_branch_target
                if jump.mnemonic == M.JE:
                    normal, fail = fail, normal
                if fail not in exits or normal not in code:
                    continue
                self.controls[pc] = jump.ip, fail
                self.branches[jump.ip] = normal
            else:
                continue
            offsets.add(ins.memory_displacement)
        require(self.loads and self.controls and len(offsets) == 1 and
                exits == {fail for _, fail in self.controls.values()}, "ambiguous-frame-guard")
        self.offset, = offsets
        points = frames(code, entry)
        # Trace a guard load to its frame spill. Ignore unrelated
        # instructions, but never cross a clobber or a split in control.
        from iced_x86 import InstructionInfoFactory
        from forensics.constraints import WRITES
        factory = InstructionInfoFactory()
        saves = set()
        for pc in self.loads:
            reg, cursor = code[pc].op0_register, code[pc].next_ip
            while cursor in points:
                ins = code[cursor]
                if ins.flow_control != F.NEXT:
                    break
                if ins.mnemonic == M.MOV and ins.op0_kind == K.MEMORY and ins.op1_register == reg:
                    saves.add(coordinate(ins, points[cursor]))
                    break
                if any(u.access in WRITES and RegisterExt.full_register(u.register) == reg
                       for u in factory.info(ins).used_registers()):
                    break
                cursor = ins.next_ip
        require(len(saves) == 1 and None not in saves, "unresolved-frame-guard")
        self.saved, = saves
        require(self.saved <= -8, "nonlocal-frame-guard")
        addresses, limits = {}, {self.saved}
        for pc, frame in points.items():
            ins = code[pc]
            if ins.mnemonic == M.PUSH and R.RSP in frame:
                limits.add(frame[R.RSP] + ins.stack_pointer_increment)
            if (ins.op0_kind != K.REGISTER or not RegisterExt.is_gpr64(ins.op0_register)
                    or ins.op0_register in (R.RBP, R.RSP)):
                continue
            if ins.mnemonic == M.LEA:
                start = coordinate(ins, frame)
            elif ins.mnemonic == M.MOV and ins.op1_kind == K.REGISTER:
                start = frame.get(ins.op1_register)
            else:
                continue
            if start is not None and frame.get(R.RSP, 0) <= start < self.saved:
                addresses[pc] = start
        if not addresses:
            return
        # A single addressable byte range preserves internal overlap and
        # distances. Its extent ends at the next saved register or guard.
        lo = min(addresses.values())
        hi = min(stop for stop in limits if stop > lo)
        require(0 < hi - lo <= 65536 and all(lo <= x < hi for x in addresses.values()),
                "disjoint-frame-storage")
        self.addresses = addresses
        self.buffers[lo] = (hi, state.fresh("frame"))

    def declarations(self):
        declarations = []
        for lo, (hi, name) in self.buffers.items():
            alignment = gcd(16, lo+8)
            prefix = f"__attribute__((aligned({alignment}))) " if alignment > 1 else ""
            declarations.append(f"{prefix}unsigned char {name}[{hi-lo}];")
        return declarations

    def view(self, offset, width, address=False):
        from synthesis import elf_c
        from synthesis.elf_expressions import Value

        if offset is None:
            return
        for start, (end, name) in self.buffers.items():
            if start <= offset < end:
                require(address or width in (1, 2, 4, 8) and offset+width <= end, "cross-frame-access")
                pointer = f"({name} + {offset-start})"
                if address:
                    return Value(pointer, 8, "pointer", spec=elf_c.POINTER)
                return Value(pointer, width, "byte-span", spec=elf_c.integer(width))
            require(address or offset + width <= start or offset >= end, "overlapping-frame-slot")

    def step(self, state, ins):
        from synthesis.elf_expressions import Value

        if ins.ip in self.loads:
            state.put(ins.op0_register, Value("", 8, "frame-guard"))
            return True
        if ins.ip in self.addresses:
            start = self.addresses[ins.ip]
            require(state.sp <= start, "expired-frame-address")
            state.put(ins.op0_register, self.view(start, 8, True))
            return True
        return False

    def normal(self, state, ins, used):
        from synthesis.elf_expressions import literal

        value = state.get(ins.op0_register)
        require(value.kind == "frame-guard" and value.width == 8 and value.spec == dict(saved=self.saved)
                and self.buffers, "missing-addressable-guarded-object")
        jump, failure = self.controls[ins.ip]
        used.update((jump, failure))
        if ins.mnemonic in (M.XOR, M.SUB):
            state.put(ins.op0_register, literal(0, 8))
        state.flags = state.flag_conditions = state.comparison = None
        return self.branches[jump]
