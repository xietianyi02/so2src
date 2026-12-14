"""Single-entry conditional backedges with register-carried values.

The loop state is constructed from dataflow. No particular iteration count,
instruction positions, source names or ordering of independent declarations
is expected. Additional incoming edges and unresolved joins stay pending.
"""

from dataclasses import replace

from iced_x86 import FlowControl, InstructionInfoFactory, Mnemonic, RegisterExt

from forensics.constraints import VOLATILE, WRITES
from synthesis.elf_types import require


def regions(instructions):
    backward = {}
    targets = [(i.ip, i.near_branch_target) for i in instructions.values() if i.flow_control in
               (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)]
    for src, dst in targets:
        if dst <= src and dst in instructions:
            backward.setdefault(dst, []).append(src)
    if len(backward) > 32:
        return {}
    regions = {}
    for head, tails in backward.items():
        if len(tails) != 1:
            continue
        tail, = tails
        if instructions[tail].flow_control != FlowControl.CONDITIONAL_BRANCH:
            continue
        if not any(head < dst <= tail and not head <= src <= tail for src, dst in targets):
            regions[head] = tail
    return regions


class Loop:
    def __init__(self, state, head, latch, instructions):
        from synthesis import elf_c
        from synthesis.elf_expressions import Value

        self.head = head
        self.latch = latch
        region = state.loop_regions.get(head)
        self.region = region[1] if region and head in state.live else None
        self.after = state.live.get(instructions[latch].next_ip, set()) if self.region else set()
        self.latch_condition = instructions[latch].mnemonic
        self.seeds = dict(state.regs)
        self.outgoing = None
        self.inputs = {}
        self.read = set()
        self.strides = set()
        self.parent = state
        self.definitions = []
        self.entered = state.fork()
        self.entered.loop = self
        self.entered.flags = None
        factory = InstructionInfoFactory()
        body = [ins for pc, ins in instructions.items()
                if (pc in self.region if self.region else head <= pc <= latch)]
        writes = {RegisterExt.full_register(u.register) for ins in body
                  for u in factory.info(ins).used_registers()
                  if u.access in WRITES and RegisterExt.is_gpr(u.register)}
        if self.region and any(ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL) for ins in body):
            writes.update(VOLATILE)
        for reg, value in state.regs.items():
            if not value:
                continue
            if self.region and reg in state.live[head]:
                self.read.add(reg)
                if state.loop:
                    state.loop.use(reg, value)
            if reg in writes and value.kind == "number":
                name = state.fresh(f"induction_{len(self.inputs)}")
                value = replace(value, text=name, constant=None, member=None, induction=(reg, 0))
            elif self.region and reg in writes and value.kind == "pointer":
                # Moving a pointer invalidates field offsets inferred at
                # entry. Express subsequent accesses through the byte view.
                value = Value(state.fresh("cursor"), 8, "pointer", spec=elf_c.POINTER)
            self.inputs[reg] = value
            self.entered.regs[reg] = value

    def nested(self, pc):
        other = self.parent.loop_regions.get(pc)
        return bool(self.region and other and other[1] < self.region)

    def use(self, reg, value):
        if self.inputs.get(reg) is value:
            require(self.outgoing is None or reg in self.read or reg in self.survivors, "late-loop-use")
            self.read.add(reg)

    def aligned(self, value, stride):
        reg, delta = value.induction
        source = self.parent.regs[reg]
        require(source.constant is not None and (source.constant + delta) % stride == 0, "unaligned-index")
        self.strides.add((reg, stride))

    def close(self, state, condition):
        require(self.outgoing is None, "multiple-loop-latches")
        self.outgoing = state
        self.condition = condition
        self.bind(self.parent)
        state.finished = True

    def contains_index(self, index, stride, size, parameter_bits):
        """Prove the entire no-wrap induction interval, including the first visit."""
        if (not self.outgoing or not index.induction or self.latch_condition != Mnemonic.JNE
                or not self.outgoing.flags or not parameter_bits):
            return False
        reg, displacement = index.induction
        seed = self.seeds[reg]
        step = self.outgoing.regs.get(reg)
        if not step or not step.induction or step.induction[0] != reg or seed.constant is None:
            return False
        left, right = self.outgoing.flags
        if right.induction:
            left, right = right, left
        start, delta, limit = seed.constant, step.induction[1], right.constant
        if (left.induction != step.induction or limit is None or delta <= 0 or limit <= start
                or (limit - start) % delta or delta % stride or (start + displacement) % stride
                or not left.width == right.width == step.width == seed.width == index.width
                or limit >= 1 << (8 * seed.width)):
            return False
        bound = min(size, 1 << (parameter_bits - 1))
        return 0 <= start + displacement <= limit - delta + displacement < bound * stride

    def bind(self, state):
        from synthesis import elf_c
        from synthesis.elf_expressions import Value, numeric, scalar

        out = require(self.outgoing, "unreachable-loop-latch")
        require((out.sp, out.frame, out.stack, out.slots) == (state.sp, state.frame, state.stack, state.slots),
                "stack-carried-loop")
        for reg, stride in self.strides:
            next_value = out.regs.get(reg)
            require(next_value and next_value.induction and next_value.induction[0] == reg
                    and next_value.induction[1] % stride == 0, "nonintegral-index-step")
        # Every carried register must have a single value of known width at
        # the latch. Parallel copies avoid changing the evaluation order.
        updates, copies, survivors = [], [], {}
        for reg, incoming in self.inputs.items():
            value = out.regs.get(reg)
            if reg not in self.read:
                if value is state.regs.get(reg):
                    survivors[reg] = value
                continue
            if incoming is state.regs.get(reg):
                require(value == incoming, "non-scalar-loop-value")
                survivors[reg] = incoming
                continue
            require(value and value.kind == incoming.kind, "loop-value-class")
            if incoming.kind == "pointer":
                require(incoming.width == value.width == 8 and self.region, "loop-pointer-width")
                typ, initial, expression = "void *", state.regs[reg].text, value.text
            else:
                if incoming.width == 8 and value.width == 4 and value.zero_upper:
                    value = replace(value, text=numeric(value, 4), width=8)
                require(value.kind == "number" and value.width >= incoming.width, "loop-value-width")
                typ = scalar(incoming.width)
                initial = numeric(state.regs[reg], incoming.width)
                expression = numeric(value, incoming.width)
            self.definitions.append(f"{typ} {incoming.text} = {initial};")
            tmp = incoming.text + "_next"
            updates.append(f"{typ} {tmp} = {expression};")
            copies.append(f"{incoming.text} = {tmp};")
            survivors[reg] = replace(incoming, induction=None, scaled=None) if self.region else incoming
        # A definition inside the loop can be live only on its exit.
        # Capture that value before updating the induction variables, and
        # give it scope outside the loop without speculating on its value.
        for reg in sorted(self.after - survivors.keys()):
            value = out.regs.get(reg)
            if not value or value.kind not in ("number", "pointer"):
                continue
            typ = scalar(value.width) if value.kind == "number" else elf_c.spelling(value.spec or elf_c.POINTER)
            name = state.fresh("loop_result")
            self.definitions.append(f"{typ} {name};")
            updates.append(f"{name} = {value.text};")
            survivors[reg] = Value(name, value.width, value.kind, spec=value.spec, zero_upper=value.zero_upper)
        test = state.fresh("again")
        out.body.extend([f"int {test} = {self.condition.text};", *updates, *copies, f"if (!{test}) break;"])
        self.survivors = survivors

    def emit(self, state):
        require(self.outgoing, "unreachable-loop-latch")
        state.body.extend(self.definitions)
        state.body.append("for (;;) {")
        state.body.extend("    " + line for line in self.entered.body)
        state.body.append("}")
        state.regs = self.survivors
        state.memory_version = max(self.outgoing.memory_version, state.memory_version)
        state.last_assignment = None
        state.flags = state.comparison = None
