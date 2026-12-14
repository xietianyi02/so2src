"""Recover inlined member calls whose arguments come from TLS.

A compiler may merge equivalent tails of several inline instances. Follow
the actual edges up to the callee, including edges beyond the DWARF ranges.
Each weak initializer is independently optional. All feasible assignments
must produce the same call with the same expressions. The order of the
observed initializers must agree with the order of TLS uses in the call.
"""
from dataclasses import replace
from itertools import product

from iced_x86 import FlowControl as F, MemorySizeExt, Mnemonic as M, OpKind as K, Register as R, RegisterExt

from forensics.constraints import ARGS, VOLATILE
from init_evidence import IMMEDIATES
from synthesis import elf_accessors, elf_calls, elf_layout, elf_tls
from synthesis.elf_tls import Term, reg_number
from synthesis.elf_types import Unsupported, canonical, is_void, require


def candidates(state):
    if not state.fn.types.tls:
        return {}
    result = {}
    for identifier, ref in state.fn.types.instances[state.fn.node["id"]]:
        if len(ref["ranges"]) != 1:
            continue
        start, end = ref["ranges"][0]
        if not (ref.get("constantArguments") or ref.get("registerArguments")):
            continue
        if not any(i.mnemonic == M.CMP and i.is_ip_rel_memory_operand
                   for ip, i in state.instructions.items() if start <= ip < end):
            continue
        try:
            elf_tls.signature(state, identifier)
        except Unsupported:
            continue
        if start not in result or end < result[start][0]:
            result[start] = end, identifier, ref
    return result


def typed(value, uses=()):
    return Term("typed", (value, uses), value.width, value.zero_upper)


def operand(t):
    require(t.kind == "typed", "unknown-tls-operand")
    return t.value


def as_pointer(state, symbol):
    from synthesis.elf_expressions import Value
    field, spec = elf_tls.binding(state, symbol)
    require(spec.get("record") in state.fn.types.names, "unavailable-tls-object")
    ptr = dict(spec, modifiers=["pointer_type"], indirect=True)
    return Value("&" + field["field"], 8, "pointer", spec=ptr)


def bindings(state, pc, identifier, ref, params):
    """Express tracked formals in the scope of the inline declaration.

    A folded index may be restored only if a sibling instance supplies
    the same formal in a register. All instances must yield one shared body.
    """
    from synthesis.elf_expressions import Value, numeric
    registers = {r: typed(v) for r, v in state.regs.items()
                 if v and v.kind == "pointer"}
    actual, constants = {}, {}
    for a in ref.get("registerArguments", ()):
        if not any(lo <= pc < hi for lo, hi in a["ranges"]):
            continue
        pos, num = a["position"], a["register"]
        require(a["count"] == len(params) and pos in range(len(params))
                and num in range(len(elf_accessors.DWARF_GPRS)), "unbound-inline-formal")
        reg, spec = elf_accessors.DWARF_GPRS[num], params[pos]
        value = state.get(reg)
        width = state.fn.types.width(spec)
        require(value.kind == "number" and not canonical(spec) and value.spec
                and elf_accessors.same_type(value.spec, spec) and value.width == width
                and actual.setdefault(pos, value.text) == value.text, "untyped-inline-index")
        registers[reg] = typed(Value(f"input_{pos}", width, spec=spec))
    for a in ref.get("constantArguments", ()):
        pos = a.get("position")
        require(a.get("count") == len(params) and pos in range(len(params)) and pos not in actual
                and any(other == identifier and any(b["position"] == pos and b["formal"] == a["formal"]
                        for b in evidence.get("registerArguments", ()))
                        for other, evidence in state.fn.types.instances[state.fn.node["id"]]),
                "unconfirmed-constant-index")
        spec = params[pos]
        width = state.fn.types.width(spec)
        require(not canonical(spec) and 0 <= a["value"] < 1 << (8*width)
                and a["value"] not in constants, "ambiguous-inline-constant")
        param = Value(f"input_{pos}", width, spec=spec)
        constants[a["value"]] = replace(param, text=numeric(param, width), zero_upper=True)
        typ = state.fn.types.spell(spec, state.fn.props)
        actual[pos] = f'static_cast<{typ}>({a["value"]})'
    require(len(actual) == len(params), "unlocated-call-arguments")
    return registers, constants, [actual[i] for i in range(len(params))]


class CallPath(elf_tls.Path):
    def __init__(self, state, present, registers, constants):
        super().__init__(state, registers, False)
        self.present = present
        self.constants = constants.copy()
        self.receiver = None

    def load(self, ins):
        from synthesis.elf_expressions import Value, displacement
        width = MemorySizeExt.size(ins.memory_size)
        if ins.is_ip_rel_memory_operand:
            return super().load(ins)
        if ins.segment_prefix == R.FS:
            if not ins.memory_base and not ins.memory_index and not ins.memory_displacement and width == 8:
                return Term("thread", None, width)
            symbol, index, off, width = self.address(ins)
            require(not index, "indexed-segment-read")
            field, spec = elf_tls.binding(self.state, symbol)
            if spec.get("encoding") == 7 and not off and spec["size"] == width:
                return typed(Value(field["field"], width, spec=spec), (symbol,))
            base = as_pointer(self.state, symbol)
            item = self.state.data.access(self.state.fn, base, off, width, None, 1, False)
            require(item.kind == "number" and item.spec.get("encoding") == 7, "noninteger-tls-input")
            return typed(item, (symbol,))
        require(not ins.segment_prefix and ins.memory_base and not self.hooks,
                "unclassified-inline-load")
        base, uses = operand(self.read(ins.memory_base))
        index = None
        if ins.memory_index:
            index, more = operand(self.read(ins.memory_index))
            uses += more
        require(base.kind == "pointer" and base.spec and base.spec.get("record") == self.state.fn.owner
                and not uses, "unconfirmed-inline-receiver")
        require(not self.receiver or self.receiver == base, "multiple-inline-receivers")
        self.receiver = base
        off, scale = displacement(ins), ins.memory_index_scale
        if not index and self.constants:
            owner = self.state.fn.types.nodes[self.state.fn.owner]
            field, _ = elf_layout.subobject(owner, self.state.fn.types, off)
            require(field and field["type"].get("array"), "nonarray-inline-constant")
            scale = field["type"]["array"]["stride"]
            position, delta = divmod(off - field["byteOffset"], scale)
            require(not delta and position in self.constants, "mismatched-inline-subscript")
            off, index = field["byteOffset"], self.constants.pop(position)
        item = self.state.data.access(self.state.fn, replace(base, text="this"), off, width, index,
                                      scale, False)
        require(item.kind == "pointer" and "volatile_type" not in canonical(item.spec), "unknown-inline-callee")
        return typed(item)

    def transfer(self, ins):
        from synthesis.elf_expressions import Value, displacement, literal, numeric
        op = ins.mnemonic
        if op == M.CMP:
            self.guard = None
            super().transfer(ins)
            return
        if op == M.NOP:
            return
        require(ins.op0_kind == K.REGISTER, "inline-memory-effect")
        dest = ins.op0_register
        width = RegisterExt.size(dest)
        if op == M.MOV and ins.op1_kind in IMMEDIATES:
            require(width in (4, 8), "partial-inline-constant")
            self.put(dest, typed(literal(literal(ins.immediate(1), width).constant, 8)))
            return
        if op == M.MOVZX:
            source = self.load(ins) if ins.op1_kind == K.MEMORY else self.read(ins.op1_register)
            value, uses = operand(source)
            require(width in (4, 8) and value.kind == "number" and value.width < width, "unknown-extension")
            widened = replace(value, text=numeric(value, value.width), zero_upper=True)
            self.put(dest, Term("typed", (widened, uses), value.width, True))
            return
        if op == M.MOV:
            require(width == 8, "partial-inline-move")
            return super().transfer(ins)
        self.flags = False
        if op == M.LEA:
            require(width == 8 and ins.memory_base and ins.memory_index and not ins.segment_prefix,
                    "unresolved-tls-address")
            lhs, rhs = self.read(ins.memory_base), self.read(ins.memory_index)
            if lhs.kind == "typed" and ins.memory_index_scale == 1:
                lhs, rhs = rhs, lhs
            require(lhs.kind == "address" and rhs.kind == "typed", "untyped-tls-index")
            self.put(dest, Term("element", (lhs.value, rhs, displacement(ins), ins.memory_index_scale), 8))
            return
        if op == M.ADD and width == 8:
            base = self.read(dest)
            if base.kind == "thread":
                other = self.load(ins) if ins.op1_kind == K.MEMORY else self.read(ins.op1_register)
                require(other.kind == "offset", "non-tls-thread-offset")
                self.put(dest, Term("address", other.value, 8))
                return
            if base.kind == "element" and ins.op1_kind in IMMEDIATES:
                symbol, index, off, scale = base.value
                self.put(dest, Term("element", (symbol, index, off + ins.immediate(1), scale), 8))
                return
        if op in (M.SUB, M.ADD) and ins.op1_kind == K.REGISTER:
            a, left = operand(self.read(dest))
            b, right = operand(self.read(ins.op1_register))
            require(a.kind == b.kind == "number" and a.width == b.width and a.width <= width
                    and width >= 4 and left and right, "unequal-tls-operands")
            # Carry can only affect higher bits. Retain the common low
            # portion until a matching extension or narrow call operand.
            sign = "-" if op == M.SUB else "+"
            expression = f"({numeric(a, a.width)} {sign} {numeric(b, b.width)})"
            self.put(dest, typed(Value(expression, a.width), left + right))
            return
        raise Unsupported("unsupported-inline-operation")

    def argument(self, reg, formal):
        t = require(self.regs.get(reg), "missing-inline-argument")
        if t.kind == "address":
            value, uses = as_pointer(self.state, t.value), (t.value,)
        elif t.kind == "element":
            symbol, index, off, scale = t.value
            index, loads = operand(index)
            base = as_pointer(self.state, symbol)
            value = self.state.data.access(self.state.fn, base, off, 0, index, scale, True)
            uses = (symbol, *loads)
        else:
            value, uses = operand(t)
            if t.extended and value.kind == "number" and value.width < 4:
                value = replace(value, width=4)
        if formal is not None:
            require(value.width >= self.state.fn.types.width(formal) and
                    (value.kind == "pointer" and canonical(formal)[:1] == ["pointer_type"]
                     or value.kind == "number" and not canonical(formal)), "untyped-inline-argument")
        return value, uses

    def call_arguments(self, ins, symbol):
        types = self.state.fn.types
        target = types.imports.get(symbol)
        require(target and symbol not in types.functions and not target["static"]
                and not target.get("conversion") and is_void(self.state.data.method_result(target)),
                "unknown-inline-target")
        params = elf_accessors.parameters(self.state.data, target)
        require(len(params) < len(ARGS) and all(types.simple(p) for p in params), "inline-call-abi")
        values, order = {}, []
        for reg, param in zip(ARGS, [None, *params]):
            value, uses = self.argument(reg, param)
            values[reg] = value
            order.extend(types.tls[s]["initializer"] for s in uses)
        receiver = values[ARGS[0]]
        require(receiver.kind == "pointer" and receiver.spec and receiver.spec.get("record")
                == "type:{cu:x}:{owner:x}".format(**target), "mismatched-call-owner")
        require(order and [hook for hook in order if hook in self.present] == self.hooks,
                "unmatched-guard-order")
        require(self.receiver and not self.constants, "incomplete-inline-invocation")
        return ins.ip, values, self.receiver

    def run(self, entry):
        pc = entry
        while True:
            ins = self.state.instructions.get(pc)
            require(ins and pc not in self.visited and len(self.visited) < 256, "unbounded-inline-flow")
            self.visited.add(pc)
            if ins.mnemonic in (M.JE, M.JNE):
                require(self.flags and self.guard, "unknown-inline-condition")
                taken = (self.guard in self.present) == (ins.mnemonic == M.JNE)
                pc = ins.near_branch_target if taken else ins.next_ip
                continue
            if ins.flow_control == F.UNCONDITIONAL_BRANCH:
                pc = ins.near_branch_target
                continue
            if ins.flow_control in (F.CALL, F.INDIRECT_CALL):
                symbol = self.state.callee(ins, False)
                if symbol != self.guard:
                    return self.call_arguments(ins, symbol)
                require(symbol in self.present, "unconditional-tls-initializer")
                self.hooks.append(symbol)
                self.flags = False
                self.changed.update(VOLATILE)
                for r in VOLATILE:
                    self.regs.pop(r, None)
            else:
                self.transfer(ins)
            pc = ins.next_ip


def lift(state, pc):
    """Try to consume the complete leaf call. No continuation state or
    instruction is discarded if the expression cannot be established.
    """
    end, identifier, ref = state.invoked_regions[pc]
    hooks = sorted({v["initializer"] for v in state.fn.types.tls.values() if v["initializer"]})
    if state.loop or state.tls_pending or not hooks or len(hooks) > 5:
        return
    visited, changed = set(), set()
    agreed = None
    try:
        method, params = elf_tls.signature(state, identifier)
        registers, constants, actual = bindings(state, pc, identifier, ref, params)
        for mask in product((False, True), repeat=len(hooks)):
            path = CallPath(state, {h for h, included in zip(hooks, mask) if included},
                            registers, constants)
            result = path.run(pc)
            require(agreed is None or agreed == result, "different-inline-calls")
            agreed = result
            visited.update(path.visited)
            changed.update(path.changed)
        require(all(p in visited or i.mnemonic == M.NOP for p, i in state.instructions.items()
                    if pc <= p < end), "incomplete-inline-region")
        call, values, receiver = agreed
        require(not visited.intersection(state.exits), "inline-crosses-join")
    except Unsupported:
        return
    ins = state.instructions[call]
    state.position.update(pc=hex(ins.ip), instruction=str(ins))
    child = state.fork()
    child.regs = values
    child.call(ins, False)
    elf_tls.publish(state, identifier, method, params, child.body)
    state.body.append(f'({receiver.text})->{method["selector"]}({", ".join(actual)});')
    elf_calls.clobber(state)
    for reg in changed:
        state.regs.pop(reg, None)
    state.zero_vectors = frozenset()
    state.comparison = state.flag_conditions = None
    return ins.next_ip, visited
