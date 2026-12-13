"""Symbolic checks for target-compiled, disposable x86-64 SysV probes only.

Lift with SLEIGH and track byte-addressed registers and two disjoint regions
(the probe's object and stack). No target code is executed. Reject divergent
control flow, ambiguous external transfers and unknown memory effects.
"""

from dataclasses import dataclass

from iced_x86 import Decoder, FlowControl, Mnemonic
import pypcode
import z3

from forensics.dwarf import lifetime_symbols


MAX_BYTES = 8192
MAX_INSTRUCTIONS = 256
MAX_BLOCKS = 32
MAX_OPERATIONS = 4096
MAX_QUERIES = 32
TIMEOUT_MS = 125
RESOURCE_LIMIT = 1_000_000


class BudgetExceeded(ValueError):
    def __init__(self, function, resource, limit, detail=""):
        self.evidence = dict(function=function, resource=resource, limit=limit, detail=detail)
        super().__init__(f"budget-exceeded: {function} {resource} ({limit}) {detail}".rstrip())


@dataclass
class Budget:
    """One instance per disposable function, including checks on its result."""
    function: str
    blocks: int = 0
    instructions: int = 0
    operations: int = 0
    queries: int = 0

    def charge(self, key, maximum, count=1):
        value = getattr(self, key) + count
        if value > maximum:
            raise BudgetExceeded(self.function, key, maximum)
        setattr(self, key, value)

    def solve(self, ctx, *constraints):
        self.charge("queries", MAX_QUERIES)
        solver = z3.Solver(ctx=ctx)
        solver.set(timeout=TIMEOUT_MS, rlimit=RESOURCE_LIMIT)
        solver.add(*constraints)
        result = solver.check()
        if result == z3.unknown:
            # Never use a partial model or turn unknown into a comparison.
            raise BudgetExceeded(self.function, "solver", dict(timeoutMs=TIMEOUT_MS, rlimit=RESOURCE_LIMIT),
                                 solver.reason_unknown())
        return result, solver


def resize(value, bits, *, signed=False):
    width = value.size()
    if bits > width:
        return (z3.SignExt if signed else z3.ZeroExt)(bits - width, value)
    if bits < width:
        return z3.Extract(bits - 1, 0, value)
    return value


def equal(left, right, budget=None):
    test = z3.simplify(left == right)
    if z3.is_true(test):
        return True
    result, _ = (budget or Budget("equality")).solve(left.ctx, z3.Not(test))
    return result == z3.unsat


def little(parts):
    return z3.Concat(*reversed(parts)) if len(parts) > 1 else parts[0]


def truth(condition, bits):
    return z3.If(condition, z3.BitVecVal(1, bits, ctx=condition.ctx),
                 z3.BitVecVal(0, bits, ctx=condition.ctx))


def constant_delta(address, base, budget=None):
    distance = z3.simplify(address - base, bv_extract_prop=False)
    if z3.is_bv_value(distance):
        return distance.as_signed_long()
    # Split register writes can leave Extract(Concat(...)) unnormalized.
    # A sample is only a hypothesis: require equality for all inputs.
    budget = budget or Budget("address")
    result, solver = budget.solve(address.ctx)
    if result != z3.sat:
        raise ValueError("no model for ABI address")
    hint = solver.model().eval(distance, model_completion=True)
    return hint.as_signed_long() if equal(distance, hint, budget) else None


class Machine:
    def __init__(self, processor, size, name):
        self.processor = processor
        self.budget = Budget(name)
        self.values = {}
        self.original = {}
        self.size = size
        self.stores = set()
        self.calls = []
        self.results = []
        self.object = self.reg("RDI")
        self.arg = self.reg("RSI")
        self.stack = self.reg("RSP")

    def equal(self, left, right):
        return equal(left, right, self.budget)

    def bytes_at(self, space, offset, size):
        result = []
        for i in range(offset, offset + size):
            key = space, i
            if key not in self.values:
                value = z3.FreshConst(self.processor.byte)
                self.values[key] = value
                if space == "object":
                    self.original[i] = value
            result.append(self.values[key])
        return little(result)

    def write(self, space, offset, value):
        for i in range(value.size() // 8):
            if space == "object":
                self.stores.add(offset + i)
                self.bytes_at(space, offset + i, 1)
            self.values[space, offset + i] = z3.Extract(8 * i + 7, 8 * i, value)

    def reg(self, name):
        return self.read(self.processor.sleigh.registers[name])

    def read(self, node):
        if node.space.name == "const":
            return z3.BitVecVal(node.offset, node.size * 8, ctx=self.processor.ctx)
        if node.space.name not in ("register", "unique"):
            raise ValueError("unknown ABI operand address space")
        return self.bytes_at(node.space.name, node.offset, node.size)

    def locate(self, pointer, width):
        for region, base, lo, hi in (("stack", self.stack, -65536, 128),
                                     ("object", self.object, 0, self.size)):
            delta = constant_delta(pointer, base, self.budget)
            if delta is not None and lo <= delta and delta + width <= hi:
                return region, delta
        raise ValueError("unsupported or out-of-bounds ABI memory access")

    def operation(self, op):
        kind = op.opcode.name
        dst = op.output
        if kind in ("LOAD", "STORE"):
            if op.inputs[0].getSpaceFromConst().name != "ram":
                raise ValueError("unsupported ABI memory space")
            width = dst.size if kind == "LOAD" else op.inputs[2].size
            region, delta = self.locate(self.read(op.inputs[1]), width)
            if kind == "STORE":
                self.write(region, delta, self.read(op.inputs[2]))
                return
            value = self.bytes_at(region, delta, width)
        else:
            if dst is None:
                raise ValueError("unexpected ABI probe effect " + kind)
            width = 8 * dst.size
            args = [self.read(x) for x in op.inputs]
            a = resize(args[0], width, signed=kind == "INT_SEXT")
            b = resize(args[1], width) if len(args) > 1 else None
            if kind in ("COPY", "INT_SEXT", "INT_ZEXT"):
                value = a
            elif kind == "INT_AND":
                value = a & b
            elif kind == "INT_OR":
                value = a | b
            elif kind == "INT_XOR":
                value = a ^ b
            elif kind == "INT_LEFT":
                value = a << b
            elif kind == "INT_RIGHT":
                value = z3.LShR(a, b)
            elif kind == "INT_SRIGHT":
                value = a >> b
            elif kind == "INT_ADD":
                value = a + b
            elif kind == "INT_SUB":
                value = a - b
            elif kind == "INT_MULT":
                value = a * b
            elif kind == "INT_2COMP":
                value = -a
            elif kind == "INT_NEGATE":
                value = ~a
            elif kind == "SUBPIECE":
                if op.inputs[1].space.name != "const":
                    raise ValueError("unknown subpiece index")
                value = resize(z3.LShR(args[0], 8 * op.inputs[1].offset), width)
            elif kind == "PIECE":
                value = z3.Concat(*args)
            elif kind in ("INT_EQUAL", "INT_NOTEQUAL", "BOOL_NEGATE"):
                # P-code outputs a one-byte flag. Compare at the original
                # input width, including high bits discarded by resize().
                other = 0 if kind == "BOOL_NEGATE" else args[1]
                value = truth(args[0] != other if kind == "INT_NOTEQUAL" else args[0] == other, width)
            elif kind in ("INT_LESS", "INT_SLESS", "INT_LESSEQUAL",
                          "INT_SLESSEQUAL", "INT_CARRY", "INT_SCARRY", "INT_SBORROW",
                          "BOOL_AND", "BOOL_OR", "BOOL_XOR", "POPCOUNT"):
                # Flags may be arbitrary. If one reaches the checked expression
                # the equality must hold under every value, or we abstain.
                value = z3.FreshConst(z3.BitVecSort(width, ctx=self.processor.ctx))
            else:
                raise ValueError("unsupported ABI instruction " + kind)
        self.write(dst.space.name, dst.offset, z3.simplify(value))

    def external(self, name):
        self.calls.append((name, self.reg("RDI"), self.reg("RSI")))
        for reg in ("RAX", "RCX", "RDX", "RSI", "RDI", "R8", "R9", "R10", "R11"):
            place = self.processor.sleigh.registers[reg]
            self.write("register", place.offset, z3.FreshConst(z3.BitVecSort(64, ctx=self.processor.ctx)))

        self.results.append(self.reg("RAX"))


def lifetime_match(item, name, operation):
    role = "destructor" if operation == "destructor" else "constructor"
    return any(name in lifetime_symbols(symbol, role) for symbol in item["members"].get(operation, ()))


def temporary(state, address, size):
    offset = constant_delta(address, state.stack, state.budget)
    if offset is None or not -65536 <= offset <= -size:
        raise ValueError("missing addressable temporary")
    return offset


def destruction(item, state, value):
    """A direct, non-trivial parameter is destroyed by the callee, at its local address."""
    if item["destruction"]:
        dtors = [p for k, p, _ in state.calls if lifetime_match(item, k, "destructor")]
        if len(dtors) != 1:
            raise ValueError("missing or ambiguous destructor")
        start = temporary(state, dtors[0], item["size"])
        if not state.equal(state.bytes_at("stack", start, 1), resize(value, 8)):
            raise ValueError("direct destructor received a different object")


class Processor:
    """A separate Z3 context per probe batch, including concurrent library jobs."""
    def __init__(self, image):
        self.image = image
        self.ctx = z3.Context()
        self.byte = z3.BitVecSort(8, ctx=self.ctx)
        self.sleigh = pypcode.Context("x86:LE:64:default")

    def run(self, name, size, *, allow_calls=False):
        if len(self.image.functions.get(name, ())) != 1:
            raise ValueError("missing or ambiguous ABI probe " + name)
        (section, start, length), = self.image.functions[name]
        if length > MAX_BYTES:
            raise BudgetExceeded(name, "bytes", MAX_BYTES)
        if length <= 0:
            raise ValueError("unsupported ABI probe extent")
        code = self.image.data(section)[start:start+length]
        sites = self.image.relocations[section]
        state = Machine(self, size, name)
        # Calls terminate straight-line regions. Any other non-linear
        # transfer still fails closed rather than choosing a branch to lift.
        entry = True
        for ins in Decoder(64, code, ip=start):
            state.budget.charge("instructions", MAX_INSTRUCTIONS)
            if entry:
                state.budget.charge("blocks", MAX_BLOCKS)
                entry = False
            if ins.is_invalid:
                break
            if ins.flow_control == FlowControl.RETURN:
                return state
            if ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL) and allow_calls:
                targets = [sites[i] for i in range(ins.ip, ins.next_ip) if i in sites]
                if len(targets) != 1 or not targets[0] or not targets[0].name:
                    raise ValueError("ambiguous ABI probe call")
                state.external(targets[0].name)
                entry = True
                continue
            if ins.flow_control != FlowControl.NEXT:
                raise ValueError("nonlinear ABI probe")
            if ins.mnemonic in (Mnemonic.ENDBR64, Mnemonic.NOP):
                continue
            state.values = {k: v for k, v in state.values.items() if k[0] != "unique"}
            ops = self.sleigh.translate(code[ins.ip-start:ins.next_ip-start], base_address=ins.ip).ops
            if not ops or ops[0].opcode.name != "IMARK" or ops[0].inputs[0].size != ins.len:
                raise ValueError("probe instruction boundary mismatch")
            state.budget.charge("operations", MAX_OPERATIONS, len(ops) - 1)
            for op in ops[1:]:
                state.operation(op)
        raise ValueError("unterminated ABI probe")

    def bitfield(self, item):
        offset, bits, size = item["offset"], item["bits"], item["size"]
        start, shift = divmod(offset, 8)
        end = (offset + bits + 7) // 8
        if not (0 < bits <= 64 and 0 <= start < end <= size):
            raise ValueError("unsupported bitfield bounds")
        read = self.run(item["read"], size)
        data = read.bytes_at("object", start, end - start)
        field = z3.Extract(shift + bits - 1, shift, data)
        expected = resize(field, 64, signed=item["signed"])
        if read.stores or not read.equal(read.reg("RAX"), expected):
            raise ValueError("bitfield read shift, mask or signedness mismatch")
        write = self.run(item["write"], size)
        if not write.stores:
            raise ValueError("bitfield write missing")
        # DW_ATE_boolean converts the entire argument to a truth value.
        # Narrowing an integer field instead retains the low bits.
        incoming = truth(write.arg != 0, write.arg.size()) if item["boolean"] else write.arg
        for i in write.stores | set(range(start, end)):
            current = write.bytes_at("object", i, 1)
            delta = i * 8 - offset
            mask = sum(1 << bit for bit in range(8) if 0 <= delta + bit < bits)
            source = z3.LShR(incoming, delta) if delta >= 0 else incoming << -delta
            expected = (write.original[i] & ~mask) | (resize(source, 8) & mask)
            if not write.equal(current, expected):
                raise ValueError("bitfield write changed the wrong bits")
        return dict(readShift=shift, writeMask=hex(((1 << bits) - 1) << shift), byteStart=start,
                    signed=item["signed"], preservedSurroundingBits=True)

    def transfer(self, item):
        """Compare both call sides, the return slot and the lifetime of the same temporary."""
        if item["direct"]:
            return self.direct(item)
        size = item["size"]
        first = self.run(item["callee"], size)
        if not first.equal(resize(first.reg("RAX"), 8), first.bytes_at("object", 0, 1)):
            raise ValueError("callee did not receive an invisible reference")
        ret = self.run(item["return"], size, allow_calls=True)
        slots = [p for k, p, _ in ret.calls if k == item["produce"]]
        if len(slots) != 1 or not ret.equal(slots[0], ret.object) or not ret.equal(ret.reg("RAX"), ret.object):
            raise ValueError("indirect return slot mismatch")
        calls = self.run(item["caller"], size, allow_calls=True)
        sinks = [p for k, p, _ in calls.calls if k == item["consume"]]
        if len(sinks) != 1:
            raise ValueError("missing by-value transfer")
        temporary(calls, sinks[0], size)
        related = [(k, source) for k, p, source in calls.calls if calls.equal(p, sinks[0])]
        boundary = next(i for i, (k, _) in enumerate(related) if k == item["consume"])
        if item["construction"]:
            constructors = [src for k, src in related[:boundary] if lifetime_match(item, k, item["operation"])]
            if len(constructors) != 1 or not calls.equal(constructors[0], calls.object):
                raise ValueError("wrong by-value temporary constructor or source")
        if item["destruction"]:
            dtors = [k for k, _ in related[boundary+1:] if lifetime_match(item, k, "destructor")]
            if len(dtors) != 1:
                raise ValueError("wrong by-value temporary destructor")
        return dict(invisibleReference=True, implicitReturnSlot=True, callerTemporary=True,
                    temporaryCalls=[k for k, _ in related])

    def direct(self, item):
        """Small DW_CC_pass_by_value aggregates in the SysV INTEGER class.

        Require the same first byte in the caller, callee and direct result.
        Do not infer an SSE or memory classification from size alone.
        """
        size = item["size"]
        first = self.run(item["callee"], size, allow_calls=True)
        if not first.equal(resize(first.reg("RAX"), 8), resize(first.object, 8)):
            raise ValueError("unconfirmed direct integer argument")
        destruction(item, first, first.object)
        ret = self.run(item["return"], size, allow_calls=True)
        results = [v for (k, _, _), v in zip(ret.calls, ret.results, strict=True) if k == item["produce"]]
        if len(results) != 1 or not ret.equal(resize(ret.reg("RAX"), 8), resize(results[0], 8)):
            raise ValueError("unconfirmed direct integer return")
        destruction(item, ret, results[0])
        caller = self.run(item["caller"], size, allow_calls=True)
        sinks = [(i, p) for i, (k, p, _) in enumerate(caller.calls) if k == item["consume"]]
        if len(sinks) != 1:
            raise ValueError("missing direct transfer")
        boundary, value = sinks[0]
        if item["construction"]:
            sources = [(p, src) for k, p, src in caller.calls[:boundary] if lifetime_match(item, k, item["operation"])]
            if len(sources) != 1 or not caller.equal(sources[0][1], caller.object):
                raise ValueError("wrong direct temporary constructor or source")
            expected = caller.bytes_at("stack", temporary(caller, sources[0][0], size), 1)
        else:
            expected = caller.bytes_at("object", 0, 1)
        if not caller.equal(resize(value, 8), expected):
            raise ValueError("unexpected argument to direct call")
        return dict(invisibleReference=False, implicitReturnSlot=False, directInteger=True,
                    temporaryCalls=[k for state in (caller, first) for k, _, _ in state.calls])
