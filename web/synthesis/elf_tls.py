"""Lift inlined C++ TLS accesses using the ELF TLS model and DWARF instances.

In initial-exec code the segment base, offset slot and optional weak
initializer form one C++ lvalue. The initializer may change *any* live
index. Bind both sides of the weak guard and insist on the same sequence
of typed effects before asking the compiler to regenerate the wrapper.
"""
from collections import defaultdict
from dataclasses import dataclass

from iced_x86 import FlowControl as F, MemorySizeExt, Mnemonic as M, OpKind as K, Register as R, RegisterExt

from forensics import graph_types
from forensics.constraints import VOLATILE
from init_evidence import IMMEDIATES
from synthesis import elf_accessors, elf_layout
from synthesis.elf_types import Unsupported, canonical, ident, is_void, require


def candidates(fn):
    result = defaultdict(list)
    if not fn.types.tls or not getattr(fn, "receiver", None):
        return result
    for identifier, ref in fn.types.instances[fn.node["id"]]:
        node = fn.types.nodes[identifier]
        if (node.get("role") != "method" or node.get("origin") != "project" or not node.get("external")
                or not ref.get("registerArguments") or len(ref["ranges"]) != 1):
            continue
        lo, hi = ref["ranges"][0]
        result[lo].append((hi, identifier, ref))
    return result


@dataclass(frozen=True)
class Term:
    kind: str
    value: object
    width: int
    extended: bool = False

    def read(self, width):
        require(width == self.width or width > self.width and self.extended, "tls-partial-register")
        return self


@dataclass(frozen=True)
class Write:
    symbol: str
    displacement: int
    index: object
    width: int
    value: Term


def reg_number(reg):
    require(RegisterExt.is_gpr(reg) and reg not in (R.AH, R.BH, R.CH, R.DH), "tls-unbound-register")
    return RegisterExt.full_register(reg)


def binding(state, symbol):
    field = require(state.fn.types.tls.get(symbol), "unknown-tls-storage")
    cu = state.data.debug_unit()
    require(cu.cu_offset == field["cu"] and "type:{cu:x}:{owner:x}".format(**field) == state.fn.owner
            and field["model"] == "initial-exec" and ident(field["field"]), "foreign-tls-owner")
    spec = graph_types.describe(cu.get_DIE_from_refaddr(field["typeDie"]))
    require(not canonical(spec), "qualified-tls-value")
    return field, spec


def scalar(state, symbol, width):
    field, spec = binding(state, symbol)
    require(not field["initializer"] and spec.get("size") == width and spec.get("encoding") == 7
            and width in (1, 2, 4, 8), "nonunsigned-tls-scalar")
    return field["field"]


class Path:
    def __init__(self, state, registers, initialized):
        self.state = state
        self.regs = registers.copy()
        self.initialized = initialized
        self.guard = None
        self.flags = False
        self.hooks = []
        self.effects = []
        self.visited = set()
        self.changed = set()

    def read(self, reg):
        term = require(self.regs.get(reg_number(reg)), "untracked-tls-register")
        return term.read(RegisterExt.size(reg))

    def put(self, reg, term):
        number = reg_number(reg)
        self.changed.add(number)
        self.regs[number] = term

    def reference(self, ins, kind):
        require(ins.is_ip_rel_memory_operand and not ins.segment_prefix
                and MemorySizeExt.size(ins.memory_size) == 8, "unknown-tls-relocation-site")
        ref = self.state.data.reloc.get(ins.ip_rel_memory_address)
        require(ref and ref.kind == kind and ref.name and not ref.addend, "unknown-tls-relocation")
        return ref.name

    def address(self, ins):
        require(ins.segment_prefix == R.FS and ins.memory_base and ins.memory_index_scale == 1,
                "invalid-tls-address")
        terms = [self.read(reg) for reg in (ins.memory_base, ins.memory_index) if reg]
        bases = [t for t in terms if t.kind == "offset"]
        require(len(bases) == 1, "ambiguous-tls-offset")
        terms.remove(bases[0])
        index = None
        if terms:
            item, = terms
            require(item.kind == "load" and item.extended, "non-scalar-tls-index")
            index = item.value
        return bases[0].value, index, ins.memory_displacement, MemorySizeExt.size(ins.memory_size)

    def load(self, ins):
        if ins.is_ip_rel_memory_operand:
            symbol = self.reference(ins, 18)  # R_X86_64_TPOFF64
            binding(self.state, symbol)
            return Term("offset", symbol, 8)
        symbol, index, offset, width = self.address(ins)
        require(index is None and not offset, "indexed-tls-load")
        scalar(self.state, symbol, width)
        return Term("load", symbol, width)

    def store(self, ins):
        symbol, index, offset, width = self.address(ins)
        if ins.op1_kind == K.REGISTER:
            value = self.read(ins.op1_register)
        else:
            require(ins.op1_kind in IMMEDIATES, "unknown-tls-store-value")
            value = Term("constant", ins.immediate(1) % (1 << (width*8)), width)
        require(value.kind in ("constant", "parameter", "add", "load")
                and value.width == width, "untyped-tls-assignment")
        field, _ = binding(self.state, symbol)
        if field["initializer"]:
            require(self.guard == field["initializer"] and self.hooks == ([self.guard] if self.initialized else []),
                    "inconsistent-tls-initializer")
            self.hooks.clear()
        if index is None:
            scalar(self.state, symbol, width)
            require(not offset, "partial-tls-scalar")
            # The low bits just stored are now the current TLS value.
            # No claim is made about the higher register bits.
            for reg, old in list(self.regs.items()):
                if old == value and old.kind != "constant":
                    self.regs[reg] = Term("load", symbol, width)
                elif old.kind in ("load", "add"):
                    self.regs.pop(reg)
        self.effects.append(Write(symbol, offset, index, width, value))

    def transfer(self, ins):
        if ins.mnemonic == M.NOP:
            return
        if ins.mnemonic == M.CMP:
            hook = self.reference(ins, 6)  # R_X86_64_GLOB_DAT
            require(ins.op0_kind == K.MEMORY and ins.op1_kind in IMMEDIATES and not ins.immediate(1)
                    and hook in {v["initializer"] for v in self.state.fn.types.tls.values()}
                    and self.guard in (None, hook), "not-a-weak-tls-guard")
            self.guard, self.flags = hook, True
            return
        if ins.flow_control in (F.CALL, F.INDIRECT_CALL):
            require(self.initialized and self.guard and self.state.callee(ins, False) == self.guard,
                    "non-tls-call")
            self.hooks.append(self.guard)
            self.flags = False
            self.changed.update(VOLATILE)
            self.regs = {r: v for r, v in self.regs.items()
                         if r not in VOLATILE and v.kind not in ("load", "add")}
            return
        if ins.mnemonic == M.MOV and ins.op0_kind == K.MEMORY:
            self.store(ins)
            return
        require(ins.op0_kind == K.REGISTER, "unmodeled-tls-effect")
        dest = ins.op0_register
        if ins.mnemonic in (M.MOV, M.MOVZX):
            if ins.op1_kind == K.MEMORY:
                item = self.load(ins)
            else:
                require(ins.op1_kind == K.REGISTER, "unknown-tls-operand")
                item = self.read(ins.op1_register)
            if ins.mnemonic == M.MOVZX:
                require(RegisterExt.size(dest) >= 4, "partial-tls-extension")
                item = Term(item.kind, item.value, item.width, True)
            self.put(dest, item)
            return
        if ins.mnemonic in (M.ADD, M.SUB) and ins.op1_kind in IMMEDIATES:
            # Carries only travel towards higher bits. A previously
            # stored low subregister can be used for another modular
            # update even when the upper bits were never reloaded.
            item = self.regs.get(reg_number(dest))
            require(item and item.kind == "load" and RegisterExt.size(dest) >= item.width,
                    "unbound-tls-arithmetic")
            # Only the original low bits are a valid narrowed result.
            delta = ins.immediate(1) * (1 if ins.mnemonic == M.ADD else -1)
            self.put(dest, Term("add", (item.value, delta % (1 << (item.width*8))), item.width))
            self.flags = False
            return
        raise Unsupported("unmodeled-tls-operation")

    def run(self, entry, end):
        pc = entry
        while pc != end:
            ins = self.state.instructions.get(pc)
            require(ins and entry <= pc < end and ins.next_ip <= end and pc not in self.visited,
                    "nonlocal-tls-flow")
            self.visited.add(pc)
            if ins.mnemonic in (M.JE, M.JNE):
                require(self.flags, "unknown-tls-condition")
                taken = self.initialized == (ins.mnemonic == M.JNE)
                pc = ins.near_branch_target if taken else ins.next_ip
            elif ins.flow_control == F.UNCONDITIONAL_BRANCH:
                pc = ins.near_branch_target
            else:
                try:
                    self.transfer(ins)
                except Unsupported as error:
                    raise Unsupported(f"{error} at {pc:#x}") from error
                pc = ins.next_ip
        require(self.effects and not self.hooks and self.guard, "incomplete-tls-effects")
        return self


def expression(state, term):
    if term.kind == "parameter":
        return f"input_{term.value}"
    if term.kind == "constant":
        return str(term.value) + "ULL"
    if term.kind == "load":
        return scalar(state, term.value, term.width)
    require(term.kind == "add", "opaque-tls-expression")
    source, delta = term.value
    return f"({scalar(state, source, term.width)} + {delta}ULL)"


def destination(state, effect):
    types = state.fn.types
    tls, spec = binding(state, effect.symbol)
    owner = spec.get("record")
    node = types.nodes.get(owner, {})
    require(owner in types.names and node.get("layout") == "dwarf-exact"
            and node.get("tag") in elf_layout.RECORDS, "incomplete-tls-layout")
    choices = [m for m in elf_layout.members(node) if m["byteOffset"] == effect.displacement
               and m.get("size") and m["size"] >= effect.width and m["type"].get("array")]
    require(len(choices) == 1, "unresolved-tls-array")
    field, = choices
    element = elf_layout.array_element(field["type"])
    index, index_type = binding(state, effect.index)
    require(element.get("size") == 1 and not canonical(element) and element.get("encoding") == 8
            and field["type"]["array"]["stride"] == 1 and ident(field["name"])
            and index_type.get("encoding") == 7, "non-byte-tls-array")
    target = f'{tls["field"]}.{field["name"]}[{index["field"]}]'
    return target, index["field"]


def assignment(state, effect):
    source = expression(state, effect.value)
    if not effect.index:
        dest = scalar(state, effect.symbol, effect.width)
        return f"{dest} = {source};"
    target, _ = destination(state, effect)
    if effect.width == 1:
        return f"{target} = {source};"
    require(effect.value.kind == "constant", "nonuniform-tls-copy")
    data = effect.value.value.to_bytes(effect.width, "little")
    require(len(set(data)) == 1, "heterogeneous-tls-fill")
    return f"__builtin_memset(&{target}, {data[0]}, {effect.width});"


def signature(state, identifier):
    types = state.fn.types
    node = types.nodes[identifier]
    link = node.get("linkage")
    method = types.imports.get(link)
    require(node.get("role") == "method" and node.get("origin") == "project" and method
            and not method.get("conversion") and not method["static"]
            and link not in state.data.defined and "type:{cu:x}:{owner:x}".format(**method) == state.fn.owner
            and method["die"] == node.get("declaration", {}).get("die")
            and method["cu"] == node["declaration"]["cu"] and state.fn.owner in types.names
            and is_void(state.data.method_result(method)), "unproven-inline-method")
    params = elf_accessors.parameters(state.data, method)
    require(all(types.simple(p) and canonical(p) in ([], ["pointer_type"], ["pointer_type", "const_type"])
                for p in params), "unproven-inline-parameter")
    return method, params


def publish(state, identifier, method, params, statements):
    fn = state.fn
    name = fn.types.names[fn.owner] + "::" + method["selector"]
    args = ", ".join(f"{fn.types.spell(t, fn.props)} input_{i}" for i, t in enumerate(params))
    prefix = "template<> " if method.get("specialization") else ""
    head = f'{prefix}inline __attribute__((always_inline)) void {name}({args}){method["qualifiers"]}'
    body = "\n".join([head + " {", *("    " + text for text in statements), "}"])
    require(fn.props.inlines.setdefault(identifier, body) == body, "different-inline-effects")


@dataclass
class Invocation:
    start: int
    end: int
    selector: str
    formals: list
    values: list

    def render(self, arguments=None, receiver="this"):
        args = self.values if arguments is None else arguments
        return f'{receiver}->{self.selector}({", ".join(args)});'


def record(state, start, end, name, params, values):
    state.invocations[len(state.body)] = Invocation(start, end, name, params, values)


def forwarding(state, receiver="this"):
    """Compose pure void forwarders from the DWARF inline tree, bottom up.

    Only calls on the original receiver with scalar arguments participate.
    All values are consumed in effect order. There is no type-based search
    for a permutation of arguments or reordering of body statements.
    """
    if any(i not in state.invocations for i in range(len(state.body))):
        return
    calls = [state.invocations[i] for i in range(len(state.body))]
    instances = state.fn.types.instances[state.fn.node["id"]]
    for identifier, ref in sorted(instances, key=lambda pair: -len(pair[1].get("callChain", ()))):
        if len(ref["ranges"]) != 1 or identifier in state.fn.props.inlines:
            continue
        start, end = ref["ranges"][0]
        group = [i for i, call in enumerate(calls) if start <= call.start and call.end <= end]
        if not group or not all(start <= c.start and c.end <= end for c in calls[min(group):max(group)+1]):
            continue
        try:
            method, params = signature(state, identifier)
        except Unsupported:
            continue
        formals = [t for i in group for t in calls[i].formals]
        if len(params) != len(formals) or not all(elf_accessors.same_type(a, b)
                                                 for a, b in zip(params, formals, strict=True)):
            continue
        values = [v for i in group for v in calls[i].values]
        names = iter(f"input_{i}" for i in range(len(params)))
        body = [calls[i].render([next(names) for _ in calls[i].formals]) for i in group]
        publish(state, identifier, method, params, body)
        calls[min(group):max(group)+1] = [Invocation(start, end, method["selector"], params, values)]
    state.body = [call.render(receiver=receiver) for call in calls]


def call_sequences(state):
    """Straight-line inline ranges made solely of argument setup and calls."""
    regions = {}
    if not state.fn.types.cpp or not getattr(state.fn, "owner", None):
        return regions
    for identifier, ref in state.fn.types.instances[state.fn.node["id"]]:
        if len(ref["ranges"]) != 1:
            continue
        lo, hi = ref["ranges"][0]
        code = [op for p, op in state.instructions.items() if lo <= p < hi]
        if (not code or code[0].ip != lo or code[-1].next_ip != hi
                or not any(op.flow_control in (F.CALL, F.INDIRECT_CALL) for op in code)
                or any(op.ip in state.joins and op.ip != lo or
                       op.flow_control not in (F.CALL, F.INDIRECT_CALL) and not (
                           op.mnemonic == M.NOP or op.op0_kind == K.REGISTER and
                           op.mnemonic in (M.MOV, M.MOVZX, M.LEA, M.MOVSX, M.MOVSXD)) for op in code)):
            continue
        try:
            signature(state, identifier)
        except Unsupported:
            continue
        regions[lo] = max(hi, regions.get(lo, hi))
    return regions


def forward_region(state, pc):
    end = state.call_sequences[pc]
    if state.loop or any(pc < p < end for p in state.exits):
        return
    child = state.fork()
    child.record_receiver = True
    child.receiver_value = None
    while pc < end:
        ins = state.instructions[pc]
        state.position.update(pc=hex(pc), instruction=str(ins))
        child.step(ins)
        require(not child.finished, "terminal-inline-call")
        pc = ins.next_ip
    if child.receiver_value:
        forwarding(child, "(" + child.receiver_value.text + ")")
    state.regs, state.zero_vectors = child.regs, child.zero_vectors
    state.flags, state.flag_conditions, state.comparison = child.flags, child.flag_conditions, child.comparison
    state.memory_version, state.last_assignment = child.memory_version, child.last_assignment
    state.tls_pending = child.tls_pending
    state.body.extend(child.body)
    return end


def lift(state, pc, end, identifier, ref):
    method, params = signature(state, identifier)
    registers, actual = {}, {}
    if state.tls_live and state.tls_live[0] == pc:
        registers.update(state.tls_live[1])
    for param in ref["registerArguments"]:
        if not any(a <= pc < b for a, b in param["ranges"]):
            continue
        i, number = param["position"], param["register"]
        require(param["count"] == len(params) and 0 <= i < len(params)
                and 0 <= number < len(elf_accessors.DWARF_GPRS), "tls-parameter-location")
        reg = elf_accessors.DWARF_GPRS[number]
        value = state.get(reg)
        spec = params[i]
        width = state.fn.types.width(spec)
        require(value.kind == "number" and value.width == width and value.spec
                and elf_accessors.same_type(value.spec, spec)
                and actual.setdefault(i, value.text) == value.text, "conflicting-tls-argument")
        term = Term("parameter", i, width)
        require(registers.setdefault(reg, term) == term, "overlapping-tls-parameters")
    require(len(actual) == len(params), "missing-tls-formal")
    paths = [Path(state, registers, flag).run(pc, end) for flag in (False, True)]
    absent, present = paths
    require(absent.effects == present.effects and absent.guard == present.guard
            and absent.visited | present.visited == {p for p in state.instructions if pc <= p < end},
            "unequal-tls-guard-effects")
    require(not any((pc < ins.near_branch_target < end and not pc <= ins.ip < end)
                    for ins in state.instructions.values()
                    if ins.flow_control in (F.CONDITIONAL_BRANCH, F.UNCONDITIONAL_BRANCH)), "tls-side-entry")
    statements = [assignment(state, effect) for effect in present.effects]
    publish(state, identifier, method, params, statements)
    record(state, pc, end, method["selector"], params, [actual[i] for i in range(len(params))])
    state.body.append(state.invocations[len(state.body)].render())
    for reg in absent.changed | present.changed:
        state.regs.pop(reg, None)
    state.tls_live = end, {r: value for r, value in absent.regs.items()
                           if value.kind in ("load", "offset") and present.regs.get(r) == value}
    state.zero_vectors = frozenset()
    state.flags = state.comparison = state.flag_conditions = state.last_assignment = None
    state.memory_version += 1


def factor(state, pc):
    if state.loop:
        return
    code = state.instructions
    for end, identifier, ref in sorted(state.tls_regions[pc], key=lambda row: -len(row[2].get("callChain", ()))):
        if end <= pc or not any(i.segment_prefix == R.FS for p, i in code.items() if pc <= p < end):
            continue
        lift(state, pc, end, identifier, ref)
        return end


def guard(state, pc):
    """Fold a guarded sequence of weak TLS calls with a shared continuation."""
    ins = state.instructions[pc]
    if not ins.is_ip_rel_memory_operand:
        return
    ref = state.data.reloc.get(ins.ip_rel_memory_address)
    if not ref or ref.kind != 6 or ref.addend or not ref.name:
        return
    owners = [s for s, field in state.fn.types.tls.items() if field["initializer"] == ref.name]
    if len(owners) != 1 or ins.op1_kind not in IMMEDIATES or ins.immediate(1):
        return
    jump = state.instructions.get(ins.next_ip)
    if (not jump or jump.mnemonic != M.JE or jump.near_branch_target <= jump.next_ip
            or MemorySizeExt.size(ins.memory_size) != 8 or jump.ip in state.joins):
        return
    cursor, end, count = jump.next_ip, jump.near_branch_target, 0
    while cursor < end:
        op = state.instructions.get(cursor)
        if not op or cursor in state.joins or op.next_ip > end:
            return
        if op.flow_control in (F.CALL, F.INDIRECT_CALL) and state.callee(op, False) == ref.name:
            count += 1
        elif op.mnemonic != M.NOP:
            return
        cursor = op.next_ip
    if count:
        from synthesis import elf_calls
        elf_calls.clobber(state)
        state.tls_pending += (owners[0],) * count
        state.zero_vectors = frozenset()
        return end


def access(state, ins):
    from dataclasses import replace
    from synthesis.elf_expressions import Value, displacement
    require(ins.memory_base and not ins.memory_index, "non-scalar-tls-access")
    slot = state.get(ins.memory_base)
    require(slot.kind == "tls-offset", "unknown-tls-slot")
    entry = state.fn.types.tls[slot.text]
    cu = state.data.debug_unit()
    types = state.fn.types
    owner = "type:{cu:x}:{owner:x}".format(**entry)
    require(entry["cu"] == cu.cu_offset and owner == state.fn.owner and owner in types.names,
            "unavailable-tls-owner")
    spec = graph_types.describe(cu.get_DIE_from_refaddr(entry["typeDie"]))
    if entry["initializer"]:
        require(state.tls_pending and slot.text in state.tls_pending, "unguarded-tls-reference")
        pending = list(state.tls_pending)
        pending.remove(slot.text)
        state.tls_pending = tuple(pending)
    name = entry["field"]
    width = MemorySizeExt.size(ins.memory_size)
    off = displacement(ins)
    if not off and width == types.width(spec) and types.simple(spec):
        kind = "pointer" if spec.get("indirect") else "number"
        return Value(name, width, kind, spec=spec, tls_origin=(slot.text, state.memory_version))
    require(not spec["indirect"] and spec.get("record"), "opaque-tls-field")
    pointer = Value("&" + name, 8, "pointer", spec=dict(spec, indirect=True, modifiers=["pointer_type"]))
    field = state.data.access(state.fn, pointer, off, width, None, 1, False)
    return replace(field, tls_origin=(slot.text, state.memory_version))
