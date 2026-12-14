"""Lift bit-field updates in small aggregate-valued inlined factories.

The representation is a pair of bit masks: the images of all-zero and
all-one input words. This is exact for bitwise operations that never mix
lanes. A semantic assignment must also have one matching field extent in
the original layout. Calls and branches are interpreted on each predicate
outcome. Unsupported effects stop recovery of the entire group.
"""
from collections import defaultdict
from dataclasses import dataclass

from iced_x86 import Decoder, FlowControl as F, MemorySizeExt, Mnemonic as M, OpKind, Register as R, RegisterExt

from forensics import reaching
from forensics.constraints import VOLATILE
from init_evidence import IMMEDIATES
from synthesis import elf_accessors, elf_writes
from synthesis.elf_expressions import gpr, literal, scalar
from synthesis.elf_types import Declarations, Unsupported, canonical, ident, is_void, require


def mask(width):
    return (1 << (8 * width)) - 1


def stack_operand(ins, slot):
    return (not ins.memory_index and not ins.segment_prefix
            and ("stack", ins.memory_base, ins.memory_displacement) == slot)


def predicate(builder, owner, name):
    method = require(builder.types.imports.get(name), "missing-predicate")
    result = builder.storage.method_result(method)
    require("type:{cu:x}:{owner:x}".format(**method) == owner
            and not method["static"] and not method.get("conversion")
            and not method.get("specialization") and ident(method["selector"])
            and not elf_accessors.parameters(builder.storage, method)
            and not result["indirect"] and result.get("encoding") == 2
            and result.get("size") == 1, "invalid-predicate")
    return method["selector"]


class Word:
    """One inline effect on the receiver, relative to its incoming bits."""

    def __init__(self, image, owner, slot, width):
        self.image, self.owner, self.slot = image, owner, slot
        self.width = width
        self.regs = {}
        self.memory = (0, mask(width))
        self.flag = None
        self.selector = None
        self.written = False

    def operand(self, ins):
        if self.slot[0] == "global":
            return (ins.is_ip_rel_memory_operand and not ins.segment_prefix
                    and ins.ip_rel_memory_address == self.slot[1])
        return stack_operand(ins, self.slot)

    def load(self, ins, pos, width):
        kind = ins.op_kind(pos)
        if kind in IMMEDIATES:
            value = ins.immediate(pos) & mask(width)
            return value, value
        if kind == OpKind.REGISTER:
            reg = ins.op_register(pos)
            bits, known = require(self.regs.get(gpr(reg)), "unknown-bit-input")
            require(known >= width and RegisterExt.size(reg) == width, "partial-bit-input")
        else:
            require(kind == OpKind.MEMORY and self.operand(ins)
                    and MemorySizeExt.size(ins.memory_size) == width <= self.width, "unbound-bit-load")
            bits = self.memory
        return tuple(v & mask(width) for v in bits)

    def write(self, ins, width, bits):
        if ins.op0_kind == OpKind.REGISTER:
            reg = gpr(ins.op0_register)
            # A low byte/word write does not define the high bits. These
            # must not become available to any later wider read.
            self.regs[reg] = (bits, 8 if width >= 4 else width)
        else:
            require(ins.op0_kind == OpKind.MEMORY and self.operand(ins)
                    and width == self.width, "other-bit-destination")
            self.memory = bits
            self.written = True

    def run(self, lo, hi, truth, result):
        pc, visited = lo, set()
        # Reused masks may have been materialized in a callee-saved
        # register outside this inline interval. Only values common to
        # all incoming CFG paths are admissible.
        for reg, value in self.image.constants.get(lo, {}).items():
            self.regs[reg] = ((value, value), 8)
        while pc != hi:
            require(lo <= pc < hi and pc not in visited, "nonlocal-bit-branch")
            visited.add(pc)
            ins = require(self.image.instructions.get(pc), "bit-instruction-boundary")
            require(not ins.is_invalid and not ins.has_lock_prefix, "invalid-bit-operation")
            op, pc = ins.mnemonic, ins.next_ip
            if op == M.NOP:
                continue
            if op == M.LEA and stack_operand(ins, self.slot):
                self.regs.pop(gpr(ins.op0_register), None)
                continue
            if (op == M.MOV and ins.is_ip_rel_memory_operand and ins.op0_kind == OpKind.REGISTER
                    and not self.operand(ins)):
                ref = self.image.builder.storage.reloc.get(ins.ip_rel_memory_address)
                require(ref and ref.kind == 6 and ref.name, "non-got-load")
                self.regs.pop(gpr(ins.op0_register), None)
                continue
            if ins.flow_control == F.INDIRECT_CALL:
                name, address = require(self.image.calls.get(ins.ip), "unknown-factory-call")
                require(self.selector is None and address == self.slot and not self.written
                        and all(v[0][0] == v[0][1] for v in self.regs.values()), "other-bit-effect")
                self.selector = predicate(self.image.builder, self.owner, name)
                for reg in VOLATILE:
                    self.regs.pop(reg, None)
                self.regs[R.RAX] = ((int(truth), int(truth)), 1)
                self.flag = None
                continue
            if op in (M.JE, M.JNE, M.CMOVE, M.CMOVNE):
                require(self.flag is not None, "unknown-bit-predicate")
                take = self.flag == (op in (M.JE, M.CMOVE))
                if op in (M.JE, M.JNE):
                    if take:
                        pc = ins.near_branch_target
                    continue
                w = RegisterExt.size(ins.op0_register)
                self.write(ins, w, self.load(ins, int(take), w))
                continue
            if op == M.JMP and ins.flow_control == F.UNCONDITIONAL_BRANCH:
                pc = ins.near_branch_target
                continue
            require(op in (M.MOV, M.TEST, M.AND, M.OR, M.XOR), "unsupported-bit-operation")
            w = (RegisterExt.size(ins.op0_register) if ins.op0_kind == OpKind.REGISTER
                 else MemorySizeExt.size(ins.memory_size))
            require(w in (1, 2, 4, 8), "unknown-bit-width")
            if op == M.XOR and ins.op0_kind == ins.op1_kind == OpKind.REGISTER and ins.op0_register == ins.op1_register:
                bits = (0, 0)
            else:
                bits = self.load(ins, 1, w)
                if op != M.MOV:
                    left = self.load(ins, 0, w)
                    bits = tuple((x & y if op in (M.AND, M.TEST) else x | y if op == M.OR else x ^ y)
                                 for x, y in zip(left, bits))
            if op != M.MOV:
                self.flag = (bits[0] == 0) if bits[0] == bits[1] else None
            if op != M.TEST:
                self.write(ins, w, bits)
        if result:
            require(not self.written, "multiple-bit-outputs")
            values, known = require(self.regs.get(gpr(result)), "missing-bit-result")
            require(known >= self.width, "short-bit-result")
        else:
            values = self.memory
        zero, ones = (v & mask(self.width) for v in values)
        require(not zero & ~ones, "inverted-bit-lanes")
        return self.selector, (zero ^ ones, zero)


@dataclass
class Instance:
    key: str
    ref: dict
    method: dict
    args: list
    values: tuple
    span: tuple
    children: list
    selector: str | None = None
    outcomes: tuple | None = None


def _actuals(ref, args):
    values = {}
    lo, _ = ref["ranges"][0]
    for observation in ref.get("constantArguments", ()):
        pos = observation.get("position")
        if (observation.get("count") != len(args) or pos is None or not 0 <= pos < len(args)
                or not any(start <= lo < end for start, end in observation["ranges"])):
            continue
        v = observation["value"]
        require(type(v) is int and values.setdefault(pos, v) == v, "inconsistent-bit-argument")
    require(len(values) == len(args), "unknown-factory-argument")
    return tuple(values[i] for i in range(len(args)))


class FactoryImage:
    def __init__(self, builder):
        self.builder, self.types = builder, builder.types
        sec, off = builder.image.locate(builder.start)
        raw = builder.image.data(sec)[off:off + builder.size]
        self.instructions = {i.ip: i for i in Decoder(64, raw, ip=builder.start)}
        require(0 < len(self.instructions) <= 65536 and all(not i.is_invalid and
                i.flow_control != F.INDIRECT_BRANCH for i in self.instructions.values()), "unknown-factory-cfg")
        self.constants = {}
        self.calls = reaching.call_bindings(self.instructions, builder.start, builder.storage.reloc,
                                            constants=self.constants)
        self.instances = self.types.instances["func:" + builder.key]
        self.starts = {}
        self.samples = defaultdict(list)
        self.observations = {}
        self.emitted = {}
        for i, row in enumerate(builder.rows):
            self.starts[row["pc"]] = i
            if (row.get("write") or len(builder.effects[row["pc"]]) != 1
                    or min(builder.effects[row["pc"]][0]) != row["pc"]):
                continue
            try:
                group = self.observe(i)
            except Unsupported:
                continue
            self.observations[i] = group
            for item in group[4]:
                self.samples[item.key].append(item)

    def effect(self, index):
        rows = self.builder.rows
        pcs = self.builder.effects[rows[index]["pc"]]
        require(len(pcs) == 1, "ambiguous-effect-boundary")
        group, = pcs
        end = index + len(group)
        require(len(group) > 1 and {r["pc"] for r in rows[index:end]} == group,
                "disconnected-effect-boundary")
        stores = [r for r in rows[index:end] if r.get("write")]
        require(len(stores) == 1, "multiple-factory-stores")
        store, = stores
        symbol, var = elf_writes.destination(self.builder, store)
        terminal = self.instructions[store["pc"]]
        require(terminal.ip == max(group) and terminal.op1_kind == OpKind.REGISTER, "not-a-register-result")
        return end, symbol, var, terminal

    def observe(self, index):
        end, symbol, var, terminal = self.effect(index)
        owner = None
        first, stop = self.builder.rows[index]["pc"], terminal.ip
        local = {}
        for key, ref in self.instances:
            if not any(lo < stop and first < hi for lo, hi in ref["ranges"]):
                continue
            require(len(ref["ranges"]) == 1, "split-bit-interval")
            span = tuple(ref["ranges"][0])
            node = self.types.nodes[key]
            method = self.types.imports.get(node["linkage"])
            if method and owner is None:
                owner = "type:{cu:x}:{owner:x}".format(**method)
                require(elf_writes.embeds(self.types, var["type"], owner, var["width"]),
                        "unrelated-factory-result")
            require(method and "type:{cu:x}:{owner:x}".format(**method) == owner
                    and node["origin"] == "project" and node["linkage"] not in self.builder.storage.defined
                    and not method.get("conversion") and not method.get("specialization")
                    and not method["qualifiers"] and ident(method["selector"])
                    and span[0] in self.instructions and span[1] in self.instructions,
                    "other-factory-owner")
            args = elf_accessors.parameters(self.builder.storage, method)
            require(all(self.types.simple(a) and not a["indirect"] and not canonical(a) for a in args),
                    "unknown-bit-signature")
            local[ref["instance"]] = Instance(key, ref, method, args, _actuals(ref, args), span, [])
        roots = []
        for x in local.values():
            parent = next((local[k] for k in reversed(x.ref.get("callChain", ())) if k in local), None)
            returned = self.builder.storage.method_result(x.method)
            if parent is None:
                require(x.method["static"] and returned.get("record") == owner and not returned["indirect"]
                        and x.span[0] <= first and x.span[1] == stop, "not-an-aggregate-factory")
                roots.append(x)
            else:
                require(not x.method["static"] and is_void(returned)
                        and parent.span[0] <= x.span[0] < x.span[1] <= parent.span[1],
                        "not-a-receiver-update")
                parent.children.append(x)
        require(len(roots) == 1, "ambiguous-aggregate-factory")
        root, = roots
        lo, _ = root.span
        slots = {addr for pc, (_, addr) in self.calls.items() if lo <= pc < stop}
        require(len(slots) == 1 and None not in slots, "missing-factory-receiver")
        slot, = slots
        require(slot[0] == "stack", "not-a-stack-receiver")
        leaves = []
        for x in sorted(local.values(), key=lambda s: s.span):
            if x.children:
                x.children.sort(key=lambda c: c.span)
                cursor = x.span[0]
                for a, b in [c.span for c in x.children] + [(x.span[1], x.span[1])]:
                    # Some register address setup is attributed to the
                    # caller. It is accounted for by reaching definitions.
                    while cursor < a:
                        ins = self.instructions[cursor]
                        require(ins.mnemonic == M.NOP or ins.mnemonic == M.LEA and stack_operand(ins, slot),
                                "unowned-aggregate-effect")
                        cursor = ins.next_ip
                    require(cursor == a, "overlapping-aggregate-effects")
                    cursor = b
                continue
            require(not x.method["static"], "unfactored-static-effect")
            leaves.append(x)
            result = terminal.op1_register if x.span[1] == stop else None
            outcomes = [Word(self, owner, slot, var["width"]).run(*x.span, truth, result)
                        for truth in (False, True)]
            require(outcomes[0][0] == outcomes[1][0], "divergent-bit-calls")
            x.selector = outcomes[0][0]
            x.outcomes = tuple(v for _, v in outcomes)
        require(leaves and leaves[-1].span[1] == stop and leaves[0].selector is None
                and all(keep == 0 for keep, _ in leaves[0].outcomes), "unknown-incoming-object")
        return end, symbol, var, root, list(local.values())


def _fields(types, key, path=(), offset=0):
    for item in types.nodes[key]["members"]:
        name, bits = item["name"], item["bits"]
        if not ident(name):
            continue
        start = offset + item["bitOffset"]
        spec = item["type"]
        if bits and spec.get("encoding") in (7, 8):
            yield ".".join((*path, name)), start, bits
        elif nested := spec.get("record"):
            yield from _fields(types, nested, (*path, name), start)


def _source(samples, values, bits, formal=None, *, types=None):
    """Relate each actual to an input only if its projected values all agree."""
    args = samples[0].args
    choices = []
    for i, a in enumerate(args):
        if formal and formal.get("record") != a.get("record"):
            continue
        scalar = a
        if not formal and types and a.get("record"):
            n = types.nodes[a["record"]]
            if n["tag"] == "DW_TAG_enumeration_type":
                scalar = n.get("underlying", {})
        if not formal and scalar.get("encoding") not in (2, 5, 6, 7, 8):
            continue
        if all(sample.values[i] % (1 << bits) == v for sample, v in zip(samples, values)):
            choices.append(i)
    if formal and len(choices) > 1:
        exact = [i for i in choices if elf_accessors.same_type(formal, args[i])]
        if exact:
            choices = exact
    if len(choices) == 1:
        i, = choices
        if not formal and args[i].get("record"):
            return f"static_cast<unsigned long long>(input_{i})"
        return f"input_{i}"
    require(len(set(values)) == 1, "ambiguous-bit-value")
    return literal(values[0], 8).text


def _whole_fields(types, owner, width, samples, values):
    """A merged full store can set several fields of one active union arm.

    Require one unambiguous, exhaustive partition from DWARF. Every
    varying field must follow an observed argument at every use site.
    """
    layouts = defaultdict(list)
    for field, start, bits in _fields(types, owner):
        layouts[field.rpartition(".")[0]].append((start, bits, field))
    proposals = []
    for fields in layouts.values():
        cursor, statements = 0, []
        for start, count, field in sorted(fields):
            if start != cursor or count <= 0:
                break
            observed = [(v >> start) % (1 << count) for v in values]
            try:
                expression = _source(samples, observed, count, types=types)
            except Unsupported:
                break
            statements.append(f"this->{field} = {expression};")
            cursor += count
        else:
            if cursor == width * 8:
                proposals.append(statements)
    require(len(proposals) == 1, "ambiguous-field-partition")
    return proposals[0]


def _assignment(types, owner, width, samples, outcome):
    observations = [sample.outcomes[outcome] for sample in samples]
    keep = observations[0][0]
    require(all(k == keep and not k & value for k, value in observations), "unstable-bit-mask")
    if keep == mask(width):
        return []
    values = [v for k, v in observations]
    if not keep:
        try:
            expr = _source(samples, values, width * 8, types=types)
        except Unsupported:
            return _whole_fields(types, owner, width, samples, values)
        typ = scalar(width)
        return [f"const {typ} bits = static_cast<{typ}>({expr});",
                f'static_assert(__is_trivially_copyable(::{types.names[owner]}), "object copy");',
                'static_assert(sizeof(*this) == sizeof(bits), "object extent");',
                "__builtin_memcpy(this, &bits, sizeof(bits));"]
    changed = mask(width) ^ keep
    options = [(field, lo, count) for field, lo, count in _fields(types, owner)
               if ((1 << count) - 1) << lo == changed]
    require(len(options) == 1, "ambiguous-bit-field")
    field, lo, count = options[0]
    source = _source(samples, [v >> lo for v in values], count, types=types)
    return [f"this->{field} = {source};"]


def _body(types, owner, samples):
    sample = samples[0]
    require(all(row.selector == sample.selector and
                [s.key for s in row.children] == [s.key for s in sample.children] for row in samples),
            "inconsistent-inline-factory")
    method = sample.method
    props = Declarations()
    name = types.names[owner]
    args = [f"{types.spell(a, props)} input_{i}" for i, a in enumerate(sample.args)]
    lines = []
    if sample.children:
        if method["static"]:
            lines.append(f"::{name} result;")
        for i, child in enumerate(sample.children):
            actuals = []
            for j, spec in enumerate(child.args):
                bits = 8 * types.width(spec)
                values = [c.children[i].values[j] % (1 << bits) for c in samples]
                expr = _source(samples, values, bits, spec)
                actuals.append(f"static_cast<{types.spell(spec, props)}>({expr})")
            prefix = "result." if method["static"] else "this->"
            lines.append(prefix + child.method["selector"] + "(" + ", ".join(actuals) + ");")
        if method["static"]:
            lines.append("return result;")
    else:
        width = types.visible[owner]["size"]
        yes, no = (_assignment(types, owner, width, samples, truth) for truth in (True, False))
        if not sample.selector:
            require(yes == no and yes, "unsupported-bare-effect")
            lines.extend(yes)
        else:
            pred = f'this->{sample.selector}()'
            if not yes:
                pred = "!" + pred
                yes, no = no, yes
            require(yes, "observed-predicate-without-update")
            lines.append(f"if ({pred}) {{")
            lines.extend("    " + x for x in yes)
            if no:
                lines.append("} else {")
                lines.extend("    " + x for x in no)
            lines.append("}")
    result = f"::{name}" if method["static"] else "void"
    return "\n".join([f'inline __attribute__((always_inline)) {result} {name}::{method["selector"]}({", ".join(args)}) {{',
                      *("    " + line for line in lines), "}"])


def lift(builder, index):
    """Combine multiple observations before proposing a shared inline definition."""
    if not hasattr(builder, "factory_image"):
        builder.factory_image = FactoryImage(builder)
    image = builder.factory_image
    group = image.observations.get(index) or image.observe(index)
    owner = "type:{cu:x}:{owner:x}".format(**group[3].method)
    elf_writes.integer_storage(builder.types, owner)
    factory = group[3].key
    groups = [group]
    symbols = {group[1]}
    end = group[0]
    while end < len(builder.rows) and end not in builder.covered:
        nxt = image.observations.get(end)
        if nxt is None:
            break
        if nxt[3].key != factory or nxt[1] in symbols:
            break
        groups.append(nxt)
        symbols.add(nxt[1])
        end = nxt[0]
    methods = defaultdict(list)
    for _, _, _, _, items in groups:
        for item in items:
            methods[item.key].append(item)
    # The same factory can appear before and after unrelated declarations.
    # Pool evidence globally but emit calls only at their original positions.
    declarations = {}
    for key in sorted(methods, key=lambda k: -len(methods[k][0].ref["callChain"])):
        body = _body(builder.types, owner, image.samples.get(key) or methods[key])
        if key in builder.result.inlines:
            require(image.emitted.get(key) == body, "conflicting-inline-factory")
        else:
            declarations[key] = body
    initializers = []
    for _, symbol, var, root, _ in groups:
        args = []
        for val, spec in zip(root.values, root.args):
            typ = builder.types.spell(spec, Declarations())
            args.append(f"static_cast<{typ}>({literal(val, 8).text})")
        typ = "::" + builder.types.names[owner]
        expr = f'{typ}::{root.method["selector"]}({", ".join(args)})'
        if var["type"] != owner:
            expr = elf_writes.embedded_copy(elf_writes.spelling(var), typ, expr)
        initializers.append((symbol, var, expr))
    builder.output.extend(declarations.values())
    image.emitted.update(declarations)
    for args in initializers:
        elf_writes.define(builder, *args)
    builder.result.inlines.update(methods)
    builder.result.ranges.extend(list(g[3].span) for g in groups)
    return end
