"""Reconstruct inlined pointer/length transfers into typed TLS arrays.

Optimizers can scalarize a fixed length while retaining a variable length
copy, and split both inline ranges across the same weak-initializer CFG.
Use only DWARF argument locations and actual store/address data flow.
"""
from collections import defaultdict
from dataclasses import dataclass

from iced_x86 import FlowControl as F, Mnemonic as M, OpKind as K, Register as R, RegisterExt

from forensics.constraints import VOLATILE
from init_evidence import IMMEDIATES
from synthesis import elf_accessors
from synthesis.elf_tls import Path, Term, binding, destination, publish, reg_number, signature
from synthesis.elf_types import canonical, require


def regions(state):
    fn = state.fn
    if not fn.types.tls or not getattr(fn, "receiver", None):
        return {}
    grouped = defaultdict(list)
    for key, instance in fn.types.instances[fn.node["id"]]:
        if len(instance["ranges"]) > 1 and not instance.get("landingPads"):
            for lo, hi in instance["ranges"]:
                grouped[key].append((lo, hi, instance))
    result = {}
    for key, rows in grouped.items():
        if not rows:
            continue
        rows.sort(key=lambda item: item[:2])
        if not any(ins.segment_prefix == R.FS and rows[0][0] <= ins.ip < rows[-1][1]
                   for ins in state.instructions.values()):
            continue
        if all(left[1] == right[0] for left, right in zip(rows, rows[1:])):
            start = rows[0][0]
            if start not in result:
                result[start] = key, rows
            else:
                result[start] = None
    return {lo: row for lo, row in result.items() if row}


@dataclass(frozen=True)
class Transfer:
    instance: str
    symbol: str
    displacement: int
    index: str
    width: int
    source: Term
    length: Term


class CopyPath(Path):
    def __init__(self, state, registers, initialized, rows):
        super().__init__(state, registers, initialized)
        self.rows = rows
        self.pending = None

    def read(self, reg):
        old = self.regs.get(reg_number(reg))
        width = RegisterExt.size(reg)
        if old and old.kind == "input" and old.width >= width:
            return Term(old.kind, old.value, width)
        return super().read(reg)

    def location(self, pc):
        hits = [ref["instance"] for lo, hi, ref in self.rows if lo <= pc < hi]
        require(len(hits) == 1, "unlocated-copy-effect")
        return hits[0]

    def write_array(self, pc, symbol, index, offset, length, source):
        entry, _ = binding(self.state, symbol)
        require(self.pending is None and index and source.kind == "input"
                and entry["initializer"] == self.guard
                and self.hooks == ([self.guard] if self.initialized else []), "unconfirmed-copy-guard")
        self.hooks.clear()
        extent = length.value if length.kind == "constant" else 1
        self.pending = Transfer(self.location(pc), symbol, offset, index, extent, source, length)

    def store(self, ins):
        symbol, index, offset, width = self.address(ins)
        if index is not None:
            require(ins.op1_kind == K.REGISTER, "unbound-inline-copy")
            value = self.read(ins.op1_register)
            require(value.width == width, "copy-width-conflict")
            self.write_array(ins.ip, symbol, index, offset, Term("constant", width, 8), value)
            return
        transfer = require(self.pending, "unpaired-tls-update")
        require(transfer.instance == self.location(ins.ip) and symbol == transfer.index and not offset
                and ins.op1_kind == K.REGISTER, "different-copy-index")
        update = self.read(ins.op1_register)
        amount = transfer.length
        delta = amount.value if amount.kind == "constant" else Term("input", amount.value, amount.width)
        require(update == Term("add", (symbol, delta), width), "different-copy-length")
        super().store(ins)
        self.effects[-1] = transfer
        self.pending = None

    def lea(self, ins):
        require(not ins.segment_prefix and ins.memory_index_scale == 1 and ins.memory_base,
                "unknown-copy-address")
        inputs = [require(self.regs.get(reg_number(reg)), "unknown-copy-input")
                  for reg in (ins.memory_base, ins.memory_index) if reg]
        index = [v for v in inputs if v.kind == "load"]
        require(len(index) == 1, "ambiguous-copy-index")
        item, = index
        inputs.remove(item)
        off = ins.memory_displacement
        if not inputs:
            return Term("add", (item.value, off % (1 << (8 * item.width))), item.width)
        other, = inputs
        if other.kind == "address":
            require(item.extended, "incomplete-address-index")
            return Term("element", (other.value, item.value, off), 8)
        require(other.kind == "input" and other.width >= item.width and not off,
                "unexpected-copy-delta")
        return Term("add", (item.value, Term("input", other.value, item.width)), item.width)

    def transfer(self, ins):
        if (ins.flow_control in (F.CALL, F.INDIRECT_CALL) and self.state.callee(ins, False) == "memcpy"
                and "memcpy" not in self.state.data.defined):
            target, source, count = (self.read(r) for r in (R.RDI, R.RSI, R.RDX))
            require(target.kind == "element" and count.kind == "input" and source.kind == "input"
                    and source.width == 8, "unclassified-bulk-copy")
            symbol, index, offset = target.value
            self.write_array(ins.ip, symbol, index, offset, count, source)
            self.changed.update(VOLATILE)
            for reg in VOLATILE:
                self.regs.pop(reg, None)
            self.flags = False
            return
        if ins.mnemonic == M.LEA:
            self.put(ins.op0_register, self.lea(ins))
            return
        if (ins.mnemonic == M.MOV and ins.op1_kind == K.MEMORY and ins.segment_prefix == R.FS
                and not ins.memory_base and not ins.memory_index and not ins.memory_displacement
                and RegisterExt.is_gpr64(ins.op0_register)):
            self.put(ins.op0_register, Term("thread", None, 8))
            return
        if ins.mnemonic == M.ADD and ins.op0_kind == K.REGISTER:
            dest = ins.op0_register
            left = self.regs.get(reg_number(dest))
            if left and left.kind == "thread":
                right = self.load(ins) if ins.op1_kind == K.MEMORY else self.read(ins.op1_register)
                require(right.kind == "offset", "unexpected-thread-offset")
                self.put(dest, Term("address", right.value, 8))
                self.flags = False
                return
            if left and left.kind == "element" and ins.op1_kind in IMMEDIATES:
                symbol, index, disp = left.value
                self.put(dest, Term("element", (symbol, index, disp + ins.immediate(1)), 8))
                self.flags = False
                return
        super().transfer(ins)


def inputs(state):
    result = {}
    for reg, value in state.regs.items():
        if not value:
            continue
        if value.kind == "tls-offset":
            result[reg] = Term("offset", value.text, 8)
        elif value.tls_origin and value.tls_origin[1] == state.memory_version:
            symbol = value.tls_origin[0]
            _, spec = binding(state, symbol)
            if spec.get("encoding") == 7 and value.kind == "number":
                width = state.fn.types.width(spec)
                result[reg] = Term("load", symbol, width, value.width >= width and value.zero_upper)
        elif value.kind in ("number", "pointer") and value.constant is None:
            result[reg] = Term("input", reg, value.width)
    return result


def arguments(state, transfer, ref, params, data_pos, size_pos, source):
    from synthesis.elf_expressions import scalar
    length = transfer.length
    values = {}
    if length.kind == "constant":
        require(source.kind == "number" and source.width >= length.value
                and length.value in (1, 2, 4, 8)
                and any(a["position"] == size_pos and a["count"] == len(params)
                        and a["value"] == length.value for a in ref.get("constantArguments", ())),
                "unproven-fixed-copy")
        name = state.fresh("copy")
        typ = scalar(length.value)
        state.body.append(f"{typ} {name} = static_cast<{typ}>({source.text});")
        values[data_pos], values[size_pos] = "&" + name, str(length.value)
    else:
        require(source.kind == "pointer" and length.kind == "input"
                and length.width == state.fn.types.width(params[size_pos]), "unknown-variable-copy")
        for pos, reg in ((data_pos, transfer.source.value), (size_pos, length.value)):
            locations = {a["register"] for a in ref.get("registerArguments", ())
                         if a["position"] == pos and a["count"] == len(params)}
            require(locations == {elf_accessors.DWARF_GPRS.index(reg)}, "unconfirmed-copy-formal")
        count = state.regs[length.value]
        require(count.kind == "number" and count.width >= length.width, "inconsistent-copy-size")
        typ = state.fn.types.spell(params[size_pos], state.fn.props)
        values[data_pos] = source.text
        values[size_pos] = f"static_cast<{typ}>({count.text})"
    return ", ".join(values[i] for i in range(len(params)))


def lift(state, start):
    identifier, rows = state.copy_regions[start]
    method, params = signature(state, identifier)
    sources = [i for i, p in enumerate(params) if canonical(p) == ["pointer_type", "const_type"]
               and not p.get("record") and not p.get("typeRef")]
    lengths = [i for i, p in enumerate(params) if not canonical(p) and p.get("encoding") == 7]
    require(len(sources) == len(lengths) == 1 and set(sources+lengths) == set(range(len(params))),
            "not-a-pointer-length-copy")
    data_pos, size_pos = sources[0], lengths[0]
    registers = inputs(state)
    end = rows[-1][1]
    paths = [CopyPath(state, registers, flag, rows).run(start, end) for flag in (False, True)]
    left, right = paths
    require(left.effects == right.effects and left.guard == right.guard and not left.pending and not right.pending
            and left.visited | right.visited == {p for p in state.instructions if start <= p < end},
            "unequal-inline-copy-paths")
    require(not any(start < i.near_branch_target < end and not start <= i.ip < end
                    for i in state.instructions.values()
                    if i.flow_control in (F.CONDITIONAL_BRANCH, F.UNCONDITIONAL_BRANCH)), "inline-copy-side-entry")
    refs = {ref["instance"]: ref for _, _, ref in rows}
    require(len(refs) == len(left.effects) and refs.keys() == {e.instance for e in left.effects},
            "unaccounted-inline-copy")
    for transfer in left.effects:
        target, cursor = destination(state, transfer)
        lines = [f"__builtin_memcpy(&{target}, input_{data_pos}, input_{size_pos});",
                 f"{cursor} += input_{size_pos};"]
        publish(state, identifier, method, params, lines)
        args = arguments(state, transfer, refs[transfer.instance], params, data_pos, size_pos,
                         state.regs[transfer.source.value])
        state.body.append(f'this->{method["selector"]}({args});')
    for reg in left.changed | right.changed:
        state.regs.pop(reg, None)
    state.zero_vectors = frozenset()
    state.flags = state.comparison = state.flag_conditions = state.last_assignment = None
    state.memory_version += 1
    return end
