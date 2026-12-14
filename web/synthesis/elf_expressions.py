"""Small typed expression lifter for x86-64 SysV ELF definitions.

A candidate is derived from decoded operations and their data flow. There are
no position-dependent recognizers or emitted machine instructions. Unknown
state, effects and unsupported control flow are declined, leaving the ordinary
decompiler/model pipeline available. The target object remains authoritative.
"""

from copy import copy
from dataclasses import dataclass, replace
from itertools import count
from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, FlowControl, MemorySizeExt, Mnemonic as M, OpKind, Register as R, RegisterExt

from dwarf_header_gen import wrapped
from forensics import flow_joins, itanium
from forensics.constraints import ARGS, VOLATILE
from init_evidence import Addresses, IMMEDIATES
from synthesis import elf_accessors, elf_bulk, elf_calls, elf_inline_effects, elf_layout, elf_loops, elf_virtuals
from synthesis import elf_branches, elf_guarded_imports, elf_selections
from synthesis import elf_fp, elf_receiver, elf_record_args, elf_scalar_inlines, elf_tls, elf_tls_copies, elf_tls_invoke
from synthesis.elf_types import Function, Types, Unsupported, canonical, is_void, require


@dataclass(frozen=True)
class Value:
    text: str
    width: int
    kind: str = "number"
    constant: int | None = None
    spec: dict | None = None
    member: tuple | None = None
    induction: tuple | None = None
    scaled: tuple | None = None
    zero_upper: bool = False
    source_field: tuple | None = None
    read_version: int | None = None
    address_of: tuple | None = None
    literal_text: str | None = None
    tls_origin: tuple | None = None
    spill_width: int | None = None
    arithmetic_result: bool = False


def literal(value, width):
    value &= (1 << (8 * width)) - 1
    return Value(str(value) + ("ULL" if width == 8 else "U"), width, constant=value)


def scalar(width, signed=False):
    typ = {1: "char", 2: "short", 4: "int", 8: "long long"}.get(width)
    return ("signed " if signed else "unsigned ") + require(typ, "scalar-width")


def numeric(v, width, signed=False):
    require(v.kind == "number", "non-scalar-expression")
    require(v.width >= width, "undefined-upper-bits")
    return f"(({scalar(width, signed)})({v.text}))"


def gpr(reg):
    require(RegisterExt.is_gpr(reg) and reg not in {R.AH, R.BH, R.CH, R.DH}, "non-gpr")
    return RegisterExt.full_register(reg)


def displacement(ins):
    n = ins.memory_displacement
    return n - (1 << 64) if n >> 63 else n


def compare(left, right, relation, signed=False):
    w = left.width
    if left.kind == "pointer" and (right.constant == 0 or right.kind == "pointer"):
        require(relation in ("==", "!="), "ordered-pointer")
        expr = f"{left.text} {relation} {right.text if right.kind == 'pointer' else '0'}"
    else:
        expr = f"{numeric(left, w, signed)} {relation} {numeric(right, w, signed)}"
    return Value(f"({expr})", 1)


CONDITIONS = {
    M.SETE: ("==", False), M.SETNE: ("!=", False), M.SETA: (">", False), M.SETB: ("<", False),
    M.SETAE: (">=", False), M.SETBE: ("<=", False), M.SETG: (">", True), M.SETL: ("<", True),
    M.SETGE: (">=", True), M.SETLE: ("<=", True),
    M.SETS: ("<", True), M.SETNS: (">=", True),
}
BRANCHES = {
    M.JE: M.SETE, M.JNE: M.SETNE, M.JA: M.SETA, M.JB: M.SETB,
    M.JAE: M.SETAE, M.JBE: M.SETBE, M.JG: M.SETG, M.JL: M.SETL,
    M.JGE: M.SETGE, M.JLE: M.SETLE, M.JS: M.SETS, M.JNS: M.SETNS,
}
CONDITIONAL_MOVES = {
    M.CMOVE: M.SETE, M.CMOVNE: M.SETNE, M.CMOVA: M.SETA, M.CMOVB: M.SETB,
    M.CMOVAE: M.SETAE, M.CMOVBE: M.SETBE, M.CMOVG: M.SETG, M.CMOVL: M.SETL,
    M.CMOVGE: M.SETGE, M.CMOVLE: M.SETLE, M.CMOVS: M.SETS, M.CMOVNS: M.SETNS,
}
BINARY = {M.ADD: "+", M.SUB: "-", M.XOR: "^", M.OR: "|", M.AND: "&", M.IMUL: "*",
          M.SHL: "<<", M.SHR: ">>", M.SAR: ">>"}


class Machine:
    def __init__(self, fn, data, unit):
        self.fn = fn
        self.data = data
        self.regs = {}
        self.fp = {}
        self.zero_vectors = frozenset()
        self.active = None
        self.position = {}
        self.stack = {}
        self.slots = {}
        self.incoming = elf_record_args.incoming(fn)
        self.frame = None
        self.frame_storage = None
        self.sp = 0
        self.loop = None
        self.exits = set()
        self.stopped_at = None
        self.merge_regions = True
        self.results = elf_calls.Results()
        self.memory_version = 0
        self.last_assignment = None
        # Forked blocks can retain register values referring to their
        # enclosing scope. They must share a function-wide name allocator.
        self.names = count()
        self.end = fn.node["address"] + fn.node["size"]
        self.flags = None
        self.flag_conditions = None
        self.comparison = None
        self.equality = None
        self.body = []
        self.invocations = {}
        self.tls_live = None
        self.tls_pending = ()
        self.finished = False
        self.sites = {int(s["pc"], 16): s for k in ("calls", "tails")
                      for s in unit.get("callEvidence", {}).get(k, ())}
        args = list(zip(fn.args, fn.variables, strict=True))
        if fn.receiver:
            args.insert(0, (fn.receiver, "this"))
        if any(elf_fp.width(s) for s, _ in args):
            general = []
            vectors = 0
            for spec, name in args:
                if size := elf_fp.width(spec):
                    require(vectors < 8, "floating-stack-argument")
                    self.fp[R.XMM0 + vectors] = elf_fp.scalar_words(elf_fp.Scalar(name, size))
                    vectors += 1
                else:
                    require(fn.types.simple(spec) and len(general) < len(ARGS), "mixed-aggregate-argument")
                    general.append((spec, name))
            args = general
        if (not fn.types.cpp and hasattr(fn, "signatures") or fn.types.cpp
                and all(fn.types.simple(spec) for spec, _ in args)):
            for i, (spec, name) in enumerate(args[len(ARGS):]):
                require(fn.types.simple(spec), "non-scalar-stack-argument")
                kind = "pointer" if spec["indirect"] else "number"
                self.slots[8 + 8*i] = Value(name, fn.types.width(spec), kind, spec=spec)
        for reg, (spec, name) in zip(ARGS, args):
            if not elf_layout.integer_object(fn.types, spec):
                # Do not assume that subsequent parameters are in integer
                # registers after an aggregate with unclassified ABI.
                break
            mods = canonical(spec)
            if spec["indirect"] and mods[0] != "pointer_type":
                break
            kind = "pointer" if spec["indirect"] else "number" if fn.types.simple(spec) else "object"
            self.regs[reg] = Value(name, fn.types.width(spec), kind, spec=spec)
        self.receiver_value = self.regs.get(ARGS[0]) if fn.receiver else None

    def bits(self, value):
        if value.kind != "object":
            return value
        require(value.spec and elf_layout.integer_object(self.fn.types, value.spec)
                and value.width == self.fn.types.width(value.spec), "unproved-object-representation")
        self.copyable(value.spec)
        name = self.fresh("representation")
        self.body.extend([f"{scalar(value.width)} {name};",
                          f"__builtin_memcpy(&{name}, &({value.text}), sizeof({name}));"])
        return Value(name, value.width, zero_upper=value.zero_upper)

    def copyable(self, spec):
        """Require the reconstructed compiler type to admit representation copies."""
        typ = self.fn.types.spell(spec, self.fn.props)
        if self.fn.types.cpp:
            self.fn.props.records[("copy", typ)] = (
                f'static_assert(__is_trivially_copyable({typ}), "object representation");')
        return typ

    def get(self, reg):
        value = require(self.regs.get(gpr(reg)), "unknown-register")
        if self.loop:
            self.loop.use(gpr(reg), value)
        width = RegisterExt.size(reg)
        if value.constant is not None:
            require(value.width >= width, "undefined-register-bits")
            return literal(value.constant, width)
        if value.width < width and value.zero_upper and value.kind == "number":
            return replace(value, text=numeric(value, 4), width=8, zero_upper=False)
        if value.width <= width:
            return value
        if value.kind == "object" and self.active and self.fn.types.cpp:
            # A subregister can be an exact field of an aggregate passed
            # in a single INTEGER register, including inherited fields.
            spec = dict(value.spec, indirect=True, modifiers=["pointer_type", *value.spec["modifiers"]])
            ptr = Value(f"&({value.text})", 8, "pointer", spec=spec)
            try:
                field = self.data.access(self.fn, ptr, 0, width, None, 1, False)
            except Unsupported:
                pass
            else:
                if field.kind == "number":
                    return elf_accessors.read(self, self.active, field)
        return Value(numeric(self.bits(value), width), width)

    def put(self, reg, value):
        width = RegisterExt.size(reg)
        old = self.regs.get(gpr(reg))
        if (width < 4 and old and old.width > width and old.kind == value.kind == "number"
                and value.width >= width):
            # Writing an 8- or 16-bit subregister keeps the old upper
            # bits. A 32-bit definition, in contrast, zero extends.
            mask = ((1 << (old.width * 8)) - 1) ^ ((1 << (width * 8)) - 1)
            if old.constant is not None and value.constant is not None:
                merged = literal((old.constant & mask) | (value.constant & ~mask), old.width)
            else:
                merged = Value(f"(({numeric(old, old.width)} & {literal(mask, old.width).text}) | "
                               f"{numeric(value, width)})", old.width, zero_upper=old.zero_upper)
            self.regs[gpr(reg)] = merged
            return
        if value.constant is not None:
            value = literal(value.constant, width)
            if width == 4:
                value = literal(value.constant, 8)
        elif width < value.width:
            value = Value(numeric(self.bits(value), width), width)
        if width == value.width == 4:
            value = replace(value, zero_upper=True)
        self.regs[gpr(reg)] = value

    def read(self, ins, pos):
        kind = ins.op_kind(pos)
        if kind == OpKind.REGISTER:
            return self.get(ins.op_register(pos))
        if kind in IMMEDIATES:
            return literal(ins.immediate(pos), RegisterExt.size(ins.op0_register)
                           if ins.op0_kind == OpKind.REGISTER else MemorySizeExt.size(ins.memory_size))
        if kind == OpKind.MEMORY:
            value = elf_accessors.read(self, ins, self.memory(ins))
            if value.source_field:
                value = replace(value, read_version=self.memory_version)
            if value.kind == "byte-span":
                name = self.fresh("load")
                from synthesis import elf_c
                ptr = bool(value.spec and value.spec.get("indirect"))
                typ = elf_c.spelling(value.spec) if ptr else scalar(value.width)
                self.body.extend([f"{typ} {name};",
                                  f"__builtin_memcpy(&{name}, {value.text}, sizeof({name}));"])
                return Value(name, value.width, "pointer" if ptr else "number", spec=value.spec)
            if (self.fn.types.cpp and value.kind in ("pointer", "number", "object")
                    and (value.tls_origin or value.member and ins.mnemonic == M.MOV)):
                # Keep the value at the load, not an lvalue that is read
                # again after stores through another pointer or a call.
                # Each use of a TLS lvalue may also run its initializer.
                name = self.fresh("load")
                if value.kind == "object":
                    self.copyable(value.spec)
                self.body.append(f"auto {name} = {value.text};")
                return replace(value, text=name)
            if (not self.fn.types.cpp and hasattr(self.fn, "signatures") and value.spec
                    and value.kind in ("pointer", "number")):
                # A field can be overwritten before this load is consumed.
                from synthesis import elf_c
                name = self.fresh("load")
                self.body.append(f"{elf_c.spelling(value.spec)} {name} = {value.text};")
                return replace(value, text=name)
            return value
        raise Unsupported("unknown-operand")

    def memory(self, ins, address=False):
        if self.fn.types.tls and ins.segment_prefix == R.FS and not address:
            return elf_tls.access(self, ins)
        require(not ins.segment_prefix, "segmented-memory")
        if ins.is_ip_rel_memory_operand:
            return self.data.reference(self.fn, ins.ip_rel_memory_address, address, MemorySizeExt.size(ins.memory_size))
        require(ins.memory_base, "absolute-memory")
        if not address and (slot := self.stack_offset(ins)) is not None:
            if self.frame_storage:
                if value := self.frame_storage.view(slot, MemorySizeExt.size(ins.memory_size)):
                    return value
            value = require(self.slots.get(slot), "unresolved-stack-read")
            size = MemorySizeExt.size(ins.memory_size)
            if (ins.mnemonic == M.MOV and ins.op0_kind == OpKind.REGISTER
                    and value.spill_width and value.width <= size <= value.spill_width):
                # Reconstitute the low, defined portion of a spilled ABI
                # argument. The larger reload did not define the other bits.
                return replace(value, spill_width=None)
            require(size == value.width, "partial-stack-read")
            return value
        base = self.get(ins.memory_base)
        index = self.get(ins.memory_index) if ins.memory_index else None
        off = displacement(ins)
        width = MemorySizeExt.size(ins.memory_size)
        if self.fn.types.cpp and not index and not address and width == 8 and ins.mnemonic == M.MOV:
            if interface := elf_receiver.load(self, base, off):
                return interface
            if virtual := elf_virtuals.load(self, base, off):
                return virtual
        if index and index.kind in ("strings", "array") and ins.memory_index_scale == 1:
            base, index = index, base
        if base.kind == "strings" and not address and hasattr(self.fn, "table_lookup"):
            require(index and index.kind == "number" and not off and width == 8, "array-element-address")
            stride = width // ins.memory_index_scale
            if stride > 1:
                require(self.loop and index.induction, "unknown-array-scale")
                self.loop.aligned(index, stride)
            value = self.fn.table_lookup(ins, base, index, stride, self.data, self.loop)
            # One indexed load feeds all users of this register. Expanding
            # the inlined lookup separately at each user can replicate its
            # switch in successor blocks and change later inlining costs.
            name = self.fresh("lookup")
            self.body.append(f"const auto {name} = {value.text};")
            return replace(value, text=name)
        if base.kind == "number" and address and (not index or index.kind == "number"):
            w = RegisterExt.size(ins.op0_register)
            # The low bits of a scaled sum depend only on the same
            # low bits of both inputs. A narrow ABI argument may reach
            # LEA directly, without defining the high bits of its GPR.
            w = min(w, base.width, index.width if index else w)
            expression = numeric(base, w)
            if index:
                expression += f" + {numeric(index, w)} * {ins.memory_index_scale}U"
            if off:
                expression += " + " + literal(off, w).text
            return Value("(" + expression + ")", w)
        return self.data.access(self.fn, base, off, width, index, ins.memory_index_scale, address)

    def stack_offset(self, ins):
        if ins.memory_index or ins.segment_prefix:
            return None
        if ins.memory_base == R.RSP:
            return self.sp + displacement(ins)
        if ins.memory_base == R.RBP and self.frame is not None:
            return self.frame + displacement(ins)

    def binary(self, ins):
        dest = ins.op0_register
        memory = ins.op0_kind == OpKind.MEMORY
        width = MemorySizeExt.size(ins.memory_size) if memory else RegisterExt.size(dest)
        require(width in (1, 2, 4, 8), "arithmetic-width")
        if not memory and ins.mnemonic in (M.XOR, M.SUB) and ins.op1_kind == OpKind.REGISTER and dest == ins.op1_register:
            return literal(0, width)
        if ins.mnemonic in (M.NOT, M.NEG):
            v = self.bits(self.read(ins, 0))
            op = "~" if ins.mnemonic == M.NOT else "-"
            return Value(f"(({scalar(width)})({op}{numeric(v, width)}))", width)
        if ins.mnemonic in (M.INC, M.DEC):
            a, b = self.read(ins, 0), literal(1, width)
            op = "+" if ins.mnemonic == M.INC else "-"
        else:
            lhs = 1 if ins.op_count == 3 and ins.mnemonic == M.IMUL else 0
            a, b = self.read(ins, lhs), self.read(ins, lhs+1)
            op = BINARY[ins.mnemonic]
        if op == "+" and b.kind == "pointer" and a.kind == "number":
            a, b = b, a
        if (op == "-" and width == 8 and a.kind == b.kind == "pointer" and self.fn.types.cpp
                and all(v.spec and canonical(v.spec) in (["pointer_type"], ["pointer_type", "const_type"])
                        for v in (a, b))):
            # The decoded subtraction computes a byte distance even if a
            # later scalar operation scales it by the size of an element.
            casts = [f"static_cast<const unsigned char *>(static_cast<const void *>({v.text}))"
                     for v in (a, b)]
            return Value(f"({casts[0]} - {casts[1]})", width)
        if a.kind == "pointer" and op in ("+", "-"):
            if (a.spec and width == 8 and canonical(a.spec) in (["pointer_type"], ["pointer_type", "const_type"])
                    and a.spec.get("size") == 1 and a.spec.get("encoding") in (6, 8)):
                return Value(f"({a.text} {op} {numeric(b, width, True)})", width, "pointer", spec=a.spec)
            if b.constant is not None:
                return self.data.access(self.fn, a, b.constant if op == "+" else -b.constant, 0, None, 1, True)
        if op == "+" and width == 8 and "array" in (a.kind, b.kind):
            base, index = (a, b) if a.kind == "array" else (b, a)
            return self.data.array_address(base, index)
        a, b = self.bits(a), self.bits(b)
        if op in ("<<", ">>"):
            # x86 masks CL before the shift. Avoid undefined C shifts and
            # the signed promotion of a narrow left operand to int.
            mask = 63 if width == 8 else 31
            if b.constant is not None:
                b = literal(b.constant & mask, width)
            else:
                b = Value(f"({numeric(b, 1)} & {mask}U)", width)
            if width < 4:
                lhs = numeric(a, width, ins.mnemonic == M.SAR)
                if ins.mnemonic != M.SAR:
                    lhs = f"((unsigned int){lhs})"
                return Value(f"(({scalar(width)})({lhs} {op} {b.text}))", width)
        scaled = None
        if op in ("*", "<<") and b.constant is not None and width == 8:
            factor = b.constant if op == "*" else 1 << b.constant
            scaled = (numeric(a, width), factor)
        step = None
        if a.induction and b.constant is not None and op in ("+", "-") and a.width == width:
            reg, offset = a.induction
            step = reg, offset + (b.constant if op == "+" else -b.constant)
        left = numeric(a, width, ins.mnemonic == M.SAR)
        if width < 4 and op == "*":
            left = f"((unsigned int){left})"
        expression = f"({left} {op} {numeric(b, width)})"
        if width < 4:
            expression = f"(({scalar(width)}){expression})"
        return Value(expression, width, induction=step, scaled=scaled)

    def arithmetic(self, ins):
        """Keep the result used for flag tests identical to the stored value."""
        value = self.binary(ins)
        op = ins.mnemonic
        if ins.op0_kind == OpKind.MEMORY:
            require(value.kind == "number", "non-scalar-read-modify-write")
            name = self.fresh("update")
            self.body.append(f"{scalar(value.width)} {name} = {value.text};")
            value = Value(name, value.width)
            self.store(ins, value)
        else:
            require(ins.op0_kind == OpKind.REGISTER, "arithmetic-destination")
            if self.fn.types.cpp and value.kind == "number" and value.constant is None:
                value = replace(value, arithmetic_result=True)
            self.put(ins.op0_register, value)
        if op == M.NOT:
            return
        self.flags = self.comparison = self.flag_conditions = None
        if value.kind != "number":
            return
        if op in (M.ADD, M.SUB, M.INC, M.DEC, M.NEG):
            # The sign and zero bits describe the truncated result. Carry
            # and overflow cannot be inferred by comparing it with zero.
            self.flag_conditions = (M.SETE, M.SETNE, M.SETS, M.SETNS)
        elif op in (M.SAR, M.SHL, M.SHR) and ins.op1_kind in IMMEDIATES:
            # A zero effective shift preserves the previous flags.
            # Only a nonzero count defines SF and ZF from this result.
            if not ins.immediate(1) & (63 if value.width == 8 else 31):
                return
            self.flag_conditions = (M.SETE, M.SETNE, M.SETS, M.SETNS)
        elif op not in (M.AND, M.OR, M.XOR):
            return
        self.flags = value, literal(0, value.width)

    def result(self, value):
        if hasattr(self.fn, "observe_return"):
            if (self.fn.result.get("size") == 8 and not self.fn.result["indirect"]
                    and value.kind == "number" and value.width == 4 and value.zero_upper):
                value = replace(value, text=numeric(value, 4), width=8, zero_upper=False)
            self.fn.observe_return(value)
        spec = self.fn.result
        width = self.fn.types.width(spec)
        if value.kind == "object":
            require(not spec["indirect"] and value.spec.get("record") == spec.get("record") and
                    value.width == width and elf_layout.integer_object(self.fn.types, spec),
                    "aggregate-return-abi")
            return value.text
        require(self.fn.types.simple(spec) and value.width >= width, "unsupported-result")
        if spec.get("indirect"):
            require(value.kind == "pointer" or value.constant == 0, "unknown-pointer-return")
            return value.text if value.kind == "pointer" else "0"
        require(value.kind == "number", "unexpected-return-class")
        expr = value.text
        if value.constant is not None:
            exact = value.constant & ((1 << (width * 8)) - 1)
            if spec.get("encoding") == 2:
                require(exact in (0, 1), "invalid-bool")
                return ("true" if exact else "false") if self.fn.types.cpp else str(exact)
            if spec.get("encoding") in (5, 6) and exact >= (1 << (8 * width - 1)):
                exact -= 1 << (8 * width)
            expr = str(exact) if -(1 << 63) < exact < (1 << 63) else literal(exact, width).text
        if spec.get("record"):
            return f"static_cast<{self.fn.ret}>({expr})" if self.fn.types.cpp else f"({self.fn.ret})({expr})"
        return expr

    def callee(self, ins, tail):
        site = self.sites.get(ins.ip)
        require(site and tail == (site["kind"] == "tail"), "unresolved-callee")
        if site["encoding"] == "direct" and hasattr(self.fn, "signatures"):
            matches = [key for key, sig in self.fn.signatures.items()
                       if sig.node["address"] == ins.near_branch_target]
            require(len(matches) == 1, "ambiguous-direct-c-callee")
            return matches[0]
        if site["encoding"] in ("got", "plt", "direct"):
            return site["target"]
        if site["encoding"] == "indirect" and ins.op0_kind == OpKind.REGISTER:
            operand = self.get(ins.op0_register)
            require(operand.kind == "callee", "unbound-call-register")
            return operand.text
        raise Unsupported("unresolved-call-target")

    def receiver(self, symbol, abi, formals, result, *, observed=False):
        path, leaf = abi["name"][:-1], abi["name"][-1]
        types = self.fn.types
        receiver = self.get(ARGS[0])
        require(receiver.kind in ("pointer", "receiver-address") and receiver.spec and receiver.spec.get("record"),
                "unresolved-receiver")
        target = tuple(receiver.spec["name"].split("::"))
        owner = receiver.spec["record"]
        if path != target:
            require(self.fn.surface and receiver.text == "this" and owner == self.fn.owner,
                    "unrelated-callee-receiver")
            elf_layout.ensure_record(self.fn, owner)
            record = self.fn.props.layouts[target]
            require(record.get("parent") == path, "unconfirmed-base-call")
        method = types.imports.get(symbol)
        if method:
            named = "type:{cu:x}:{owner:x}".format(**method)
            require(not method["static"] and named in types.names and
                    tuple(types.nodes[named]["qualified"].split("::")) == path,
                    "unresolved-member-import")
        elif observed or receiver.kind == "receiver-address":
            require(path == target and (path[:-1] in types.namespaces or path in self.fn.props.nested),
                    "unavailable-method-namespace")
            suffix = (" const" if abi["cv"] & 1 else "") + (" volatile" if abi["cv"] & 2 else "")
            suffix += {0: "", 1: " &", 2: " &&"}[abi["ref"]]
            self.fn.props.declare(path, f"{result} {leaf}({', '.join(formals) or 'void'}){suffix};")
        else:
            require(self.fn.surface and self.fn.receiver and target == self.fn.path[:-1]
                    and not abi["cv"] and not abi["ref"] and
                    (path == target or path in self.fn.props.layouts), "missing-member-declaration")
            self.fn.props.declare(path, f"{result} {leaf}({', '.join(formals) or 'void'});")
        return f"({receiver.text})->{leaf}"

    def call(self, ins, tail):
        if not tail and elf_receiver.dispatch(self, ins):
            return
        if self.fn.types.cpp and elf_virtuals.dispatch(self, ins, tail):
            return
        if not tail and ins.ip in self.callback_inputs and self.sites.get(ins.ip, {}).get("encoding") == "indirect":
            from synthesis import elf_c
            if elf_c.callback(self, ins):
                return
        symbol = self.callee(ins, tail)
        if elf_calls.dispatch(self, symbol, ins, tail):
            return
        types = self.fn.types
        abi = types.import_abi(symbol)
        require(abi and abi["name"] and types.cpp, "unknown-import-abi")
        path, leaf = abi["name"][:-1], abi["name"][-1]
        require(path and path[0] != "std", "system-or-unscoped-import")
        require(not abi["result"], "templated-import")
        method = types.imports.get(symbol)
        observed = None
        receiver = self.regs.get(ARGS[0])
        if (not method and receiver and receiver.kind in ("pointer", "receiver-address") and receiver.spec
                and receiver.spec.get("record")):
            observed = self.data.method_declaration(receiver.spec["record"], symbol, abi)
        if not method and not observed and path in types.namespaces and path not in types.paths:
            observed = self.data.free_declaration(symbol, abi)
        if method:
            result = self.data.method_result(method)
            declared = elf_accessors.parameters(self.data, method)
            require(len(declared) == len(abi["parameters"]), "mismatched-method-parameters")
        elif observed:
            result = observed[0]
        elif tail:
            result = self.fn.result
        elif symbol in getattr(types, "address_results", ()) or elf_bulk.pointer_use(self, ins.next_ip):
            from synthesis.elf_c import POINTER
            result = POINTER
        elif inferred := elf_calls.consumed_result(self, ins, receiver):
            result = inferred
        else:
            raise Unsupported("unknown-call-result")
        if not method:
            declared = observed[1] if observed else [None] * len(abi["parameters"])
        ret = types.spell(result, self.fn.props)
        formals = ([types.spell(t, self.fn.props) for t in observed[1]] if observed
                   else [types.imported_type(t) for t in abi["parameters"]])
        args, regs = [], ARGS
        if method and method.get("static"):
            owner = "type:{cu:x}:{owner:x}".format(**method)
            require(not abi["cv"] and not abi["ref"] and not method.get("conversion")
                    and method["selector"] == leaf and types.names.get(owner) == "::".join(path),
                    "unconfirmed-static-method")
            callee = "::" + "::".join(abi["name"])
        elif path in types.namespaces and path not in types.paths:
            require(not abi["cv"] and not abi["ref"], "member-qualifiers-on-function")
            self.fn.props.forwards.append(wrapped(path, f"{ret} {leaf}({', '.join(formals) or 'void'});"))
            callee = "::" + "::".join(abi["name"])
        else:
            callee = self.receiver(symbol, abi, formals, ret, observed=bool(observed))
            regs = ARGS[1:]
        require(len(formals) <= len(regs), "stack-call")
        for reg, formal, arg, expected in zip(regs, formals, abi["parameters"], declared):
            value = self.get(reg)
            if arg[0] == "PointerType":
                require(value.kind in ("pointer", "boundary") or value.constant == 0, "non-pointer-argument")
                if value.kind == "boundary":
                    self.data.declare_boundary(self.fn, value, types.imported_type(arg[1]))
                args.append(value.text if value.constant is None else "nullptr")
            elif (expected and expected.get("record") and not canonical(expected)
                  and types.simple(expected) and value.kind == "number"
                  and value.width >= types.width(expected)
                  and tuple(types.nodes[expected["record"]]["qualified"].split("::")) == itanium.qualified(arg)):
                args.append(f"static_cast<{formal}>({value.text})")
            elif (expected and expected.get("record") and value.kind == "number"
                  and types.names.get(expected["record"]) == "::".join(itanium.qualified(arg))
                  and elf_layout.integer_object(types, expected)
                  and elf_layout.integral_representation(types, expected)):
                # A complete scalar representation in a single SysV
                # INTEGER slot, including nested integer unions. Require
                # the actual target type to support bitwise construction.
                typ = self.copyable(expected)
                width = types.width(expected)
                args.append(f"__builtin_bit_cast({typ}, {numeric(value, width)})")
            elif value.spec and value.spec.get("record") and tuple(value.spec["name"].split("::")) == itanium.qualified(arg):
                require(value.kind in ("object", "number"), "incompatible-record-argument")
                args.append(value.text)
            else:
                require(arg[0] == "NameType" and not types.paths.get(itanium.qualified(arg))
                        and value.kind == "number", "unclassified-call-parameter")
                args.append(f"static_cast<{formal}>({value.text})")
        expression = f"{callee}({', '.join(args)})"
        if not tail and types.cpp and (accessor := elf_accessors.pointer_call(self, ins, expression, result)):
            expression, result, ret = accessor
        if tail:
            require(ret == self.fn.ret or is_void(self.fn.result), "tail-call-result")
            self.body.append(("" if is_void(self.fn.result) else "return ") + expression + ";")
            self.finished = True
            return
        self.flags = None
        self.memory_version += 1
        self.last_assignment = None
        for reg in VOLATILE:
            self.regs.pop(reg, None)
        if is_void(result):
            self.body.append(expression + ";")
            return
        require(elf_layout.integer_object(types, result), "unknown-return-abi")
        name = self.fresh("result")
        self.body.append(f"{ret} {name} = {expression};")
        kind = "pointer" if result["indirect"] else "number" if types.simple(result) else "object"
        self.regs[R.RAX] = Value(name, types.width(result), kind, spec=result)

    def fresh(self, role):
        name = f"so2src_{role}_{next(self.names)}"
        while name in self.fn.variables:
            name += "_"
        return name

    def predicate(self, condition):
        """Factor a field predicate only with an original inline instance,
        an actual member declaration and a matching boolean return DIE.
        """
        require(not self.flag_conditions or condition in self.flag_conditions, "unrecovered-arithmetic-flag")
        left, right = self.flags
        relation, signed = CONDITIONS[condition]
        if condition in (M.SETS, M.SETNS) and right.constant != 0:
            width = left.width
            delta = Value(f"({numeric(left, width)} - {numeric(right, width)})", width)
            return compare(delta, literal(0, width), relation, True)
        direct = compare(left, right, relation, signed)
        if self.comparison and relation in ("==", "!=") and left.kind == right.kind == "pointer":
            if expression := elf_accessors.pointer_predicate(self, left, right, self.comparison):
                return Value(("!" if relation == "!=" else "") + expression, 1)
        if not left.member or right.constant is None or not self.comparison:
            return direct
        owner, operand, field, _, position = left.member
        if position is not None:
            return direct
        types = self.fn.types
        start, end = self.comparison
        options = set()
        for lo, hi, identifier in types.scopes.get(self.fn.node["id"], ()):
            if not lo <= start < end <= hi:
                continue
            node = types.nodes[identifier]
            method = types.imports.get(node.get("linkage"))
            if (node["origin"] != "project" or not method or method["static"]
                    or method["parameters"] or "type:{cu:x}:{owner:x}".format(**method) != owner
                    or node["linkage"] in self.data.defined):
                continue
            result = self.data.method_result(method)
            if not result["indirect"] and result.get("encoding") == 2:
                options.add(identifier)
        if len(options) != 1:
            return direct
        identifier, = options
        node = types.nodes[identifier]
        method = types.imports[node["linkage"]]
        # A conditional edge alone does not tell which arm the original
        # caller negated. Use a canonical equality and retain edge polarity
        # at every use. All affected objects are still compared separately.
        invert = relation == "!="
        sub = compare(replace(left, text="this->" + field, member=None), right,
                      "==" if invert else relation, signed)
        body = (f'inline {method["result"]} {node["qualified"]}(){method["qualifiers"]} {{\n'
                f'    return {sub.text};\n}}')
        require(self.fn.props.inlines.setdefault(identifier, body) == body, "conflicting-inline-effects")
        expr = f'({operand}).{method["selector"]}()'
        return Value("!" + expr if invert else expr, 1)

    def store(self, ins, value=None):
        if value is None:
            value = self.read(ins, 1)
        offset = self.stack_offset(ins)
        if value.kind == "frame-guard":
            require(self.frame_storage and offset == self.frame_storage.saved and offset is not None
                    and value.spec is None and MemorySizeExt.size(ins.memory_size) == 8, "unsafe-frame-spill")
            value = replace(value, spec=dict(saved=offset))
        if offset is not None and not (self.frame_storage and self.frame_storage.view(
                offset, MemorySizeExt.size(ins.memory_size))):
            width = MemorySizeExt.size(ins.memory_size)
            # A GPR spill may include unspecified upper bits of a
            # narrow ABI input. Invalidate the whole store, but only
            # publish bytes of the known little-endian low subregister.
            partial = (ins.mnemonic == M.MOV and ins.op1_kind == OpKind.REGISTER
                       and value.kind == "number" and value.width < width
                       and RegisterExt.size(ins.op1_register) == width)
            require(self.sp - 128 <= offset and offset + width <= 0 and (partial or value.width >= width),
                    "unbounded-stack-write")
            for addr, slot in list(self.slots.items()):
                if addr < offset + width and offset < addr + (slot.spill_width or slot.width):
                    del self.slots[addr]
            for addr in self.stack:
                if addr < offset + width and offset < addr + 8:
                    self.stack[addr] = None
            if partial:
                self.slots[offset] = replace(value, spill_width=width)
                return
            if value.constant is not None:
                value = literal(value.constant, width)
            elif value.width != width:
                value = Value(numeric(value, width), width)
            self.slots[offset] = value
            return
        target = self.memory(ins)
        require(target.spec and target.width <= value.width, "unproved-memory-effect")
        self.memory_version += 1
        self.last_assignment = None
        if not self.fn.types.cpp and hasattr(self.fn, "signatures"):
            from synthesis import elf_c
            require(value.kind in ("pointer", "number"), "unsupported-c-assignment")
            if target.kind == "byte-span":
                name = self.fresh("store")
                self.body.extend([f"{scalar(target.width)} {name} = ({scalar(target.width)})({value.text});",
                                  f"__builtin_memcpy({target.text}, &{name}, sizeof({name}));"])
                return
            require(target.kind in ("number", "pointer"), "untyped-c-store")
            self.body.append(f"{target.text} = ({elf_c.spelling(target.spec)})({value.text});")
            return
        if target.kind == "object":
            if (value.kind != "object" or value.spec["record"] != target.spec["record"]
                    or self.fn.types.nodes[target.spec["record"]]["specialMembers"]):
                require(value.kind in ("number", "object") and target.member
                        and elf_layout.integer_object(self.fn.types, target.spec), "unsupported-record-assignment")
                self.copyable(target.spec)
                if value.kind == "object":
                    self.copyable(value.spec)
                source = self.bits(value)
                name = self.fresh("value")
                self.body.extend([f"{scalar(target.width)} {name} = {numeric(source, target.width)};",
                                  f"__builtin_memcpy(&({target.text}), &{name}, sizeof({name}));"])
                if value.width == target.width and "volatile_type" not in canonical(target.spec):
                    self.last_assignment = (value, target)
                return
            expr = value.text
        elif target.kind == "number" and value.kind == "number":
            typename = self.fn.types.spell(target.spec, self.fn.props)
            expr = f"static_cast<{typename}>({value.text})" if self.fn.types.cpp else f"({typename})({value.text})"
        elif target.kind == "pointer" and self.fn.types.cpp and canonical(target.spec)[0] == "pointer_type":
            require(value.kind == "pointer" and value.spec or value.constant == 0, "untyped-pointer-store")
            if value.kind == "pointer" and "volatile_type" not in canonical(target.spec):
                self.last_assignment = value, target
            if expression := elf_accessors.pointer_store(self, target, value, ins):
                self.body.append(expression + ";")
                return
            # Leave cv, inheritance and pointer conversion checks to the
            # target compiler. Never convert a numeric address into a pointer.
            expr = value.text if value.kind == "pointer" else "nullptr"
            if value.kind == "pointer":
                from synthesis import elf_c
                if value.spec == elf_c.POINTER:
                    dest = self.fn.types.spell(target.spec, self.fn.props)
                    expr = f"static_cast<{dest}>({value.text})"
        else:
            raise Unsupported("untyped-memory-effect")
        self.body.append(f"{target.text} = {expr};")

    def fork(self):
        child = copy(self)
        child.regs = self.regs.copy()
        child.fp = self.fp.copy()
        child.stack = self.stack.copy()
        child.slots = self.slots.copy()
        child.body = []
        child.invocations = {}
        return child

    def merge(self, join, predicate, yes, no):
        """Join two incoming scalar states at a proven postdominator.

        Keep values from the parent scope or create a typed local and
        assign it on both paths. Never expose an arm-local name beyond
        its scope or reload a memory expression after an intervening write.
        """
        from synthesis import elf_c
        require(yes.stopped_at == no.stopped_at == join and yes.finished and no.finished,
                "unconfirmed-control-join")
        require((yes.sp, yes.frame, yes.stack, yes.slots) == (no.sp, no.frame, no.stack, no.slots)
                and yes.slots == self.slots and yes.stack == self.stack, "stack-merge")
        self.sp, self.frame = yes.sp, yes.frame
        require(yes.tls_pending == no.tls_pending, "unbalanced-tls-initializers")
        self.tls_pending = yes.tls_pending
        self.memory_version = max(yes.memory_version, no.memory_version)
        self.flags = self.flag_conditions = self.comparison = self.equality = self.last_assignment = None
        self.zero_vectors = yes.zero_vectors & no.zero_vectors
        self.fp = {r: v for r, v in self.fp.items() if yes.fp.get(r) == no.fp.get(r) == v}
        merged = {}
        for reg in sorted(yes.regs.keys() & no.regs.keys()):
            a, b = yes.regs[reg], no.regs[reg]
            if not a or not b:
                continue
            if a == b and (a == self.regs.get(reg) or a.constant is not None):
                merged[reg] = a
                continue
            if reg not in self.live[join]:
                continue
            name = self.fresh("join")
            if a.kind == b.kind == "number":
                width = min(a.width, b.width)
                typ, left, right = scalar(width), numeric(a, width), numeric(b, width)
                merged[reg] = Value(name, width, zero_upper=width == 4 and all(
                    x.zero_upper or x.constant is not None and x.constant < 1 << 32 for x in (a, b)))
            elif (a.kind == b.kind == "pointer" and a.spec and b.spec and
                  (a.spec == b.spec or self.fn.types.cpp and elf_accessors.same_type(a.spec, b.spec))):
                typ = self.fn.types.spell(a.spec, self.fn.props) if self.fn.types.cpp else elf_c.spelling(a.spec)
                left, right = a.text, b.text
                merged[reg] = Value(name, 8, "pointer", spec=a.spec)
            else:
                raise Unsupported("incompatible-register-join")
            self.body.append(f"{typ} {name};")
            yes.body.append(f"{name} = {left};")
            no.body.append(f"{name} = {right};")
        self.regs = merged
        if not yes.body and no.body:
            yes, no = no, yes
            condition = f"!({predicate.text})"
        else:
            condition = predicate.text
        self.body.append(f"if ({condition}) {{")
        self.body.extend("    " + line for line in yes.body)
        if no.body:
            self.body.append("} else {")
            self.body.extend("    " + line for line in no.body)
        self.body.append("}")

    def dispatch_cases(self, branch, instructions, seen, used, remaining, depth):
        """Lift a CFG of distinct equality tests of one unmodified register.

        Either successor can be the equality edge. A join, an operation
        with effects or a change in the compared value ends the chain.
        """
        if self.loop or not self.comparison or self.comparison[1] != branch.ip:
            return False
        root = instructions[self.comparison[0]]
        left, right = self.flags
        if (root.mnemonic != M.CMP or root.op0_kind != OpKind.REGISTER
                or root.op1_kind not in IMMEDIATES or branch.mnemonic not in (M.JE, M.JNE)
                or left.kind != "number" or left.member or left.constant is not None
                or right.constant is None or left.width != RegisterExt.size(root.op0_register)):
            return False
        cases, chain = {}, set()
        code = branch
        while True:
            on_match, other = code.near_branch_target, code.next_ip
            if code.mnemonic == M.JNE:
                on_match, other = other, on_match
            if right.constant in cases or on_match not in instructions or other not in instructions:
                return False
            cases[right.constant] = (on_match, right)
            compare_ins = instructions[other]
            nxt = instructions.get(compare_ins.next_ip)
            if (compare_ins.mnemonic != M.CMP or compare_ins.op0_kind != OpKind.REGISTER
                    or compare_ins.op0_register != root.op0_register or compare_ins.op1_kind not in IMMEDIATES
                    or not nxt or nxt.mnemonic not in (M.JE, M.JNE)):
                break
            if other in seen or other in chain or nxt.ip in seen or nxt.ip in chain:
                return False
            chain.update((other, nxt.ip))
            right = literal(compare_ins.immediate(1), left.width)
            code = nxt
        if not chain or any(dest in chain for dest, _ in cases.values()):
            return False
        used.update(chain)
        seen.update(chain)
        remaining[0] -= len(chain)
        spec = left.spec or {}
        enum = (self.fn.types.cpp and spec.get("record") and self.fn.types.simple(spec)
                and not spec.get("indirect"))
        label = self.fn.types.spell(spec, self.fn.props) if enum else None
        destinations = {dest for dest, _ in cases.values()}
        if (not self.fn.types.cpp and len(destinations) == 1 and other not in destinations
                and self.merge_regions):
            # A set of accepted values with one common continuation.
            # Retain short-circuit order and evaluate the continuation
            # only once. The incoming flags on equal edges may differ.
            accepted = self.fork()
            accepted.flags = accepted.flag_conditions = accepted.comparison = None
            accepted.path(next(iter(destinations)), instructions, seen.copy(), used, remaining, depth+1)
            rejected = self.fork()
            rejected.flags, rejected.comparison = (left, right), None
            rejected.path(other, instructions, seen.copy(), used, remaining, depth+1)
            require(accepted.finished and rejected.finished, "unterminated-membership")
            comparisons = [f"({numeric(left, left.width)} != {operand.text})" for _, operand in cases.values()]
            self.body.append(f'if ({" && ".join(comparisons)}) {{')
            self.body.extend("    " + line for line in rejected.body)
            self.body.append("} else {")
            self.body.extend("    " + line for line in accepted.body)
            self.body.append("}")
            self.finished = True
            return True
        self.body.append(f"switch ({left.text if enum else numeric(left, left.width)}) {{")
        # The decision tree can run in either direction independently
        # of the order in which the case bodies were laid out. Recover
        # source block order from the equality destinations.
        blocks = sorted(cases.items(), key=lambda entry: entry[1][0])
        for value, (dest, operand) in [*blocks, (None, (other, right))]:
            child = self.fork()
            child.flags = (left, operand)
            child.comparison = None
            child.path(dest, instructions, seen.copy(), used, remaining, depth+1)
            require(child.finished, "unterminated-switch")
            case = f"static_cast<{label}>({operand.text})" if label else operand.text
            self.body.append(("default" if value is None else "case " + case) + ": {")
            self.body.extend("    " + line for line in child.body)
            self.body.extend(["    break;", "}"])
        self.body.append("}")
        self.finished = True
        return True

    def path(self, pc, instructions, seen, used, remaining, depth):
        """Structure a bounded region with independent branch states.

        Joins may be emitted in both arms. The compiler can factor them
        again. No block is silently dropped or replaced by a guessed value.
        """
        require(depth <= 10, "branch-depth")
        while not self.finished:
            if pc in self.exits:
                self.stopped_at = pc
                self.finished = True
                return
            require(pc in instructions and pc not in seen, "loop-or-unknown-edge")
            self.position.update(pc=hex(pc), instruction=str(instructions[pc]))
            if pc in self.redirects:
                target, coverage = self.redirects[pc]
                require(remaining[0] >= len(coverage) and coverage.isdisjoint(seen), "repeated-decision")
                remaining[0] -= len(coverage)
                seen.add(pc)
                used.update(coverage)
                pc = target
                continue
            if self.equality:
                end = elf_inline_effects.factor(self, instructions, pc)
                self.equality = None
                if end:
                    while pc < end:
                        require(pc not in seen, "repeated-inline-region")
                        used.add(pc)
                        seen.add(pc)
                        remaining[0] -= 1
                        pc = instructions[pc].next_ip
                    continue
            if pc in self.regions and (self.loop is None or self.loop.nested(pc)):
                loop = elf_loops.Loop(self, pc, self.regions[pc], instructions)
                loop.entered.path(pc, instructions, seen.copy(), used, remaining, depth+1)
                loop.emit(self)
                seen.add(pc)
                pc = instructions[loop.latch].next_ip
                continue
            if (pc in self.import_predicates and (call := elf_guarded_imports.lift(self, pc))
                    or pc in self.invoked_regions and (call := elf_tls_invoke.lift(self, pc))):
                pc, covered = call
                require(not seen.intersection(covered) and remaining[0] >= len(covered),
                        "repeated-inline-call")
                seen.update(covered)
                used.update(covered)
                remaining[0] -= len(covered)
                continue
            end = elf_record_args.factor(self, pc) if pc in self.record_regions else None
            if end and not isinstance(end, int):
                require(not seen.intersection(end.covered) and remaining[0] >= len(end.covered),
                        "repeated-comparison-region")
                seen.update(end.covered)
                used.update(end.covered)
                remaining[0] -= len(end.covered)
                end.render(self, seen, used, remaining, depth)
                break
            if not end and pc in self.tls_regions:
                end = elf_tls.factor(self, pc)
            if not end and pc in self.call_sequences:
                end = elf_tls.forward_region(self, pc)
            if not end and pc in self.copy_regions:
                end = elf_tls_copies.lift(self, pc)
            if not end and self.fn.types.tls and instructions[pc].mnemonic == M.CMP:
                end = elf_tls.guard(self, pc)
            if not end:
                end = elf_scalar_inlines.factor(self, pc)
            if not end and self.zero_vectors:
                end = elf_bulk.fill(self, pc)
            if end:
                while pc < end:
                    require(pc not in seen and remaining[0] > 0, "repeated-instruction-region")
                    used.add(pc)
                    seen.add(pc)
                    remaining[0] -= 1
                    pc = instructions[pc].next_ip
                continue
            remaining[0] -= 1
            require(remaining[0] >= 0, "path-budget")
            ins = instructions[pc]
            seen.add(pc)
            used.add(pc)
            if self.frame_storage and pc in self.frame_storage.controls:
                pc = self.frame_storage.normal(self, ins, used)
                continue
            if ins.flow_control == FlowControl.UNCONDITIONAL_BRANCH and ins.near_branch_target in instructions:
                pc = ins.near_branch_target
                continue
            if ins.flow_control == FlowControl.CONDITIONAL_BRANCH:
                require(ins.mnemonic in BRANCHES and self.flags, "unknown-branch-condition")
                if continuation := elf_selections.lift(self, ins, seen, used, remaining):
                    pc = continuation
                    continue
                if self.dispatch_cases(ins, instructions, seen, used, remaining, depth):
                    break
                predicate = self.predicate(BRANCHES[ins.mnemonic])
                if self.loop and pc == self.loop.latch:
                    self.loop.close(self, predicate)
                    break
                if self.fn.types.cpp and not self.loop:
                    # A block laid out past the normal return is a candidate
                    # for a cold path. This influences code placement only.
                    if (ins.ip in self.cold_edges
                            or ins.ip in self.shared_decisions and ins.next_ip < ins.near_branch_target):
                        predicate = replace(predicate, text=f"__builtin_expect(!!({predicate.text}), 0)")
                    # Keep the original evaluation point of a computation
                    # live on both successors. Duplicating its expression in
                    # both arms can move it past the first branch.
                    common = self.live.get(ins.near_branch_target, set()) & self.live.get(ins.next_ip, set())
                    for reg in sorted(common):
                        item = self.regs.get(reg)
                        if item and item.arithmetic_result and item not in self.flags:
                            name = self.fresh("computed")
                            self.body.append(f"{scalar(item.width)} {name} = {item.text};")
                            self.regs[reg] = replace(item, text=name, arithmetic_result=False)
                    if (continuation := elf_branches.guard(self, ins, predicate, seen, used, remaining, depth)):
                        pc = continuation
                        continue
                taken, other = self.fork(), self.fork()
                join = self.postdom.get(pc)
                if join is not None:
                    require(join not in seen, "recursive-join")
                    taken.exits = other.exits = self.exits | {join}
                if ins.mnemonic in (M.JE, M.JNE) and all(v.kind == "pointer" for v in self.flags):
                    equal = taken if ins.mnemonic == M.JE else other
                    equal.equality = self.flags
                taken.path(ins.near_branch_target, instructions, seen.copy(), used, remaining, depth+1)
                other.path(ins.next_ip, instructions, seen.copy(), used, remaining, depth+1)
                if join is not None:
                    self.merge(join, predicate, taken, other)
                    pc = join
                    continue
                require(taken.finished and other.finished, "unterminated-branch")
                self.body.append(f"if ({predicate.text}) {{")
                self.body.extend("    " + line for line in taken.body)
                if other.body:
                    self.body.append("} else {")
                    self.body.extend("    " + line for line in other.body)
                self.body.append("}")
                self.finished = True
                break
            self.step(ins)
            pc = ins.next_ip

    def step(self, ins):
        self.active = ins
        op = ins.mnemonic
        if op in (M.NOP, M.ENDBR64):
            return
        require(not self.finished, "multiple-blocks")
        if self.frame_storage and self.frame_storage.step(self, ins):
            return
        if ins.flow_control == FlowControl.RETURN:
            require(op == M.RET and not self.sp and not ins.op_count, "unbalanced-return")
            if elf_fp.width(self.fn.result):
                self.body.append("return " + elf_fp.returned(self) + ";")
            elif not is_void(self.fn.result):
                # SysV returns small integers in the low part of RAX. The
                # higher bits need not be defined (e.g. a write to AL).
                value = require(self.regs.get(R.RAX), "unknown-return-register")
                self.body.append("return " + self.result(value) + ";")
            elif self.loop:
                self.body.append("return;")
            self.finished = True
            return
        if ins.flow_control in (FlowControl.INDIRECT_BRANCH, FlowControl.UNCONDITIONAL_BRANCH,
                                FlowControl.CALL, FlowControl.INDIRECT_CALL):
            self.zero_vectors = frozenset()
            self.fp.clear()
            tail = ins.flow_control in (FlowControl.INDIRECT_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)
            require(not tail or self.sp == 0, "tail-stack")
            self.call(ins, tail)
            return
        require(ins.flow_control == FlowControl.NEXT, "nonlinear-flow")
        if cleared := elf_bulk.clear_register(ins):
            self.zero_vectors = self.zero_vectors | {cleared}
            self.fp[cleared] = (0,) * 4
            return
        if elf_fp.step(self, ins):
            return
        if op in (M.PUSH, M.POP):
            if op == M.PUSH and ins.op0_kind == OpKind.MEMORY:
                require(MemorySizeExt.size(ins.memory_size) == 8, "narrow-stack-push")
                value = self.read(ins, 0)
                self.sp -= 8
                self.stack[self.sp] = self.slots[self.sp] = value
                return
            require(ins.op0_kind == OpKind.REGISTER and RegisterExt.size(ins.op0_register) == 8, "stack-access")
            reg = gpr(ins.op0_register)
            if op == M.PUSH:
                self.sp -= 8
                self.stack[self.sp] = self.regs.get(reg)
                if self.stack[self.sp] is not None:
                    self.slots[self.sp] = self.stack[self.sp]
                else:
                    self.slots.pop(self.sp, None)
            else:
                require(self.sp in self.stack, "unknown-stack-slot")
                self.regs[reg] = self.stack.pop(self.sp)
                self.slots.pop(self.sp, None)
                self.sp += 8
                if reg == R.RBP:
                    self.frame = None
            return
        if op == M.MOV and ins.op0_register == R.RBP and ins.op1_register == R.RSP:
            self.regs.pop(R.RBP, None)
            self.frame = self.sp
            return
        if ins.op0_register == R.RSP and op in (M.ADD, M.SUB) and ins.op1_kind in IMMEDIATES:
            previous = self.sp
            delta = ins.immediate(1)
            delta = delta - (1 << 64) if delta >> 63 else delta
            self.sp += delta if op == M.ADD else -delta
            for address in set(self.slots) | set(self.stack):
                if previous <= address < self.sp:
                    self.slots.pop(address, None)
                    self.stack.pop(address, None)
            self.flags = None
            return
        if op in (M.CMP, M.TEST):
            left, right = self.read(ins, 0), self.read(ins, 1)
            same = left == right
            left = self.bits(left)
            right = left if same else self.bits(right)
            if op == M.TEST:
                if left != right:
                    w = left.width
                    left = Value(f"({numeric(left, w)} & {numeric(right, w)})", w)
                right = literal(0, left.width)
            self.flags = left, right
            self.flag_conditions = None
            self.comparison = ins.ip, ins.next_ip
            return
        if op == M.MOV and ins.op0_kind == OpKind.MEMORY:
            self.store(ins)
            return
        if op in (M.ADC, M.SBB) and ins.op0_kind == OpKind.REGISTER:
            require(self.flags, "unresolved-carry-input")
            dest = ins.op0_register
            width = RegisterExt.size(dest)
            carry = self.predicate(M.SETB)
            if op == M.SBB and ins.op1_kind == OpKind.REGISTER and ins.op1_register == dest:
                # x - x - borrow does not read any of x's unknown bits.
                expr = f"0U - ({scalar(width)})({carry.text})"
            else:
                left, right = (numeric(self.bits(self.read(ins, i)), width) for i in (0, 1))
                sign = "+" if op == M.ADC else "-"
                expr = f"{left} {sign} {right} {sign} ({carry.text})"
            value = Value(f"(({scalar(width)})({expr}))", width)
            self.put(dest, value)
            self.flags = value, literal(0, width)
            self.flag_conditions = (M.SETE, M.SETNE, M.SETS, M.SETNS)
            self.comparison = None
            return
        if op == M.BSWAP and ins.op0_kind == OpKind.REGISTER:
            width = RegisterExt.size(ins.op0_register)
            require(width in (4, 8), "unsupported-byte-swap")
            value = numeric(self.bits(self.read(ins, 0)), width)
            self.put(ins.op0_register, Value(f"__builtin_bswap{width*8}({value})", width))
            return
        if op in (M.MUL, M.IMUL) and ins.op_count == 1:
            # Widen both multiplicands before multiplying. Convert even
            # a negative product to unsigned before splitting the halves.
            w = (RegisterExt.size(ins.op0_register) if ins.op0_kind == OpKind.REGISTER
                 else MemorySizeExt.size(ins.memory_size))
            require(w in (4, 8), "wide-product-size")
            low, high = (R.RAX, R.RDX) if w == 8 else (R.EAX, R.EDX)
            signed = op == M.IMUL
            left = numeric(self.bits(self.get(low)), w, signed)
            right = numeric(self.bits(self.read(ins, 0)), w, signed)
            wide = "__int128" if w == 8 else "long long"
            typ = wide if signed else "unsigned " + wide
            name = self.fresh("product")
            self.body.append(f"unsigned {wide} {name} = ({typ}){left} * ({typ}){right};")
            self.put(low, Value(f"(({scalar(w)}){name})", w))
            self.put(high, Value(f"(({scalar(w)})({name} >> {w * 8}))", w))
            self.flags = self.flag_conditions = self.comparison = None
            return
        if op == M.DIV:
            divisor = self.bits(self.read(ins, 0))
            w = divisor.width
            require(w in (4, 8) and divisor.constant != 0, "invalid-unsigned-divisor")
            low, high = (R.RAX, R.RDX) if w == 8 else (R.EAX, R.EDX)
            require(self.get(high).constant == 0, "double-width-dividend")
            left = numeric(self.bits(self.get(low)), w)
            right = numeric(divisor, w)
            self.put(low, Value(f"({left} / {right})", w))
            self.put(high, Value(f"({left} % {right})", w))
            self.flags = self.flag_conditions = self.comparison = None
            return
        if op in BINARY or op in (M.INC, M.DEC, M.NOT, M.NEG):
            self.arithmetic(ins)
            return
        if op in CONDITIONS and ins.op0_kind == OpKind.MEMORY:
            require(self.flags, "unknown-flags")
            self.store(ins, self.predicate(op))
            return
        if op in (M.CDQE, M.CWDE, M.CBW):
            src, dst = {M.CDQE: (R.EAX, R.RAX), M.CWDE: (R.AX, R.EAX), M.CBW: (R.AL, R.AX)}[op]
            w = RegisterExt.size(dst)
            text = numeric(self.bits(self.get(src)), RegisterExt.size(src), True)
            self.put(dst, Value(f"(({scalar(w)}){text})", w))
            return
        require(ins.op0_kind == OpKind.REGISTER, "memory-effect")
        dest = ins.op0_register
        if op == M.MOV:
            self.put(dest, self.read(ins, 1))
        elif op == M.LEA:
            self.put(dest, self.memory(ins, address=True))
        elif op in (M.MOVZX, M.MOVSX, M.MOVSXD):
            v = self.bits(self.read(ins, 1))
            w = RegisterExt.size(dest)
            self.put(dest, Value(f"(({scalar(w)}){numeric(v, v.width, op != M.MOVZX)})", w,
                                 tls_origin=v.tls_origin if op == M.MOVZX else None))
        elif op in CONDITIONAL_MOVES:
            require(self.flags, "unknown-flags")
            predicate = self.predicate(CONDITIONAL_MOVES[op])
            yes, no = self.read(ins, 1), self.get(dest)
            w = RegisterExt.size(dest)
            if yes.kind == no.kind == "pointer" and yes.spec and no.spec and yes.spec != no.spec:
                from synthesis import elf_c
                if all(v.spec.get("encoding") == elf_c.STRING["encoding"] and v.spec.get("size") == 1
                       and v.spec.get("name") == elf_c.STRING["name"]
                       and canonical(v.spec) in (["pointer_type"], ["pointer_type", "const_type"])
                       for v in (yes, no)):
                    yes, no = replace(yes, spec=elf_c.STRING), replace(no, spec=elf_c.STRING)
            require(yes.kind == no.kind and yes.width >= w and no.width >= w and
                    (yes.kind == "number" or yes.kind == "pointer" and yes.spec == no.spec),
                    "conditional-move-type")
            self.put(dest, Value(f"({predicate.text} ? {yes.text} : {no.text})", w, yes.kind,
                                 spec=yes.spec if yes.spec == no.spec else None))
        elif op in CONDITIONS:
            require(self.flags, "unknown-flags")
            self.put(dest, self.predicate(op))
        else:
            raise Unsupported("unsupported-operation")

    def control_flow(self, instructions):
        self.instructions = instructions
        self.first_ret = min((p for p, i in instructions.items() if i.flow_control == FlowControl.RETURN),
                             default=self.end)
        self.cold_edges = elf_branches.cold_edges(instructions, self.first_ret) if self.fn.types.cpp else set()
        self.postdom, self.live = {}, {}
        self.redirects = {}
        self.shared_decisions = set()
        self.callback_inputs = {}
        self.loop_regions = {}
        if not self.fn.types.cpp and hasattr(self.fn, "signatures"):
            from forensics import constraints
            from synthesis.elf_frame import Frame
            self.frame_storage = Frame(self, instructions, self.fn.node["address"])
            self.loop_regions = flow_joins.natural_loops(
                instructions, self.fn.node["address"], normal_edges=self.frame_storage.branches)
            joins, self.live = flow_joins.analyze(instructions, normal_edges=self.frame_storage.branches,
                                                  loops=self.loop_regions)
            self.postdom = joins if self.merge_regions else {}
            self.callback_inputs = constraints.callback_inputs(
                instructions, self.fn.node["address"], self.live, len(self.fn.args))
        elif (self.merge_regions and self.fn.types.cpp and self.sites
              and self.fn.node.get("signature") and self.fn.node["address"] in instructions and not self.exits):
            tails = {p for p, site in self.sites.items() if site["kind"] == "tail"
                     and site.get("encoding") in ("plt", "got")}
            self.redirects = elf_branches.shared_tests(self)
            self.shared_decisions = {instructions[common].next_ip for common, _ in self.redirects.values()}
            self.postdom, self.live = flow_joins.analyze(
                instructions, tail_exits=tails, normal_edges={pc: value[0] for pc, value in self.redirects.items()})
        self.scalar_regions = elf_scalar_inlines.candidates(self.fn)
        self.import_predicates = elf_guarded_imports.candidates(self)
        self.record_regions = elf_record_args.regions(self)
        self.tls_regions = elf_tls.candidates(self.fn)
        self.invoked_regions = elf_tls_invoke.candidates(self)
        self.copy_regions = elf_tls_copies.regions(self)
        self.joins = {i.near_branch_target for i in instructions.values()
                      if i.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)}
        self.call_sequences = elf_tls.call_sequences(self)
        self.regions = elf_loops.regions(instructions)
        self.regions.update((h, pc) for h, (pc, _) in self.loop_regions.items() if h in self.live)

    def lift(self, raw, address):
        end = address
        instructions, used = {}, set()
        for ins in Decoder(64, raw, ip=address):
            require(not ins.is_invalid and ins.ip == end and not ins.has_lock_prefix, "invalid-instruction")
            instructions[ins.ip] = ins
            end = ins.next_ip
        self.control_flow(instructions)
        self.path(address, instructions, set(), used, [min(8192, len(instructions) * 4)], 0)
        require(not self.tls_pending, "unbound-tls-initializer")
        require(all(pc in used or ins.mnemonic == M.NOP for pc, ins in instructions.items()), "unused-block")
        require(self.finished and end == address+len(raw), "missing-terminal")
        self.results.publish(self.fn.props)
        if self.tls_regions and self.invocations:
            elf_tls.forwarding(self)
        if self.frame_storage:
            self.body = [*self.frame_storage.declarations(), *self.body]
        return self.fn.render(self.body)

    def region(self, instructions, entry, exit_pc):
        """Lift an actual inline range set, including outlined error paths."""
        self.exits.add(exit_pc)
        self.control_flow(instructions)
        used = set()
        self.path(entry, instructions, set(), used, [min(8192, len(instructions) * 4)], 0)
        require(self.finished and all(pc in used or i.mnemonic == M.NOP for pc, i in instructions.items()),
                "incomplete-inline-region")
        self.results.publish(self.fn.props)
        return self.body


def recover(compiler, units, drafts):
    from synthesis import elf_c, elf_guarded
    from synthesis.elf_storage import Storage

    lifted, reasons = [], {}
    with (compiler.work / "original.so").open("rb") as stream:
        elf = ELFFile(stream)
        addresses = Addresses(elf)
        signatures, missing = elf_c.index(compiler, units, addresses.image)
        reasons.update(missing)
        for tu in compiler.plan:
            file = tu["source"]
            manifest = compiler.manifest.get(file, {})
            types = Types(compiler.graph, tu, manifest)
            data = Storage(elf, addresses, types)
            if types.cpp:
                if tu.get("cuOffset") is not None and any(n and n.get("weak") for n in types.functions.values()):
                    from forensics import emission_units
                    types.odr_methods = emission_units.independent_methods(data.debug_unit(), types.functions.values())
                types.address_results = elf_bulk.address_results(data, units, compiler.ordered[file])
            guarded, failures = elf_guarded.proposed(data, units, compiler.ordered[file]) if types.cpp else ({}, {})
            draft = drafts[file]
            draft.exported_storage.update(data.exported_scalars())
            for key in compiler.ordered[file]:
                node = types.nodes["func:"+key]
                if key not in units or not node.get("signature") and key not in signatures:
                    continue
                machine = None
                try:
                    fn = (elf_c.Function(types, signatures[key], signatures) if key in signatures
                          else Function(types, node))
                    if key in failures:
                        raise Unsupported(failures[key])
                    section, start = addresses.image.locate(node["address"])
                    require(section is not None and node["size"] <= 65536, "missing-code-extent")
                    raw = addresses.image.data(section)[start:start+node["size"]]
                    require(len(raw) == node["size"], "short-function")
                    machine = Machine(fn, data, units[key])
                    try:
                        if key in guarded:
                            plan = guarded[key]
                            proposal = elf_guarded.render(fn, plan)
                            # The nested definition is emitted with the
                            # primary interface. Subject it to the same
                            # target layout probes as header-owned records.
                            rec = types.nodes[plan.key]
                            records = manifest.setdefault("types", [])
                            if not any((r["cu"], r["die"]) == (rec["cu"], rec["die"]) for r in records):
                                records.append(dict(name=rec["qualified"], cu=rec["cu"], die=rec["die"],
                                                    size=rec["size"], alignment=rec["alignment"], system=False,
                                                    alignmentHint=max(m["size"] for m in rec["members"]),
                                                    callingConvention=rec["callingConvention"]))
                        else:
                            proposal = machine.lift(raw, node["address"])
                    except Unsupported:
                        if not machine.postdom:
                            raise
                        # Some joins require non-scalar phi nodes. A split
                        # control-flow tree is still a valid alternative.
                        fn = (elf_c.Function(types, signatures[key], signatures) if key in signatures
                              else Function(types, node))
                        machine = Machine(fn, data, units[key])
                        machine.merge_regions = False
                        proposal = machine.lift(raw, node["address"])
                    prototype, body, declarations = proposal
                    draft.bodies[key] = body
                    draft.dependencies[key] = declarations
                    if declarations.method_abi:
                        compiler.method_abis[key] = declarations.method_abi
                    if declarations.receiver_uses:
                        compiler.receiver_constraints[key] = elf_receiver.constraint(fn)
                    if prototype:
                        draft.prototypes[key] = prototype
                    else:
                        draft.prototypes.pop(key, None)
                    draft.failures.pop(key, None)
                    lifted.append(key)
                except Unsupported as exc:
                    reasons[key] = str(exc)
                    if machine and machine.position:
                        draft.lift_stops[key] = dict(machine.position)
            for key, props in draft.dependencies.items():
                if props.demand_body and compiler.deferred_methods.get(key, set()) & draft.bodies.keys():
                    draft.bodies[key] = props.demand_body
    return lifted, reasons
