"""Lift signed, lexicographic results from actual C++ inline control flow.

The caller may have eliminated the return of an inlined comparison and
branched directly on its sign. The individual comparisons come from the
original typed calls and scalar reads. A bit-vector formula for every exit
and for every short-circuit condition must follow from those operations.
"""
from collections import defaultdict
from dataclasses import dataclass

from iced_x86 import FlowControl as F, MemorySizeExt, Mnemonic as M, OpKind as K, Register as R, RegisterExt
import z3

from dwarf_header_gen import wrapped
from forensics import dwarf, graph_types, itanium
from forensics.constraints import ARGS, VOLATILE
from init_evidence import IMMEDIATES
from synthesis import elf_accessors, elf_layout, elf_record_args
from synthesis.elf_types import canonical, require, scoped


def signed(spec):
    return not canonical(spec) and spec.get("encoding") == 5 and spec.get("size") in (1, 2, 4, 8)


def resize(value, bits, *, sign=False):
    if value.size() >= bits:
        return z3.Extract(bits-1, 0, value)
    return (z3.SignExt if sign else z3.ZeroExt)(bits-value.size(), value)


def implies_equal(lhs, rhs):
    solver = z3.SolverFor("QF_BV")
    solver.set(timeout=1500)
    solver.add(lhs != rhs)
    return solver.check() == z3.unsat


@dataclass
class Scalar:
    expr: object
    origin: tuple | None = None

    def extend(self, bits, sign=False):
        return Scalar(resize(self.expr, bits, sign=sign), self.origin)


@dataclass
class Comparison:
    code: str
    value: object
    conditions: list


def scalar_helper(state, identifier, field):
    """Specialize an inline function on its proven pointed-to scalar.

    Preserve dependent parameter types in the primary template. A null
    non-type template argument must be present in both LLVM and DWARF.
    """
    node = state.fn.types.nodes[identifier]
    abi = itanium.method_instance(node.get("itanium"))
    ref = node["declaration"]
    cu = state.data.debug_unit()
    require(abi and abi["result"] and abi["name"][:-1] == tuple(node["namespace"])
            and scoped(abi["name"]) and abi["name"][0] != "std" and not abi["cv"] and not abi["ref"]
            and node["role"] == "function" and node["origin"] == "project"
            and node["linkage"] not in state.data.defined and cu.cu_offset == ref["cu"],
            "unproved-scalar-comparison")
    decl = cu.get_DIE_from_refaddr(ref["die"])
    result = graph_types.describe(dwarf.target(decl))
    args = [graph_types.describe(dwarf.target(p)) for p in decl.iter_children()
            if p.tag == "DW_TAG_formal_parameter"]
    require(signed(result) and len(args) == len(abi["parameters"]) == 2
            and all(canonical(p) == ["pointer_type", "const_type"]
                    and p.get("typeRef") == field["typeRef"] for p in args)
            and not canonical(field) and field.get("encoding") in (2, 5, 6, 7, 8),
            "inconsistent-comparison-types")
    formal, actual, variable = [], [], None
    parameters = [p for p in decl.iter_children() if p.tag in (
        "DW_TAG_template_type_param", "DW_TAG_template_value_param", "DW_TAG_GNU_template_parameter_pack")]
    require(len(parameters) == len(abi["templates"]), "ambiguous-comparison-primary")
    spell = state.fn.types.spell
    for index, (p, arg) in enumerate(zip(parameters, abi["templates"], strict=True)):
        spec = graph_types.describe(dwarf.target(p))
        if p.tag == "DW_TAG_template_type_param":
            require(not variable and elf_accessors.same_type(spec, field)
                    and arg[0] == "NameType", "ambiguous-comparison-type")
            variable = f"Type_{index}"
            actual.append(spell(spec, state.fn.props))
            formal.append("class " + variable)
        else:
            require(p.tag == "DW_TAG_template_value_param" and arg[0] == "EnumLiteral"
                    and arg[1][0] == "PointerType" and arg[2] == "0" and dwarf.inherited(p, "const_value") == 0
                    and canonical(spec) == ["pointer_type"], "unresolved-comparison-template-argument")
            formal.append(spell(spec, state.fn.props))
            actual.append("nullptr")
    require(variable, "missing-template-formal")
    ret = spell(result, state.fn.props)
    name = abi["name"][-1]
    specialization = name + "<" + ", ".join(actual) + ">"
    declaration = (f'template<{", ".join(formal)}> {ret} {name}({variable} const *, {variable} const *);')
    args_text = ", ".join(spell(p, state.fn.props) + f" input_{i}" for i, p in enumerate(args))
    # On the unequal edge of a Boolean comparison, the left operand
    # alone is the greater-than result. No second load is necessary.
    greater = "*input_0" if field["encoding"] == 2 else "*input_0 > *input_1"
    definition = (f'template<> inline __attribute__((always_inline)) {ret} {specialization}({args_text}) {{\n'
                  f'    if (*input_0 == *input_1) return 0;\n'
                  f'    return {greater} ? 1 : -1;\n}}')
    namespace = abi["name"][:-1]
    source = wrapped(namespace, declaration + "\n" + definition)
    require(state.fn.props.inlines.setdefault(identifier, source) == source, "different-comparison-helpers")
    return "::" + "::".join((*namespace, specialization)), result


class Region:
    def __init__(self, state, identifier, ref, method, params, copies):
        self.state, self.identifier = state, identifier
        self.method, self.params = method, params
        self.ref = ref
        self.positions = elf_record_args.local_parameters(state, ref, params)
        self.args = {}
        for d in copies:
            require(d.base == "frame" and d.offset in self.positions, "unassociated-local-copy")
            index = self.positions[d.offset]
            name, spec = state.incoming[d.source]
            require(index not in self.args and elf_accessors.same_type(params[index], spec),
                    "wrong-memory-parameter")
            self.args[index] = name
            state.copyable(spec)
        require(method["static"] and len(self.args) == len(params), "unbound-comparison-arguments")
        self.result = state.data.method_result(method)
        require(signed(self.result), "unsigned-comparator")
        self.bits = 8 * self.result["size"]
        self.nested = [(n, r) for n, r in state.fn.types.instances[state.fn.node["id"]]
                       if r.get("callChain") and r["callChain"][-1] == ref["instance"]]
        self.terms = {}
        self.symbols = {}
        self.covered, self.changed = set(), set()
        self.exits = defaultdict(list)
        self.steps = 0

    def inline(self, pc):
        matches = [n for n, ref in self.nested if any(a <= pc < b for a, b in ref["ranges"])]
        require(len(matches) == 1, "ambiguous-comparator-scope")
        return matches[0]

    def slot(self, slot, width, address):
        from synthesis.elf_expressions import Value
        require(slot is not None, "non-frame-comparison")
        indices = [(i, slot-base) for base, i in self.positions.items()
                   if base <= slot and slot + width <= base + self.state.fn.types.width(self.params[i])]
        require(len(indices) == 1, "nonlocal-comparison-operand")
        i, offset = indices[0]
        spec = dict(self.params[i], indirect=True, modifiers=["pointer_type"])
        base = Value(f"&input_{i}", 8, "pointer", spec=spec)
        expr, field, _ = elf_layout.member_path(self.state.fn, base, offset, width, address)
        return expr, field

    def load(self, ins):
        width = MemorySizeExt.size(ins.memory_size)
        slot = self.state.stack_offset(ins)
        text, spec = self.slot(slot, width, False)
        require(not canonical(spec) and spec.get("encoding") in (2, 5, 6, 7, 8), "not-a-scalar-field")
        key = slot, width
        if key not in self.symbols:
            name = f"field_{len(self.symbols)}"
            value = z3.BitVec(name, width*8)
            if spec["encoding"] == 2:
                value = z3.If(z3.Bool(name), z3.BitVecVal(1, width*8), z3.BitVecVal(0, width*8))
            self.symbols[key] = Scalar(value, (text, spec))
        return self.symbols[key]

    def add(self, pc, code, rank, condition):
        existing = self.terms.setdefault(pc, Comparison(code, rank, []))
        require(existing.code == code and existing.value.eq(rank), "conflicting-comparisons")
        existing.conditions.append(condition)

    def field_order(self, ins, left, right, condition):
        if not left.origin or not right.origin:
            return
        lhs, spec = left.origin
        rhs, other = right.origin
        require(elf_accessors.same_type(spec, other) and left.expr.size() == right.expr.size()
                and left.expr.size() == spec["size"] * 8, "mixed-comparison-width")
        helper, result = scalar_helper(self.state, self.inline(ins.ip), spec)
        require(result["size"] <= self.result["size"], "comparison-truncation")
        gt = left.expr > right.expr if spec["encoding"] in (5, 6) else z3.UGT(left.expr, right.expr)
        one = z3.BitVecVal(1, self.bits)
        rank = z3.If(left.expr == right.expr, 0*one, z3.If(gt, one, -one))
        self.add(ins.ip, f"{helper}(&({lhs}), &({rhs}))", rank, condition)

    def call(self, ins, regs, condition):
        state = self.state
        symbol = state.callee(ins, False)
        types = state.fn.types
        abi = types.import_abi(symbol)
        require(abi and abi["name"] and abi["name"][:-1] in types.namespaces and not abi["result"]
                and symbol not in state.data.defined, "unknown-comparison-import")
        declaration = state.data.free_declaration(symbol, abi)
        require(declaration, "missing-comparison-declaration")
        result, inputs = declaration
        identifier = self.inline(ins.ip)
        method, params = elf_record_args.signature(state, identifier)
        outer = state.data.method_result(method)
        require(method["static"] and signed(result) and signed(outer)
                and result["size"] <= outer["size"] <= self.result["size"]
                and len(params) == len(inputs) <= len(ARGS) and params, "unclassified-comparison-call")
        arguments, declarations = [], []
        for i, (arg, spec) in enumerate(zip(inputs, params, strict=True)):
            address = regs.get(ARGS[i])
            require(type(address) is int and canonical(arg) == ["pointer_type", "const_type"]
                    and elf_accessors.same_type(arg, spec), "nonlocal-comparison-input")
            text, field = self.slot(address, 0, True)
            require(not canonical(field) and arg.get("typeRef") == field.get("typeRef"),
                    "incompatible-comparison-member")
            arguments.append(f"&({text})")
            declarations.append(types.spell(arg, state.fn.props))
        ret = types.spell(result, state.fn.props)
        callee = "::" + "::".join(abi["name"])
        proto = f'{ret} {abi["name"][-1]}({", ".join(declarations)});'
        state.fn.props.forwards.append(wrapped(abi["name"][:-1], proto))
        actual = ", ".join(f"input_{i}" for i in range(len(params)))
        elf_record_args.publish(state, identifier, method, params, [f"return {callee}({actual});"])
        invocation = f'{method["selector"]}({", ".join(arguments)})'
        bits = result["size"]*8
        value = z3.BitVec(f"result_{ins.ip:x}", bits)
        self.add(ins.ip, invocation, resize(value, self.bits, sign=True), condition)
        self.changed.update(VOLATILE)
        for reg in VOLATILE:
            regs.pop(reg, None)
        regs[R.RAX] = Scalar(value)

    def read(self, ins, pos, regs):
        from synthesis.elf_expressions import gpr
        if ins.op_kind(pos) == K.MEMORY:
            return self.load(ins)
        if ins.op_kind(pos) in IMMEDIATES:
            return Scalar(z3.BitVecVal(ins.immediate(pos), 8*RegisterExt.size(ins.op0_register)))
        require(ins.op_kind(pos) == K.REGISTER, "unknown-comparison-source")
        reg = ins.op_register(pos)
        value = regs.get(gpr(reg))
        bits = 8*RegisterExt.size(reg)
        require(isinstance(value, Scalar) and value.expr.size() >= bits, "undefined-comparison-bits")
        return value.extend(bits)

    def branch(self, op, flags):
        require(flags, "undefined-comparison-flags")
        left, right = flags
        diff = left - right
        predicates = {M.JE: left == right, M.JNE: left != right, M.JL: left < right, M.JGE: left >= right,
                      M.JG: left > right, M.JLE: left <= right, M.JS: diff < 0, M.JNS: diff >= 0,
                      M.JB: z3.ULT(left, right), M.JAE: z3.UGE(left, right),
                      M.JA: z3.UGT(left, right), M.JBE: z3.ULE(left, right)}
        require(op in predicates, "unknown-comparison-branch")
        return predicates[op]

    def path(self, pc, regs, flags, condition, seen):
        from synthesis.elf_expressions import gpr
        while True:
            ins = self.state.instructions.get(pc)
            self.steps += 1
            require(ins and pc not in seen and self.steps <= 256, "unbounded-comparison")
            op = ins.mnemonic
            in_scope = any(a <= pc < b for a, b in self.ref["ranges"])
            if ins.flow_control == F.CONDITIONAL_BRANCH:
                when = self.branch(op, flags)
                self.covered.add(pc)
                seen.add(pc)
                self.path(ins.near_branch_target, regs.copy(), flags, z3.And(condition, when), seen.copy())
                condition = z3.And(condition, z3.Not(when))
                pc = ins.next_ip
                continue
            if ins.flow_control == F.UNCONDITIONAL_BRANCH:
                self.covered.add(pc)
                seen.add(pc)
                pc = ins.near_branch_target
                continue
            if op == M.NOP:
                pass
            elif in_scope and ins.flow_control in (F.CALL, F.INDIRECT_CALL):
                self.call(ins, regs, condition)
                flags = None
            elif op in (M.TEST, M.CMP):
                a, b = self.read(ins, 0, regs), self.read(ins, 1, regs)
                require(a.expr.size() == b.expr.size(), "mixed-flag-width")
                if op == M.TEST:
                    flags = a.expr & b.expr, z3.BitVecVal(0, a.expr.size())
                else:
                    self.field_order(ins, a, b, condition)
                    flags = a.expr, b.expr
            elif op == M.CDQE:
                source = regs.get(R.RAX)
                require(isinstance(source, Scalar) and source.expr.size() >= 32, "unknown-sign-source")
                regs[R.RAX] = source.extend(32).extend(64, True)
                self.changed.add(R.RAX)
            elif (ins.op0_kind == K.REGISTER and ins.op0_register not in (R.RSP, R.RBP)
                  and (op in (M.ADD, M.SUB) or in_scope and op in (M.LEA, M.MOV, M.MOVZX, M.MOVSX, M.MOVSXD))):
                reg = gpr(ins.op0_register)
                bits = 8*RegisterExt.size(ins.op0_register)
                if op == M.LEA:
                    slot = self.state.stack_offset(ins)
                    require(bits == 64 and slot is not None, "nonstack-comparison-address")
                    regs[reg] = slot
                else:
                    b = self.read(ins, 1, regs)
                    if op in (M.ADD, M.SUB):
                        a = self.read(ins, 0, regs)
                        require(a.expr.size() == b.expr.size(), "arithmetic-operand-width")
                        value = Scalar(a.expr + b.expr if op == M.ADD else a.expr - b.expr)
                        flags = None
                    else:
                        value = b.extend(bits, op in (M.MOVSX, M.MOVSXD))
                    regs[reg] = value.extend(64) if bits == 32 else value
                self.changed.add(reg)
            else:
                require(not in_scope, "unexpected-comparison-effect")
                self.exits[pc].append(condition)
                return
            self.covered.add(pc)
            seen.add(pc)
            pc = ins.next_ip

    def finish(self, pc):
        self.path(pc, {}, None, z3.BoolVal(True), set())
        state = self.state
        require(self.terms and len(self.exits) == 2 and not self.covered.intersection(state.exits),
                "unclassified-comparison-exits")
        require(all(p in self.covered or i.mnemonic == M.NOP for p, i in state.instructions.items()
                    if any(max(pc, a) <= p < b for a, b in self.ref["ranges"]))
                and not any(op.near_branch_target in self.covered - {pc} and p not in self.covered
                            for p, op in state.instructions.items()
                            if op.flow_control in (F.CONDITIONAL_BRANCH, F.UNCONDITIONAL_BRANCH)),
                "incomplete-comparison-region")
        order = list(self.terms.values())
        reaching = z3.BoolVal(True)
        body = []
        for i, term in enumerate(order):
            require(implies_equal(z3.Or(term.conditions), reaching), "non-lexicographic-short-circuit")
            reaching = z3.And(reaching, term.value == 0)
            if i == len(order)-1:
                body.append(f"return {term.code};")
            else:
                body.append(f"if (auto result_{i} = {term.code}) return result_{i};")
        rank = z3.BitVecVal(0, self.bits)
        for term in reversed(order):
            rank = z3.If(term.value != 0, term.value, rank)
        yes, no = sorted(self.exits)
        choice = next((op for op, cond in (("<", rank < 0), (">", rank > 0), ("==", rank == 0),
                                          (">=", rank >= 0), ("<=", rank <= 0), ("!=", rank != 0))
                       if implies_equal(z3.Or(self.exits[yes]), cond)
                       and implies_equal(z3.Or(self.exits[no]), z3.Not(cond))), None)
        require(choice, "non-ordering-exits")
        elf_record_args.publish(state, self.identifier, self.method, self.params, body)
        args = ", ".join(self.args[i] for i in range(len(self.params)))
        expr = f'{self.method["selector"]}({args}) {choice} 0'
        for reg in self.changed:
            state.regs.pop(reg, None)
        state.flags = state.comparison = state.last_assignment = state.flag_conditions = None
        state.memory_version += 1
        return Branch(expr, yes, no, self.covered)


@dataclass
class Branch:
    expression: str
    positive: int
    negative: int
    covered: set

    def render(self, state, seen, used, remaining, depth):
        arms = []
        for entry in (self.positive, self.negative):
            child = state.fork()
            child.path(entry, state.instructions, seen.copy(), used, remaining, depth+1)
            require(child.finished and child.stopped_at is None, "incomplete-comparison-arm")
            arms.append(child.body)
        left, right = arms
        expr = self.expression
        if not left:
            left, right, expr = right, left, f"!({expr})"
        state.body.append(f"if ({expr}) {{")
        state.body.extend("    " + line for line in left)
        if right:
            state.body.append("} else {")
            state.body.extend("    " + line for line in right)
        state.body.append("}")
        state.finished = True
