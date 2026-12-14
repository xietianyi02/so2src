"""C++ initializer effects whose inlined code occupies disjoint DWARF ranges."""
from dataclasses import dataclass, field

from iced_x86 import Decoder, FlowControl, InstructionInfoFactory, Mnemonic as M, OpKind, Register as R, RegisterExt

from dwarf_header_gen import attribute, wrapped
from forensics import dwarf, graph_types, itanium, static_objects
from forensics.constraints import VOLATILE, WRITES
from init_evidence import IMMEDIATES
from synthesis.elf_expressions import Machine, Value, literal
from synthesis.elf_types import Declarations, Unsupported, canonical, require, scoped


def original_arguments(storage, node):
    ref = node["declaration"]
    cu = storage.debug_unit()
    require(cu.cu_offset == ref["cu"], "cross-cu-inline")
    die = cu.get_DIE_from_refaddr(ref["die"])
    args = []
    for param in die.iter_children():
        require(param.tag != "DW_TAG_unspecified_parameters", "variadic-inline")
        if param.tag == "DW_TAG_formal_parameter" and not attribute(param, "artificial"):
            args.append(graph_types.describe(dwarf.target(param)))
    return args, graph_types.describe(dwarf.target(die))


@dataclass
class Region:
    types: object
    node: dict
    props: Declarations = field(default_factory=Declarations)
    args: list = field(default_factory=list)
    variables: list = field(default_factory=list)
    receiver: object = None
    surface: bool = False
    owner: str | None = None
    result: dict = field(default_factory=lambda: dict(indirect=False, modifiers=[], name="void"))
    lookups: dict = field(default_factory=dict)

    def table_lookup(self, ins, base, index, stride, storage, loop):
        """Restore a direct, inlined lookup only with a unique typed range owner."""
        matches = {origin for lo, hi, origin in self.types.scopes[self.node["id"]]
                   if lo <= ins.ip and ins.next_ip <= hi and self.types.nodes[origin]["role"] == "function"}
        require(len(matches) == 1, "no-unique-inline-lookup")
        identifier, = matches
        target = self.types.nodes[identifier]
        path = tuple(target["qualified"].split("::"))
        require(target["origin"] == "project" and scoped(path) and not target["external"]
                and path[:-1] == tuple(target["namespace"]) and target["linkage"] not in storage.defined,
                "unavailable-inline-lookup")
        args, result = original_arguments(storage, target)
        require(len(args) == 1 and not args[0]["indirect"] and self.types.simple(args[0])
                and canonical(result) == ["pointer_type", "const_type"]
                and result.get("encoding") in (6, 8) and result.get("size") == 1, "non-string-lookup")
        argument = self.types.spell(args[0], self.props)
        ret = self.types.spell(result, self.props)
        # This call belongs to a concrete DW_TAG_inlined_subroutine.
        # A large lookup need not pass the compiler's ordinary cost
        # threshold, even when its caller supplies a bounded index.
        header = f"static inline __attribute__((always_inline)) {ret} {path[-1]}({argument} index)"
        cases = (base.spec or {}).get("cases")
        body = wrapped(path[:-1], header + " {\n    return " + base.text + "[static_cast<unsigned long>(index)];\n}")
        if cases and self.types.cpp:
            # One symbol-free relocation table inside a typed string
            # lookup. Keep the logical indices unchanged and let the
            # optimizer form its own jump/lookup table. Enumerating cases
            # by destination preserves first occurrence within a linker
            # string shard, independently of the numeric case order.
            lines = [header + " {", "    switch (static_cast<unsigned long>(index)) {"]
            lines.extend(f"    case {position}: return {text};" for _, position, text in cases)
            lines.extend(["    default: __builtin_unreachable();", "    }", "}"])
            lookup = wrapped(path[:-1], "\n".join(lines))
            bits = (self.types.width(args[0]) or 0) * 8
            self.lookups.setdefault(identifier, []).append(
                (base.text, lookup, loop, index, stride, len(cases), bits))
        require(self.props.inlines.setdefault(identifier, body) == body, "conflicting-inline-lookup")
        expr = index.text if stride == 1 else f"({index.text}) / {stride}U"
        code = f'::{"::".join(path)}(static_cast<{argument}>({expr}))'
        return Value(code, 8, "pointer", spec=result)

    def resolve_lookups(self):
        # Resolve after the latch is known. Infer exhaustiveness only
        # for an internal function with a single observed caller and
        # a provable in-domain index at every emitted reference.
        for identifier, uses in self.lookups.items():
            callers = {fn for fn, rows in self.types.instances.items() if any(k == identifier for k, _ in rows)}
            if callers != {self.node["id"]}:
                continue
            first, definition, *_ = uses[0]
            if all(name == first and candidate == definition and loop
                   and loop.contains_index(index, stride, count, bits)
                   for name, candidate, loop, index, stride, count, bits in uses):
                self.props.inlines[identifier] = definition
                # The original table may also serve a different, non-switch lookup.
                if not any(n == first for k, items in self.lookups.items() if k != identifier
                           for n, *_ in items):
                    self.props.storage.pop(first, None)


def bind_calls(machine, region, rows):
    # The startup effects retain GOT/PLT identities even when ordinary
    # callEvidence was not expanded for a very large startup routine.
    for event in rows:
        pc = event["pc"]
        if pc not in region or region[pc].flow_control not in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
            continue
        if symbol := static_objects.callee(event):
            encoding = "plt" if "plt" in event["call"] else "got"
            recorded = machine.sites.get(pc)
            if not recorded or recorded["encoding"] == "indirect":
                machine.sites[pc] = dict(kind="call", encoding=encoding, target=symbol)
            else:
                require(recorded.get("target") == symbol, "conflicting-inline-callee")


def computed_initializer(builder, index):
    """A typed expression ending in one complete scalar assignment.

    Bound the computation by the effect's DWARF instance and its last
    write. The instance can also cover epilogue instructions. No live-in
    register or unknown return class is assumed.
    """
    from synthesis import elf_bitflow, elf_writes

    groups = builder.effects[builder.rows[index]["pc"]]
    if len(groups) != 1:
        return
    group, = groups
    end = index + len(group)
    rows = builder.rows[index:end]
    if not group or {r["pc"] for r in rows} != group:
        return
    stores = [r for r in rows if r.get("write")]
    intervals = builder.effect_ranges.get(frozenset(group), ())
    if len(stores) != 1 or stores[0]["pc"] != max(group) or len(intervals) != 1:
        return
    store, = stores
    symbol, var = elf_writes.destination(builder, store)
    require(not var["type"], "nonscalar-initializer")
    if not hasattr(builder, "factory_image"):
        builder.factory_image = elf_bitflow.FactoryImage(builder)
    instructions = builder.factory_image.instructions
    final = instructions[store["pc"]]
    (entry, stop), = intervals
    require(entry in instructions and entry <= min(group) and final.next_ip <= stop
            and final.op1_kind == OpKind.REGISTER and RegisterExt.is_gpr(final.op1_register),
            "computed-initializer-span")
    region = {pc: ins for pc, ins in instructions.items() if entry <= pc < final.ip}
    require(not any(entry < ins.near_branch_target <= final.ip for ins in instructions.values()
                    if ins.ip not in region and ins.flow_control in
                    (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)),
            "interleaved-initializer")
    require(all(not ins.has_lock_prefix and not ins.is_invalid and
                ins.flow_control in (FlowControl.NEXT, FlowControl.CALL, FlowControl.INDIRECT_CALL)
                for ins in region.values()), "nonlinear-initializer")
    fn = Region(builder.types, builder.types.nodes["func:" + builder.key])
    machine = Machine(fn, builder.storage, builder.evidence)
    bind_calls(machine, region, rows)
    for row in rows:
        if row is store:
            continue
        target = static_objects.callee(row)
        site = machine.sites.get(row["pc"])
        require(target and target in builder.types.imports
                and builder.types.imports[target]["static"]
                and site and site.get("target") == target and site.get("encoding") in ("plt", "got"),
                "computed-call-identity")
    statements = machine.region(region, entry, final.ip)
    result = machine.get(final.op1_register)
    require(result.kind == "number" and result.width == var["width"]
            and not (fn.props.inlines or fn.props.methods or fn.props.storage or fn.props.layouts),
            "unsupported-initializer-result")
    expression = "[] { " + " ".join(statements) + f" return {result.text}; }}()"
    builder.output.extend(fn.props.forwards)
    elf_writes.define(builder, symbol, var, expression)
    return end


def live_in(machine, instructions, entry):
    """Propagate register constants, address references and stack depth up to the entry."""
    info = InstructionInfoFactory()
    values = {}
    for ins in instructions.values():
        if ins.ip >= entry:
            break
        require(not ins.has_lock_prefix and not ins.is_invalid, "invalid-inline-prefix")
        if ins.flow_control in (FlowControl.INDIRECT_CALL, FlowControl.CALL):
            for reg in VOLATILE:
                values.pop(reg, None)
            continue
        require(ins.flow_control == FlowControl.NEXT, "multiple-incoming-contexts")
        dst, src, op = ins.op0_register, ins.op1_register, ins.mnemonic
        if op == M.PUSH:
            machine.sp -= 8
        elif op == M.POP:
            machine.sp += 8
        elif dst == R.RSP and op in (M.ADD, M.SUB) and ins.op1_kind in IMMEDIATES:
            machine.sp += (1 if op == M.ADD else -1) * ins.immediate(1)
        elif dst == R.RBP and src == R.RSP and op == M.MOV:
            machine.frame = machine.sp
        prior = values.get(RegisterExt.full_register(src)) if src else None
        for reg in info.info(ins).used_registers():
            if reg.access in WRITES:
                values.pop(RegisterExt.full_register(reg.register), None)
        if ins.op0_kind != OpKind.REGISTER or not RegisterExt.is_gpr(dst) or RegisterExt.size(dst) < 4:
            continue
        reg = RegisterExt.full_register(dst)
        if dst == src and op in (M.XOR, M.SUB):
            values[reg] = literal(0, 8)
        elif ins.is_ip_rel_memory_operand and op in (M.MOV, M.LEA):
            values[reg] = (ins.ip_rel_memory_address, op == M.LEA, RegisterExt.size(dst))
        elif op == M.MOV and ins.op1_kind in IMMEDIATES:
            values[reg] = literal(ins.immediate(1), 8)
        elif op == M.MOV and prior is not None and RegisterExt.size(dst) == 8:
            values[reg] = prior
    for reg, value in values.items():
        if isinstance(value, tuple):
            try:
                value = machine.data.reference(machine.fn, *value)
            except Unsupported:
                continue
        machine.regs[reg] = value


def cleared_array(builder, row, origin):
    """A complete zero fill coalesced from an inlined array constructor."""
    from synthesis import elf_layout, elf_storage

    storage, types = builder.storage, builder.types
    if static_objects.callee(row) != "memset" or "memset" in storage.defined:
        return
    address, value, extent, *_ = row["args"]
    require(isinstance(address, dict) and address.get("section") == ".bss" and value == 0
            and not address.get("displacement") and type(extent) is int and extent == address["size"]
            and builder.effects[row["pc"]] == [{row["pc"]}], "partial-array-effect")
    symbol = address.get("symbol")
    obj = storage.by_symbol.get(symbol)
    require(obj and obj["st_info"]["bind"] == "STB_LOCAL" and obj["st_size"] == extent
            and symbol not in builder.declared and not storage.references(obj["st_value"], extent),
            "unknown-cleared-array")
    variable, array = storage.variable(obj)
    path = static_objects.qualified(list(dwarf.chain(variable))[-1])
    require(array.tag == "DW_TAG_array_type" and path and dwarf.linkage(variable) == symbol
            and not dwarf.inherited(variable, "external"), "unknown-array-linkage")
    element = dwarf.target(array)
    count = elf_storage.count(array)
    owner = "type:" + dwarf.uid(elf_storage.unwrap(element))
    node = types.nodes.get(owner, {})
    ctor = types.nodes[origin]
    require(owner in types.names and node["layout"] == "dwarf-exact" and node["tag"] in elf_layout.RECORDS
            and not node["bases"] and not node["virtualMethods"] and node["size"] * count == extent
            and not canonical(graph_types.describe(element)) and ctor["origin"] == "project"
            and ctor.get("declaration") and ctor["linkage"] and ctor["linkage"] not in storage.defined,
            "incomplete-array-element")
    method = types.methods.get((ctor["declaration"]["cu"], ctor["declaration"]["die"]))
    require(method and method["role"] == "constructor" and method["status"] == "proposed"
            and method["owner"] == node["die"] and not method.get("deleted")
            and not original_arguments(storage, ctor)[0]
            and not any(m["role"] == "destructor" for m in node["specialMembers"]),
            "unconfirmed-array-constructor")
    cursor, fields = 0, []
    for member in elf_layout.members(node):
        spec = member["type"]
        base = elf_layout.array_element(spec) if "array" in spec else spec
        require(member["byteOffset"] == cursor and member.get("size") and member.get("name")
                and member["name"].isascii() and member["name"].isidentifier()
                and (canonical(base) == ["pointer_type"] or
                     not canonical(base) and base.get("encoding") in (2, 5, 6, 7, 8)), "nonzeroable-field")
        cursor += member["size"]
        fields.append(member["name"] + "{}")
    require(fields and cursor == node["size"], "unproven-array-padding")
    name = types.names[owner]
    definition = (f'inline __attribute__((always_inline)) {name}::{method["selector"]}()\n'
                  f'    : {", ".join(fields)} {{}}')
    source = wrapped(path[:-1], f"__attribute__((used)) static ::{name} {path[-1]}[{count}];")
    return [definition, source], symbol, {origin}


def constructor(builder, origin, ranges):
    """Emit an inlined constructor body and its source-level namespace initialization."""
    types, storage = builder.types, builder.storage
    n = types.nodes[origin]
    path = tuple(n["qualified"].split("::"))
    require(n["origin"] == "project" and n.get("linkage") not in storage.defined and scoped(path)
            and path[:-2] == tuple(n["namespace"]) and path[-1] == path[-2], "unavailable-inline-constructor")
    matches = types.paths.get(path[:-1], ())
    require(len(matches) == 1 and matches[0] in types.names, "unresolved-inline-ctor-owner")
    owner = types.nodes[matches[0]]
    args, _ = original_arguments(storage, n)
    require(not args and not owner["bases"] and not owner["members"] and not owner["virtualMethods"]
            and not any(m["role"] == "destructor" for m in owner["specialMembers"]),
            "unobserved-lifetime-effects")
    sec, pos = builder.image.locate(builder.start)
    raw = builder.image.data(sec)[pos:pos + builder.size]
    instructions = {i.ip: i for i in Decoder(64, raw, ip=builder.start)}
    region = {}
    for lo, hi in ranges:
        require(lo in instructions and lo < hi and (hi in instructions or hi == builder.start + builder.size),
                "unaligned-inline-range")
        for pc, ins in instructions.items():
            if lo <= pc < hi:
                require(not ins.is_invalid and not ins.has_lock_prefix and ins.next_ip <= hi, "invalid-inline-range")
                region[pc] = ins
    entry = min(region)
    exits = {ins.next_ip for ins in region.values() if ins.next_ip not in region
             and ins.next_ip < builder.start + builder.size
             and ins.flow_control in (FlowControl.NEXT, FlowControl.CONDITIONAL_BRANCH)}
    require(len(exits) == 1, "multiple-constructor-exits")
    fn = Region(types, types.nodes["func:" + builder.key])
    machine = Machine(fn, storage, builder.evidence)
    bind_calls(machine, region, builder.rows)
    live_in(machine, instructions, entry)
    statements = machine.region(region, entry, next(iter(exits)))
    fn.resolve_lookups()
    require(statements, "empty-inlined-initializer")
    # DW_TAG_inlined_subroutine identifies the concrete region in the
    # startup routine. There is no separate constructor entry in this ELF.
    body = [*dict.fromkeys(fn.props.forwards), *fn.props.storage.values(), *fn.props.inlines.values(),
            f'inline __attribute__((always_inline)) {"::".join(path)}() {{',
            *("    "+line for line in statements), "}"]
    name = "so2src_initialization_" + str(len(builder.declared))
    body.append(f'static ::{"::".join(path[:-1])} {name};')
    return body, name, {origin, *fn.props.inlines}
