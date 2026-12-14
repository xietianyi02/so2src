"""Typed C++ constructors with staged SysV memory arguments."""
from iced_x86 import FlowControl as F, Register as R

from dwarf_header_gen import wrapped
from forensics import dwarf, itanium, stack_values, static_objects
from forensics.constraints import ARGS
from synthesis import elf_accessors, elf_aggregate_ctors, elf_bitflow, elf_layout
from synthesis.elf_types import Declarations, Unsupported, canonical, ident, require, scoped


def _scalar(data, spec):
    require(not canonical(spec) and spec.get("size") == len(data)
            and spec.get("encoding") in (2, 5, 6, 7, 8)
            and all(type(x) is int for x in data), "unknown-argument-bits")
    values = static_objects.arguments({"args": [int.from_bytes(bytes(data), "little")]}, [spec])
    return require(values, "unknown-integer-argument")[0]


def _data_address(payload):
    if payload and isinstance(payload[0], stack_values.Data):
        start = payload[0].va
        if all(v == stack_values.Data(start+i) for i, v in enumerate(payload)):
            return start


class Arguments:
    def __init__(self, builder, copies, pcs):
        self.builder = builder
        self.storage = builder.storage
        self.types = builder.types
        self.copies = copies
        self.pcs = pcs
        self.props = Declarations()
        self.declared = {}
        self.definitions = {}
        self.providers = set()
        self.defaults = {}
        self.factory = None

    def forwarded(self, child, record, result, formals, values):
        """Resolve a local factory through the caller and nested constructor DIEs."""
        from synthesis.elf_regions import original_arguments

        parents = [(identifier, ref) for identifier, ref in self.types.instances["func:" + self.builder.key]
                   if ref["instance"] in child["callChain"] and self.types.nodes[identifier]["role"] == "function"
                   and all(any(a <= pc < b for a, b in ref["ranges"]) for pc in self.pcs)]
        if not parents:
            return
        require(len(parents) == 1 and not self.factory, "ambiguous-construction-factory")
        identifier, ref = parents[0]
        node = self.types.nodes[identifier]
        abi = itanium.function(node.get("itanium"))
        require(node["origin"] == "project" and not node["external"] and node.get("linkage")
                and node["linkage"] not in self.storage.defined and abi and not abi["result"]
                and scoped(abi["name"]) and tuple(node["namespace"]) == abi["name"][:-1]
                and "::".join(abi["name"]) == node["qualified"] and not abi["ref"] and not abi["cv"]
                and not node.get("templateArguments"), "unsupported-construction-factory")
        parameters, ret = original_arguments(self.storage, node)
        require(ret.get("record") == result and not canonical(ret)
                and len(parameters) == len(formals) == len(abi["parameters"])
                and all(spec.get("encoding") in (2, 5, 6, 7, 8) and not canonical(spec)
                        and original[0] == "NameType"
                        for spec, original in zip(parameters, abi["parameters"])), "factory-argument-type")
        # DWARF and the LLVM demangler need not use the same spelling
        # for the very same fundamental type. Let the target decide.
        for i, (spec, original) in enumerate(zip(parameters, abi["parameters"], strict=True)):
            formal = self.types.spell(spec, self.props)
            encoded = self.types.imported_type(original)
            # A namespace-scope type alias can be redeclared only for
            # the identical type. This works with standard C++ parsers too.
            check = f'factory_input_{identifier.replace(":", "_")}_{i}'
            self.props.storage[identifier, i] = (
                f"using {check} = {formal};\nusing {check} = {encoded};")
        actual = elf_bitflow._actuals(ref, parameters)
        args = require(static_objects.arguments(dict(args=actual), parameters), "unknown-factory-input")
        observed = elf_bitflow._actuals(child, formals)
        forwarded = []
        for spec, val, (_, bits) in zip(formals, observed, values, strict=True):
            width = self.types.width(spec)
            require(width in (1, 2, 4, 8) and val % (1 << (width * 8)) == bits, "factory-store-conflict")
            choices = [i for i, (p, x) in enumerate(zip(parameters, actual))
                       if elf_accessors.same_type(spec, p) and x % (1 << (width * 8)) == bits]
            require(len(choices) == 1 and choices[0] not in forwarded, "ambiguous-factory-transfer")
            forwarded.append(choices[0])
        self.providers.add(identifier)
        inputs = [f"{self.types.spell(spec, self.props)} input_{i}" for i, spec in enumerate(parameters)]
        self.factory = (node, inputs, args)
        return f'::{self.types.names[record]}(' + ", ".join(f"input_{i}" for i in forwarded) + ")"

    def constant(self, va, key):
        candidates = self.storage.by_address.get(va, ())
        require(len(candidates) == 1, "unknown-aggregate-constant")
        symbol, = candidates
        var, typ = self.storage.variable(symbol)
        decl = list(dwarf.chain(var))[-1]
        path = static_objects.qualified(decl)
        require(path and symbol["st_info"]["bind"] == "STB_LOCAL" and dwarf.linkage(var) == symbol.name
                and dwarf.target(var).tag == "DW_TAG_const_type"
                and key == "type:" + dwarf.uid(typ) and symbol.name not in self.builder.declared,
                "unconfirmed-argument-constant")
        value = self.storage.initializer(self, typ, va)
        code = f"static const ::{self.types.names[key]} {path[-1]} = {value};"
        self.declared[symbol.name] = wrapped(path[:-1], code)
        return "::" + "::".join(path)

    def record(self, key, payload, seen=()):
        node = self.types.nodes[key]
        require(key not in seen and len(seen) < 24 and key in self.types.names
                and node["layout"] == "dwarf-exact" and node["tag"] in elf_layout.RECORDS
                and not node["virtualMethods"] and not node["specialMembers"] and not node["bases"]
                and len(payload) == node["size"], "unsupported-value-argument")
        if (va := _data_address(payload)) is not None:
            return self.constant(va, key)
        fields = []
        cursor = 0
        for member in elf_layout.members(node):
            start, width = member["byteOffset"], member["size"]
            spec = member["type"]
            require(type(width) is int and 0 < width <= len(payload)-start and start >= cursor
                    and ident(member["name"]) and not canonical(spec)
                    and all(x in (0, None) for x in payload[cursor:start]), "invalid-value-member")
            part = payload[start:start+width]
            value = (self.record(spec["record"], part, (*seen, key)) if "record" in spec
                     else _scalar(part, spec))
            fields.append(f'item.{member["name"]} = {value};')
            cursor = start + width
        require(fields and all(x in (0, None) for x in payload[cursor:]), "nonempty-argument-padding")
        # Initialize only the actual fields. The source does not get to
        # choose the values of uninitialized padding copied by the ABI.
        return (f'[] {{ ::{self.types.names[key]} item; ' + " ".join(fields) + " return item; }()")

    def temporary(self, key, payload, result, *, transfer=None):
        va = _data_address(payload)
        require(va is not None and not self.storage.references(va, len(payload)), "unknown-temporary-origin")
        raw = self.storage.read(va, len(payload))
        matches = [(identifier, ref) for identifier, ref in self.types.instances["func:" + self.builder.key]
                   if self.types.nodes[identifier].get("role") == "constructor"
                   and any(lo <= pc < hi for pc in self.pcs for lo, hi in ref["ranges"])]
        require(len(matches) == 1, "unresolved-temporary-constructor")
        identifier, ref = matches[0]
        origin = self.types.nodes[identifier]
        require(origin.get("declaration") and origin["origin"] == "project" and origin["linkage"]
                and origin["linkage"] not in self.storage.defined, "unknown-temporary-implementation")
        construction = elf_aggregate_ctors.Construction(self.builder, int.from_bytes(raw, "little"))
        expr, (formals, values) = construction.record(key, 0, (), (origin["declaration"], ref), transfer=transfer)
        require(construction.used == set(range(len(payload))), "incomplete-temporary-construction")
        self.defaults.update(construction.defaults)
        self.providers.add(identifier)
        for name, code in construction.out.items():
            require(self.definitions.setdefault(name, code) == code, "conflicting-temporary-member")
        return self.forwarded(ref, key, result, formals, values) or expr

    def render(self, formals, params, result):
        outgoing = self.copies.frame[R.RSP]
        registers = iter(ARGS[1:])
        args, locals_ = [], []
        for i, (spec, param) in enumerate(zip(formals, params, strict=True)):
            key = spec.get("record")
            if not key:
                reg = next(registers, None)
                value = self.copies.regs.get(reg)
                require(param == ["NameType", spec["name"]] and isinstance(value, tuple)
                        and spec.get("size") and spec["size"] <= len(value), "unsupported-argument-register")
                args.append(_scalar(value[:spec["size"]], spec))
                continue
            node = self.types.nodes[key]
            width = node["size"]
            require(key in self.types.names and type(width) is int and 0 < width <= 4096
                    and node["layout"] == "dwarf-exact", "incomplete-call-argument")
            if not canonical(spec):
                require(itanium.qualified(param) == tuple(node["qualified"].split("::"))
                        and width > 16 and node["callingConvention"] != 4
                        and 0 < (self.types.visible[key].get("alignmentHint") or 0) <= 8,
                        "unsupported-memory-class")
                args.append(self.record(key, self.copies.read(outgoing, width)))
                outgoing += (width+7) // 8 * 8
            else:
                reg = next(registers, None)
                slot = self.copies.regs.get(reg)
                require(canonical(spec) == ["pointer_type", "const_type"] and param[0] == "PointerType"
                        and param[1][0] == "QualType" and param[1][2] == 1
                        and itanium.qualified(param[1][1]) == tuple(node["qualified"].split("::"))
                        and isinstance(slot, stack_values.Address) and slot.stack,
                        "unknown-temporary-argument")
                alignment = self.copies.alignments.get(slot.offset)
                value = self.temporary(key, self.copies.read(slot.offset, width), result, transfer=alignment)
                prefix = f"alignas({alignment}) " if alignment and alignment <= width else ""
                locals_.append(f"{prefix}auto argument_{i} = {value};")
                args.append(f"&argument_{i}")
        require(self.copies.memory.keys() <= self.copies.consumed, "unexplained-argument-store")
        return args, locals_


def lift(builder, index):
    first = builder.rows[index]
    groups = builder.effects[first["pc"]]
    if first.get("write") or len(groups) != 1:
        return
    pcs, = groups
    end = index + len(pcs)
    rows = builder.rows[index:end]
    if not pcs or {r["pc"] for r in rows} != pcs:
        return
    call = max(rows, key=lambda row: row["pc"])
    symbol = static_objects.callee(call)
    life = itanium.lifetime(builder.abi_tree(symbol)) if symbol else None
    if (not life or life["role"] != "constructor" or life["variant"] not in (1, 2)
            or not any(row.get("width") for row in rows)):
        return
    intervals = builder.effect_ranges.get(frozenset(pcs), ())
    require(len(intervals) == 1, "ambiguous-argument-region")
    (start, stop), = intervals
    if not hasattr(builder, "factory_image"):
        builder.factory_image = elf_bitflow.FactoryImage(builder)
    image = builder.factory_image
    if not hasattr(image, "frames"):
        image.frames = stack_values.frames(image.instructions, builder.start)
    frame = image.frames.get(call["pc"], {})
    require(R.RSP in frame and -65536 <= frame[R.RSP] < 0 and frame[R.RSP] % 16 == 8,
            "unknown-argument-frame")
    copies = stack_values.Copies(frame)
    pc = start
    while pc < call["pc"]:
        ins = image.instructions.get(pc)
        require(ins and frame == image.frames.get(pc) and copies.apply(ins), "unresolved-argument-copy")
        pc = ins.next_ip
    terminal = image.instructions.get(pc)
    require(terminal and pc == call["pc"] and terminal.next_ip == stop
            and terminal.flow_control in (F.CALL, F.INDIRECT_CALL) and copies.writes | {pc} == pcs
            and not any(start < i.near_branch_target < stop for i in image.instructions.values()
                        if i.flow_control in (F.CONDITIONAL_BRANCH, F.UNCONDITIONAL_BRANCH)),
            "incomplete-staged-effect")
    address = call["args"][0]
    receiver = copies.regs.get(R.RDI)
    require(isinstance(receiver, stack_values.Address) and not receiver.stack and isinstance(address, dict)
            and address.get("section") == ".bss" and address.get("displacement") == 0, "unproved-call-receiver")
    name = address.get("symbol")
    sym = builder.storage.by_symbol.get(name)
    var = builder.fn.get("objectArguments", {}).get(name)
    require(sym and sym["st_value"] == receiver.offset and var and var["type"] in builder.types.names
            and name not in builder.declared and var["width"] == address["size"] == sym["st_size"]
            and builder.types.names[var["type"]] == var["name"] == "::".join(life["owner"]),
            "staged-object-identity")
    choices, failures, reads = [], [], copies.consumed
    for member in builder.types.nodes[var["type"]]["specialMembers"]:
        if (member["role"] != "constructor" or member.get("deleted")
                or len(member["parameters"]) != len(life["parameters"])):
            continue
        try:
            elf_aggregate_ctors._declaration(builder.types, member)
            copies.consumed = reads.copy()
            inference = Arguments(builder, copies, pcs)
            args, locals_ = inference.render(member["parameters"], life["parameters"], var["type"])
            choices.append((inference, args, locals_))
        except Unsupported as exc:
            failures.append(str(exc))
    require(choices, failures[0] if failures else "unknown-staged-constructor")
    require(len(choices) == 1, "ambiguous-staged-constructor")
    inferred, args, locals_ = choices[0]
    previous = getattr(builder, "aggregate_members", {})
    require(all(previous.get(key, code) == code for key, code in inferred.definitions.items()),
            "conflicting-temporary")
    qualifier = "const " if var["const"] else ""
    typ = "::" + var["name"]
    expr = f'({", ".join(args)})'
    if inferred.factory:
        origin, params, actuals = inferred.factory
        name = origin["qualified"]
        declaration = f'static inline {typ} {origin["name"]}({", ".join(params)})'
        code = [declaration + " {", *(f"    {line}" for line in locals_), f"    return {typ}{expr};", "}"]
        body = wrapped(origin["namespace"], "\n".join(code))
        require(previous.get(origin["id"], body) == body, "conflicting-construction-factory")
        inferred.definitions[origin["id"]] = body
        expr = f' = ::{name}({", ".join(actuals)})'
    elif locals_:
        expr = " = [] { " + " ".join(locals_) + f" return {typ}{expr}; }}()"
    source = f'static {qualifier}{typ} {var["path"][-1]}{expr};'
    builder.output.extend(inferred.props.storage.values())
    builder.output.extend(inferred.declared.values())
    builder.declared.update(inferred.declared)
    builder.output.extend(code for k, code in inferred.definitions.items() if k not in previous)
    builder.aggregate_members = {**previous, **inferred.definitions}
    builder.result.defaults.update(inferred.defaults)
    builder.output.append(wrapped(var["path"][:-1], source))
    builder.declared.add(name)
    builder.result.inlines.update(inferred.providers)
    builder.result.ranges.extend(intervals)
    return end
