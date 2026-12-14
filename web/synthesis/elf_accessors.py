"""Reconstruct typed inline reads from exact member paths and inline ranges."""
from dataclasses import replace
from iced_x86 import Decoder, FlowControl, InstructionInfoFactory, Register as R

from dwarf_header_gen import attribute
from forensics import dwarf, graph_types
from forensics.constraints import WRITES
from synthesis.elf_types import canonical, is_void, require


DWARF_GPRS = (R.RAX, R.RDX, R.RCX, R.RBX, R.RSI, R.RDI, R.RBP, R.RSP,
              R.R8, R.R9, R.R10, R.R11, R.R12, R.R13, R.R14, R.R15)


def parameters(data, method):
    cu = data.debug_unit()
    require(method["cu"] == cu.cu_offset, "cross-cu-inline-declaration")
    decl = cu.get_DIE_from_refaddr(method["signatureDie"])
    args = []
    for param in decl.iter_children():
        require(param.tag != "DW_TAG_unspecified_parameters", "variadic-inline")
        if param.tag == "DW_TAG_formal_parameter" and not attribute(param, "artificial"):
            args.append(graph_types.describe(dwarf.target(param)))
    return args


def same_type(a, b):
    return (canonical(a) == canonical(b) and a.get("record") == b.get("record")
            and a.get("typeRef") == b.get("typeRef") and a["name"] == b["name"])


def _effects(data, ref, write):
    """Do not factor a call, a second write or a control transfer into a simple accessor."""
    allowed = write if isinstance(write, (set, frozenset)) else {write}
    factory = InstructionInfoFactory()
    for lo, hi in ref["ranges"]:
        section, start = data.image.locate(lo)
        if section is None:
            return False
        raw = data.image.data(section)[start:start + hi - lo]
        if len(raw) != hi - lo:
            return False
        for ins in Decoder(64, raw, ip=lo):
            if ins.is_invalid or ins.has_lock_prefix or ins.flow_control != FlowControl.NEXT:
                return False
            if ins.ip not in allowed and any(m.access in WRITES for m in factory.info(ins).used_memory()):
                return False
    return True


def _pointer_method(state, interval, *, writes):
    """Resolve formal positions from simultaneous live register descriptions."""
    fn, data = state.fn, state.data
    if not fn.receiver or fn.owner not in fn.types.names:
        return
    types = fn.types
    start, end = interval
    matches = []
    for identifier, ref in types.instances[fn.node["id"]]:
        if not any(lo <= start < end <= hi for lo, hi in ref["ranges"]):
            continue
        node = types.nodes[identifier]
        symbol = node.get("linkage")
        method = types.imports.get(symbol)
        if (not method or method["static"] or method.get("specialization") or method.get("conversion")
                or node.get("origin") != "project" or symbol in data.defined
                or "type:{cu:x}:{owner:x}".format(**method) != fn.owner):
            continue
        result = data.method_result(method)
        if (not is_void(result) if writes else result.get("encoding") != 2 or result["indirect"]):
            continue
        args = parameters(data, method)
        if not args or any(not a.get("record") or canonical(a) not in
                           (["pointer_type"], ["pointer_type", "const_type"]) for a in args):
            continue
        observed = {}
        for item in ref.get("registerArguments", ()):
            if item["count"] != len(args) or not any(lo <= start < end <= hi for lo, hi in item["ranges"]):
                continue
            pos = item["position"]
            value = state.regs.get(DWARF_GPRS[item["register"]])
            if (not value or value.kind != "pointer" or not value.spec or pos >= len(args)
                    or value.spec.get("record") != args[pos].get("record")
                    or observed.setdefault(pos, value) != value):
                break
        else:
            if len(observed) == len(args) and _effects(data, ref, start if writes else None):
                matches.append((identifier, method, args, [observed[i] for i in range(len(args))]))
    if len(matches) == 1:
        return matches[0]


def _inline(state, match, statement):
    identifier, method, formals, actuals = match
    fn, types = state.fn, state.fn.types
    args = [types.spell(arg, fn.props) + f" input_{i}" for i, arg in enumerate(formals)]
    target = types.names[fn.owner] + "::" + method["selector"]
    body = (f'inline {method["result"]} {target}({", ".join(args)}){method["qualifiers"]} {{\n'
            f'    {statement}\n}}')
    require(fn.props.inlines.setdefault(identifier, body) == body, "conflicting-inline-effects")
    return 'this->' + method["selector"] + "(" + ", ".join(a.text for a in actuals) + ")"


def pointer_predicate(state, left, right, interval):
    """A comparison of pointer chains rooted in original method arguments."""
    if not (left.source_field or right.source_field):
        return
    match = _pointer_method(state, interval, writes=False)
    if not match:
        return
    actuals = match[-1]
    used, sides = set(), []
    for value in (left, right):
        fields = []
        while value not in actuals:
            if not value.source_field or value.read_version != state.memory_version:
                return
            value, field = value.source_field
            fields.append(field)
        if actuals.count(value) != 1:
            return
        i = actuals.index(value)
        used.add(i)
        sides.append(f"input_{i}" + "".join("->" + f for f in reversed(fields)))
    if len(used) == len(actuals):
        return _inline(state, match, "return " + " == ".join(sides) + ";")


def pointer_store(state, target, value, ins):
    if not target.source_field or value.kind != "pointer":
        return
    match = _pointer_method(state, (ins.ip, ins.next_ip), writes=True)
    if not match:
        return
    args = match[-1]
    receiver, field = target.source_field
    if args.count(receiver) != 1 or args.count(value) != 1 or any(v not in (receiver, value) for v in args):
        return
    return _inline(state, match, f"input_{args.index(receiver)}->{field} = input_{args.index(value)};")


def read(state, ins, value):
    if not value.member:
        return value
    owner, operand, name, bases, position = value.member
    fn, data = state.fn, state.data
    types = fn.types
    if not types.cpp:
        return value
    options = {}
    for start, end, identifier in types.scopes.get(fn.node["id"], ()):
        if not start <= ins.ip < ins.next_ip <= end:
            continue
        origin = types.nodes[identifier]
        method = types.imports.get(origin.get("linkage"))
        if (origin["origin"] != "project" or not method or method["static"]
                or origin["linkage"] in data.defined or method.get("specialization")):
            continue
        enclosing = "type:{cu:x}:{owner:x}".format(**method)
        if enclosing not in types.names or enclosing not in (owner, *bases):
            continue
        result = data.method_result(method)
        if not same_type(result, value.spec):
            continue
        if method.get("conversion") and not method["parameters"] and position is None:
            options[identifier] = (enclosing, method, None)
        elif position is not None and not method.get("conversion") and enclosing == owner:
            args = parameters(data, method)
            if len(args) == 1 and not args[0]["indirect"] and types.simple(args[0]):
                options[identifier] = (enclosing, method, types.spell(args[0], fn.props))
    if len(options) != 1:
        return value
    (identifier, (key, method, subscript)), = options.items()
    selector, result = method["selector"], method["result"]
    signature = types.names[key] + "::" + selector
    if subscript is None:
        expression = f"static_cast<{result}>({operand})"
        definition = f'{signature}(){method["qualifiers"]}'
        member = name
    else:
        expression = f'({operand}).{selector}(static_cast<{subscript}>({position}))'
        definition = f'{result} {signature}({subscript} index){method["qualifiers"]}'
        member = f"{name}[static_cast<unsigned long>(index)]"
    body = f"inline {definition} {{\n    return this->{member};\n}}"
    require(fn.props.inlines.setdefault(identifier, body) == body, "conflicting-member-read")
    return replace(value, text=expression, member=None)


def pointer_call(state, ins, expression, returned):
    """Factor an imported pointer call with a receiver-only inline origin.

    A typed cast is justified by the accessor's own formal/result DIEs.
    Check that the whole inline range has no other call or memory effect
    and that the imported method consumes this and constants only.
    """
    from forensics import itanium
    from forensics.constraints import ARGS
    from iced_x86 import OpKind

    fn = state.fn
    if (not fn.surface or not fn.receiver or canonical(returned) != ["pointer_type"]
            or returned.get("record") or returned.get("typeRef")):
        return
    recv = state.regs.get(ARGS[0])
    if not recv or recv.text != "this" or recv.spec != fn.receiver:
        return
    types = fn.types
    abi = types.import_abi(state.callee(ins, False))
    if (not abi or len(abi["parameters"]) >= len(ARGS)
            or abi["name"][:-1] not in fn.props.layouts or abi["name"][:-1] not in types.paths):
        return
    if any(state.get(reg).constant is None for reg in ARGS[1:1 + len(abi["parameters"])]):
        return
    possible = []
    for identifier, ref in types.instances[fn.node["id"]]:
        if not any(lo <= ins.ip < hi for lo, hi in ref["ranges"]):
            continue
        node = types.nodes[identifier]
        symbol = node.get("linkage")
        if (not symbol or node.get("role") != "method" or node.get("origin") != "project"
                or symbol in state.data.defined or node.get("templateArguments")):
            continue
        inline = itanium.function(node.get("itanium"))
        if (not inline or not inline["name"] or inline["name"][:-1] != fn.path[:-1]
                or inline["parameters"] or inline["cv"] or inline["ref"]):
            continue
        declaration = state.data.method_declaration(fn.owner, symbol, inline)
        if not declaration:
            continue
        result, _ = declaration
        if canonical(result) != ["pointer_type"] or not result.get("record"):
            continue
        factory = InstructionInfoFactory()
        for pc, item in state.instructions.items():
            if pc == ins.ip or not any(lo <= pc < hi for lo, hi in ref["ranges"]):
                continue
            if (pc > ins.ip or item.flow_control != FlowControl.NEXT or item.op0_kind == OpKind.MEMORY
                    or list(factory.info(item).used_memory())):
                break
        else:
            possible.append((identifier, inline["name"][-1], result, ref["instance"]))
    if len(possible) != 1:
        return
    identifier, leaf, spec, instance = possible[0]
    name = types.spell(spec, fn.props)
    fn.props.declare(fn.path[:-1], f"{name} {leaf}();")
    qualified = "::".join((*fn.path[:-1], leaf))
    body = (f"inline {name} {qualified}() {{\n"
            f"    return static_cast<{name}>({expression});\n}}")
    require(fn.props.inlines.setdefault(identifier, body) == body, "conflicting-inline-call")
    fn.props.forwarded_receivers.setdefault(identifier, set()).add(instance)
    return f"this->{leaf}()", spec, name
