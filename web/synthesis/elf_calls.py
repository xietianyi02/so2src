"""Call expressions whose source signatures need additional ABI evidence.

Only the C++ parameters of a non-template function are present in a
linkage name. Resolve missing pointer results by following the same
callee's results to a typed argument. Never guess a return type from the
name of a project function.
"""
from dwarf_header_gen import wrapped
from forensics import itanium
from forensics.constraints import ARGS, VOLATILE
from iced_x86 import Register as R
from synthesis.elf_types import Unsupported, canonical, is_void, require


def clobber(state):
    state.flags = None
    state.memory_version += 1
    state.last_assignment = None
    for reg in VOLATILE:
        state.regs.pop(reg, None)


def consumed_result(state, call, receiver):
    """Recover a missing return class through an ABI-typed use.

    Follow GPR copies through straight-line fallthrough. Stop at entries
    with other predecessors. Check the implicit receiver before using
    Itanium's explicit argument positions on an imported member.
    """
    from iced_x86 import FlowControl as F, InstructionInfoFactory, Mnemonic as M, OpKind, RegisterExt
    from forensics.constraints import WRITES
    from synthesis.elf_layout import integer_object
    from synthesis.elf_c import POINTER

    if not receiver or receiver.kind != "receiver-address":
        return
    types = state.fn.types
    aliases = {r for r, v in state.regs.items() if v == receiver and r not in VOLATILE}
    values = {R.RAX: 8}
    observations = {}

    def witness(reg, typ):
        w = types.width(typ)
        if reg in values and w and w <= values[reg] and types.simple(typ) and not typ.get("record"):
            key = tuple(canonical(typ)), w, typ.get("encoding")
            observations[key] = typ

    pc = call.next_ip
    factory = InstructionInfoFactory()
    while values and pc not in state.joins and (ins := state.instructions.get(pc)):
        if ins.flow_control == F.RETURN:
            witness(R.RAX, state.fn.result)
            break
        if site := state.sites.get(pc):
            symbol = site["target"]
            sig = (types.functions.get(symbol) or {}).get("signature")
            abi = types.import_abi(symbol)
            if (sig and not sig["variadic"] and all(integer_object(types, p) for p in sig["parameters"])):
                for reg, typ in zip(ARGS, sig["parameters"]):
                    witness(reg, typ)
            elif (abi and abi["name"] and ARGS[0] in aliases and
                  abi["name"][:-1] == tuple(receiver.spec["name"].split("::"))):
                for reg, arg in zip(ARGS[1:], abi["parameters"]):
                    if arg[0] != "PointerType":
                        break
                    witness(reg, POINTER)
            if site["kind"] == "tail":
                break
            aliases.difference_update(VOLATILE)
            for r in VOLATILE:
                values.pop(r, None)
            pc = ins.next_ip
            continue
        if ins.flow_control not in (F.NEXT, F.CONDITIONAL_BRANCH):
            break
        copy, same = None, False
        if (ins.mnemonic == M.MOV and ins.op0_kind == ins.op1_kind == OpKind.REGISTER
                and RegisterExt.is_gpr(ins.op1_register) and RegisterExt.size(ins.op1_register) >= 4):
            src = RegisterExt.full_register(ins.op1_register)
            dest = RegisterExt.full_register(ins.op0_register)
            width = RegisterExt.size(ins.op1_register)
            copy = min(width, values[src]) if src in values else None
            same = src in aliases and width == 8
        for use in factory.info(ins).used_registers():
            if use.access in WRITES:
                name = RegisterExt.full_register(use.register)
                aliases.discard(name)
                values.pop(name, None)
        if copy:
            values[dest] = copy
        if same:
            aliases.add(dest)
        pc = ins.next_ip
    if len(observations) == 1:
        return next(iter(observations.values()))


def emit(state, expression, kind, width=8, *, spec=None, tail=False, terminal=False):
    from synthesis.elf_expressions import Value

    clobber(state)
    if terminal or tail:
        discard = terminal or is_void(state.fn.result)
        state.body.append(("" if discard else "return ") + expression + ";")
        state.finished = True
    elif kind == "void":
        state.body.append(expression + ";")
    else:
        name = state.fresh("call")
        ref = "&" if kind == "reference" else ""
        state.body.append(f"auto {ref}{name} = {expression};")
        state.regs[R.RAX] = Value(name, width, kind, spec=spec)


def operands(state, count):
    require(count <= 24, "too-many-call-arguments")
    values = []
    for i in range(count):
        if i < len(ARGS):
            values.append(state.get(ARGS[i]))
        else:
            address = state.sp + 8 * (i - len(ARGS))
            item = require(state.slots.get(address), "unresolved-outgoing-argument")
            values.append(item)
    return values


def local_call(state, node, tail):
    """A directly bound, originally non-inlined free call within this CU."""
    sig = node.get("signature", {})
    types = state.fn.types
    if (sig.get("role") != "function" or not types.cpp or sig.get("variadic")
            or not node.get("local") or node.get("aliases")):
        return False
    callee = itanium.function(node.get("itanium"))
    require(callee and callee["name"] and "::".join(callee["name"]) == sig["qualified"]
            and not callee["result"] and len(callee["parameters"]) == len(sig["parameters"]),
            "unknown-local-function")
    args = []
    for formal, value in zip(sig["parameters"], operands(state, len(sig["parameters"])), strict=True):
        require(not formal["artificial"] and types.simple(formal), "local-call-abi")
        text = types.spell(formal, state.fn.props)
        if formal.get("indirect"):
            require(canonical(formal)[0] == "pointer_type" and value.kind == "pointer", "local-pointer")
            args.append(value.text)
        else:
            require(value.kind == "number" and value.width >= types.width(formal), "local-argument-width")
            args.append(f"static_cast<{text}>({value.text})")
    spec = sig["result"]
    require(is_void(spec) or types.simple(spec), "unsupported-local-result")
    expr = "::" + sig["qualified"] + "(" + ", ".join(args) + ")"
    kind = "void" if is_void(spec) else "pointer" if spec["indirect"] else "number"
    emit(state, expr, kind, types.width(spec), spec=spec, tail=tail)
    return True


def pointer_argument(types, value, formal):
    """Resolve an address also denoting a unique first data member."""
    from synthesis import elf_layout
    require(value.width == 8 and canonical(formal)[0] == "pointer_type"
            and (value.kind == "pointer" or value.constant == 0), "incompatible-pointer")
    if value.kind != "pointer":
        return "nullptr"
    source = (value.spec or {}).get("record")
    wanted = formal.get("record")
    if not source or not wanted or source == wanted:
        return value.text
    path, seen = value.text, set()
    while source != wanted:
        owner = types.nodes.get(source, {})
        require(source in types.names and source not in seen and not owner.get("bases")
                and not owner.get("virtualMethods") and owner.get("tag") in elf_layout.RECORDS,
                "ambiguous-pointer-adjustment")
        seen.add(source)
        choice, _ = elf_layout.subobject(owner, types, 0)
        require(choice and choice.get("name") and not canonical(choice["type"])
                and choice["type"].get("record"), "non-record-first-member")
        source = choice["type"]["record"]
        path = f'&(({path})->{choice["name"]})'
    return path


def member_call(state, node, tail):
    """Use a real same-CU method declaration, also for preemptible PLT calls."""
    from synthesis.elf_layout import integer_object
    from synthesis.elf_types import Function
    types = state.fn.types
    signature = node.get("signature", {})
    if not types.cpp or signature.get("role") != "method" or signature.get("origin") != "project":
        return False
    target = Function(types, node)
    require(not target.sig["variadic"], "unsupported-method-call")
    first = int(bool(target.receiver))
    args = operands(state, len(target.args) + first)
    receiver = None
    if target.receiver:
        receiver = args.pop(0)
        require(receiver.kind == "pointer" and receiver.spec and receiver.spec.get("record") == target.owner,
                "unrelated-method-receiver")
    else:
        declaration = types.imports.get(node["name"])
        require(not target.surface and declaration and declaration["static"]
                and target.owner in types.names, "unconfirmed-static-call")
    props = state.fn.props
    if target.surface and target.owner not in types.surfaces:
        props.forwards.extend(target.props.forwards)
        params = ", ".join(target.parameters) or "void"
        props.declare(target.path[:-1], f"{target.ret} {target.path[-1]}({params}){target.qualifiers};")
    elif not target.surface:
        require(node["name"] in types.imports, "unavailable-method-declaration")
    actuals = []
    for i, (arg, formal, spelling) in enumerate(zip(args, target.args, target.parameters, strict=True), first):
        require(integer_object(types, formal), "member-argument-abi")
        width = types.width(formal)
        if i < len(ARGS):
            # Operand lookup reads the entire ABI register. For a
            # narrow formal preserve the actual defining value, before
            # widening implicit upper zeros into another expression.
            original = state.regs.get(ARGS[i])
            if original and original.width == width:
                arg = original
        if formal["indirect"]:
            actuals.append(pointer_argument(types, arg, formal))
        elif types.simple(formal):
            scalar = state.bits(arg)
            require(scalar.kind == "number", "non-integer-method-argument")
            require(scalar.width >= width or scalar.zero_upper and scalar.width == 4 and width == 8,
                    "incomplete-member-argument")
            value = scalar.text if scalar.width >= width else f"static_cast<unsigned int>({scalar.text})"
            actuals.append(f"static_cast<{spelling}>({value})")
        else:
            if arg.kind == "number" and state.last_assignment and state.last_assignment[0] == arg:
                # A typed full-width store just materialized this value
                # in a trivially copyable object. Reuse the actual object
                # rather than casting an integer to a guessed aggregate.
                arg = state.last_assignment[1]
            require(arg.kind == "object" and arg.width == width and arg.spec.get("record") == formal["record"],
                    "incompatible-aggregate")
            actuals.append(arg.text)
    result = target.result
    require(is_void(result) or integer_object(types, result), "member-return-abi")
    require(not tail or is_void(state.fn.result) or target.ret == state.fn.ret, "member-tail-type")
    kind = ("void" if is_void(result) else "pointer" if result["indirect"]
            else "number" if types.simple(result) else "object")
    access = f"({receiver.text})->" if receiver else "::" + types.names[target.owner] + "::"
    expr = f"{access}{target.path[-1]}({', '.join(actuals)})"
    recording = getattr(state, "record_receiver", False)
    if recording and receiver and not state.receiver_value:
        state.receiver_value = receiver
    if (kind == "void" and receiver and (recording or getattr(state, "tls_regions", None)) and state.active
            and target.owner == state.fn.owner and receiver is state.receiver_value):
        from synthesis import elf_tls
        elf_tls.record(state, state.active.ip, state.active.next_ip, target.path[-1], target.args, actuals)
    emit(state, expr, kind, types.width(result), spec=result, tail=tail)
    return True


def stream(state, param, tail):
    require(not tail, "stream-tail")
    types = state.fn.types
    receiver, argument = operands(state, 2)
    state.fn.props.forwards.append("#include <ostream>")
    if receiver.kind == "deferred-pointer":
        state.results.streams.add(receiver.spec["provider"])
        base = f"(*{receiver.text})"
    elif receiver.kind == "reference":
        base = receiver.text
    else:
        raise Unsupported("untyped-stream")
    if param[0] == "PointerType":
        require(argument.kind == "pointer", "stream-pointer")
        operand = argument.text
    else:
        argument = state.bits(argument)
        require(argument.kind == "number" and param[0] == "NameType", "stream-scalar")
        form = types.imported_type(param)
        operand = f"static_cast<{form}>({argument.text})"
    emit(state, f"{base} << {operand}", "reference")


class Results:
    def __init__(self):
        self.providers = {}
        self.types = {}
        self.streams = set()

    def bind(self, symbol, formal, spelling):
        require(formal[0] == "PointerType", "unbound-return-use")
        require(self.types.setdefault(symbol, (formal, spelling)) == (formal, spelling), "return-type-conflict")

    def publish(self, props):
        for symbol, (scope, leaf) in self.providers.items():
            if symbol in self.types:
                node, typ = self.types[symbol]
                pointee = node[1]
                if pointee[0] == "NameWithTemplateArgs":
                    root = itanium.standard_type(pointee[1])
                    if root and root[0] == "std" and root[-1] in {
                            "basic_istringstream", "basic_ostringstream", "basic_stringstream"}:
                        props.forwards.append("#include <sstream>")
            elif symbol in self.streams:
                typ = "std::ostream *"
            else:
                raise Unsupported("unknown-call-result")
            props.forwards.append(wrapped(scope, f"{typ} {leaf}();"))


def terminal_call(state, abi, *, final=True):
    """A call ending a path, or a discarded result before a proven abort."""
    types = state.fn.types
    path = abi["name"]
    require(types.cpp and path and not abi["cv"] and not abi["ref"] and not abi["result"]
            and path[0] != "std" and path[:-1] not in types.paths, "unresolved-terminal-call")
    args, params = [], []
    for arg, val in zip(abi["parameters"], operands(state, len(abi["parameters"])), strict=True):
        formal = types.imported_type(arg)
        params.append(formal)
        if arg[0] == "PointerType":
            if val.kind == "deferred-pointer":
                state.results.bind(val.spec["provider"], arg, formal)
            else:
                require(val.kind == "pointer" or val.constant == 0, "terminal-pointer")
            args.append(val.text if val.constant is None else "nullptr")
        else:
            path_key = types.paths.get(itanium.qualified(arg))
            enum = path_key and len(path_key) == 1 and types.nodes[path_key[0]]["tag"] == "DW_TAG_enumeration_type"
            require(val.kind == "number" and (enum or (not path_key and arg[0] == "NameType")),
                    "terminal-call-parameter")
            args.append(f"static_cast<{formal}>({val.text})")
    declaration = f'void {path[-1]}({", ".join(params) or "void"});'
    # Standard library parameters must already be declared before this prototype.
    for arg in abi["parameters"]:
        if arg[0] == "PointerType" and arg[1][0] == "NameWithTemplateArgs":
            state.fn.props.forwards.append("#include <iosfwd>")
    state.fn.props.forwards.append(wrapped(path[:-1], declaration))
    expr = "::" + "::".join(path) + "(" + ", ".join(args) + ")"
    emit(state, expr, "void", terminal=final)
    if final:
        # No continuation exists at this particular call instruction.
        # Other callers may have live fallthrough, including a subsequent
        # terminating call. Never infer a global noreturn declaration here.
        state.body.append("__builtin_unreachable();")


def runtime_call(state, symbol, tail):
    """Resolve a Linux C import through its target header and the SysV integer ABI."""
    from synthesis import elf_c

    header = elf_c.HEADERS.get(symbol)
    if not header or symbol in state.data.defined:
        return False
    result, formals = elf_c.LIBC[symbol]
    fn = state.fn
    args = []
    for arg, param in zip(operands(state, len(formals)), formals, strict=True):
        if param["indirect"]:
            require(arg.kind == "pointer" or arg.constant == 0, "runtime-pointer-argument")
            args.append("nullptr" if arg.constant == 0 else arg.text)
        else:
            arg = state.bits(arg)
            require(arg.kind == "number" and arg.width >= param["size"], "runtime-scalar-argument")
            args.append(f'static_cast<{elf_c.spelling(param)}>({arg.text})')
    if tail and not is_void(fn.result):
        require(not is_void(result) and result["indirect"] == fn.result["indirect"]
                and fn.types.width(result) == fn.types.width(fn.result), "runtime-tail-result")
    fn.props.forwards.append(f"#include <{header}>")
    ns = "std::" if header in ("cstring", "cstdlib") else "::"
    expression = f"{ns}{symbol}({', '.join(args)})"
    kind = "void" if is_void(result) else "pointer" if result["indirect"] else "number"
    emit(state, expression, kind, fn.types.width(result), spec=result, tail=tail)
    return True


def dispatch(state, symbol, ins, tail):
    types = state.fn.types
    if not types.cpp:
        from synthesis import elf_c
        if elf_c.dispatch(state, symbol, ins, tail):
            return True
    if getattr(state.fn, "deleting", False) and tail and symbol == "_ZdlPv":
        # The deleting destructor is a target-generated ABI entry, never
        # write an explicit deallocation into the language destructor.
        receiver, = operands(state, 1)
        require(receiver.kind == "pointer" and receiver.spec == state.fn.receiver
                and receiver.text == "this" and symbol not in types.functions, "deallocation-receiver")
        state.fn.deallocation = True
        state.finished = True
        return True
    if (node := types.functions.get(symbol)) and (local_call(state, node, tail) or member_call(state, node, tail)):
        return True
    # The target header owns the standard library's actual declaration.
    if symbol == "abort" and types.cpp and symbol not in types.functions:
        state.fn.props.forwards.append("#include <cstdlib>")
        emit(state, "std::abort()", "void", terminal=True)
        return True
    if types.cpp and runtime_call(state, symbol, tail):
        return True
    if types.cpp:
        from synthesis import elf_variadic
        if elf_variadic.dispatch(state, symbol, tail):
            return True
    tree = types.abi_tree(symbol)
    if param := itanium.stream_insertion(tree):
        stream(state, param, tail)
        return True
    abi = itanium.function(tree)
    if not abi or not abi["name"] or symbol in types.imports or symbol in types.functions:
        return False
    if not tail and ins.next_ip == state.end:
        terminal_call(state, abi)
        return True
    after = state.sites.get(ins.next_ip, {})
    if (not tail and after.get("target") == "abort" and after["encoding"] in ("got", "plt")
            and "abort" not in types.functions):
        terminal_call(state, abi, final=False)
        return True
    path = abi["name"]
    if (not tail and types.cpp and not abi["parameters"] and not abi["result"] and not abi["ref"]
            and not abi["cv"] and path[0] != "std" and path[:-1] not in types.paths):
        if path[:-1] in types.namespaces and state.data.free_declaration(symbol, abi):
            # A linkage-matched return DIE takes precedence over the
            # inference for imports seen only in relocation records.
            return False
        state.results.providers[symbol] = (path[:-1], path[-1])
        emit(state, "::" + "::".join(path) + "()", "deferred-pointer", spec=dict(provider=symbol))
        return True
    return False
