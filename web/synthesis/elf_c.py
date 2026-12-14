"""Candidate C interfaces for SysV ELFs without DWARF signatures.

A register width is an ABI hypothesis. Observed byte ranges describe only
the part dereferenced by this function. Neither becomes an original type
fact or a verification input.
"""
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256

from iced_x86 import Decoder, FlowControl, InstructionInfoFactory, Mnemonic as M, OpKind, Register as R, RegisterExt

from forensics import constraints, flow_joins
from synthesis.elf_types import Declarations, Unsupported, ident, is_void, require


def integer(width):
    leaf = {1: "char", 2: "short", 4: "int", 8: "long"}.get(width)
    return dict(name="unsigned " + require(leaf, "c-scalar-width"), size=width,
                indirect=False, modifiers=[], encoding=7)


VOID = dict(name="void", indirect=False, modifiers=[])
POINTER = dict(VOID, indirect=True, modifiers=["pointer_type"])
STRING = dict(name="char", size=1, encoding=6, indirect=True, modifiers=["pointer_type", "const_type"])
BUFFER = dict(STRING, modifiers=["pointer_type"])
SIZE = integer(8)
INT = dict(integer(4), name="int", encoding=5)
LONG = dict(SIZE, name="long", encoding=5)
CONST = dict(POINTER, modifiers=["pointer_type", "const_type"])

# Target C runtime signatures. Only a resolved external relocation can use
# these, never an implementation in the input with the same name.
LIBC = {
    "malloc": (POINTER, (SIZE,)),
    "calloc": (POINTER, (SIZE, SIZE)),
    "realloc": (POINTER, (POINTER, SIZE)),
    "free": (VOID, (POINTER,)),
    "memset": (POINTER, (POINTER, INT, SIZE)),
    "memcpy": (POINTER, (POINTER, CONST, SIZE)),
    "memmove": (POINTER, (POINTER, CONST, SIZE)),
    "memcmp": (INT, (CONST, CONST, SIZE)),
    "memchr": (POINTER, (CONST, INT, SIZE)),
    "strcpy": (BUFFER, (BUFFER, STRING)),
    "strcat": (BUFFER, (BUFFER, STRING)),
    "strlen": (SIZE, (STRING,)),
    "strnlen": (SIZE, (STRING, SIZE)),
    "strcmp": (INT, (STRING, STRING)),
    "strncmp": (INT, (STRING, STRING, SIZE)),
    "lseek": (LONG, (INT, LONG, INT)),
    "lseek64": (LONG, (INT, LONG, INT)),
    "read": (LONG, (INT, POINTER, SIZE)),
    "write": (LONG, (INT, CONST, SIZE)),
    "pread": (LONG, (INT, POINTER, SIZE, LONG)),
    "pwrite": (LONG, (INT, CONST, SIZE, LONG)),
    "close": (INT, (INT,)),
    "ftruncate": (INT, (INT, LONG)),
    "mmap": (POINTER, (POINTER, SIZE, INT, INT, INT, LONG)),
    "munmap": (INT, (POINTER, SIZE)),
    "getenv": (BUFFER, (STRING,)),
    "abort": (VOID, ()),
}

HEADERS = {symbol: header for header, names in (
    ("cstring", ("memset", "memcpy", "memmove", "memcmp", "memchr", "strcpy", "strcat", "strlen", "strcmp", "strncmp")),
    ("string.h", ("strnlen",)),
    ("cstdlib", ("malloc", "calloc", "realloc", "free", "getenv")),
    ("unistd.h", ("lseek", "lseek64", "read", "write", "pread", "pwrite", "ftruncate", "close")),
    ("sys/mman.h", ("mmap", "munmap")),
) for symbol in names}


def result_class(instructions, *, callees=None, returns_from=None):
    """Follow the last GPR return definition backwards on every normal path.

    A negative immediate and a zero or computed result on distinct
    return paths support a signed status candidate. GCC uses negative
    returns in estimating edge probabilities. No argument or field
    changes signedness as a result.
    """
    predecessors, returns = defaultdict(set), set()
    factory = InstructionInfoFactory()
    for pc, ins in instructions.items():
        flow = ins.flow_control
        if flow == FlowControl.RETURN:
            returns.add(pc)
        if flow in (FlowControl.NEXT, FlowControl.CONDITIONAL_BRANCH, FlowControl.CALL, FlowControl.INDIRECT_CALL):
            predecessors[ins.next_ip].add(pc)
        if flow in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH):
            predecessors[ins.near_branch_target].add(pc)
    pending, visited, widths, constants = list(returns), set(), set(), defaultdict(set)
    computed = False
    while pending:
        pc = pending.pop()
        if pc in visited:
            continue
        visited.add(pc)
        ins = instructions[pc]
        if ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
            if returns_from is not None:
                returns_from.add(pc)
            result = (callees or {}).get(pc)
            widths.add(8 if not result or result["indirect"] else result.get("size", 0))
            computed = True
            continue
        if any(u.access in constraints.WRITES and RegisterExt.full_register(u.register) == R.RAX
               for u in factory.info(ins).used_registers()):
            if ins.op0_kind != OpKind.REGISTER or not RegisterExt.is_gpr(ins.op0_register):
                raise Unsupported("implicit-c-return")
            size = RegisterExt.size(ins.op0_register)
            widths.add(size)
            if ins.mnemonic == M.MOV and ins.op1_kind in (
                    OpKind.IMMEDIATE32, OpKind.IMMEDIATE32TO64, OpKind.IMMEDIATE64):
                constants[size].add(ins.immediate(1) % (1 << (8 * size)))
            elif (ins.mnemonic in (M.XOR, M.SUB) and ins.op1_kind == OpKind.REGISTER
                  and ins.op0_register == ins.op1_register):
                constants[size].add(0)
            else:
                computed = True
        else:
            if not predecessors[pc]:
                widths.add(0)
            pending.extend(predecessors[pc] - visited)
    if 0 in widths:
        # At least one normal return has no reaching integer definition.
        # No caller can rely on an integer result on every path. Keep the
        # hypothesis void, so consumers of RAX after this call stay blocked.
        return 0, VOID
    width = max(widths, default=None)
    if callees and returns_from and returns_from == callees.keys() and not constants:
        first = next(iter(callees.values()))
        if width and all(spec == first for spec in callees.values()) and (
                width == first.get("size") and not first["indirect"]):
            return width, first
    if not width:
        return None, VOID
    zero = 0 in constants[width] or width == 8 and 0 in constants[4]
    if (width in (4, 8) and (zero or computed or any(0 in constants[w] for w in widths if w < width))
            and any(n >> (width * 8 - 1) for n in constants[width])):
        return width, INT if width == 4 else LONG
    return width, integer(width)


def access_view(node, layout, nested, path=(), *, pointers=()):
    index = layout["argument"]
    token = sha256(node["key"].encode()).hexdigest()[:12]
    name = f'so2src_view_{token}_{index}' + "".join(f"_{offset:x}" for offset in path)
    fields, lines = {}, [f"struct __attribute__((packed)) {name} {{"]
    declarations = []
    cursor = 0
    sparse = False
    for field in layout["fields"]:
        offset, end = field["offset"], field["end"]
        width = end - offset
        require(cursor <= offset < end <= layout["minBytes"] and field["uses"], "unbounded-c-layout")
        if offset > cursor:
            sparse = True
        label = f"member_{offset:x}"
        if field["ambiguous"] or width not in (1, 2, 4, 8):
            sparse = True
        else:
            child = nested.get((index, (*path, offset))) if width == 8 else None
            if child:
                item, code = access_view(node, child, nested, (*path, offset), pointers=pointers)
                declarations.append(code)
            elif width == 8 and (index, (*path, offset)) in pointers:
                item = POINTER
            else:
                item = integer(width)
            fields[offset] = (label, item)
            lines.append(f'    {spelling(item)} {label};')
        cursor = end
    if sparse:
        # Disjoint ranges do not identify a C record or the extent of
        # any intervening members. Preserve the offsets as byte accesses
        # and carry the known pointee descriptions to subsequent loads.
        return dict(POINTER, sparse=True, view=fields), "\n".join(filter(None, declarations))
    lines.append("};")
    return dict(POINTER, view=fields, name="struct " + name), "\n".join([*declarations, *lines])


@dataclass
class Signature:
    node: dict
    args: list
    result: dict
    views: dict
    tail: str | None


def reconcile_widths(signatures, defined, demands, forwards):
    """Solve full-width ABI uses on the call graph, including tail cycles."""
    origins = defaultdict(set)
    for target, source in forwards:
        origins[target].add(source)
    for name, (_, params) in LIBC.items():
        if name not in defined:
            demands.update((name, i) for i, spec in enumerate(params)
                           if spec["indirect"] or spec.get("size") == 8)
    for name, sig in signatures.items():
        demands.update((name, i) for i in sig.views)
    pending = list(demands)
    while pending:
        key = pending.pop()
        for origin in origins[key] - demands:
            demands.add(origin)
            pending.append(origin)
    for symbol, sig in signatures.items():
        for i, spec in enumerate(sig.args):
            if not spec["indirect"] and (symbol, i) in demands:
                sig.args[i] = integer(8)
        # A 32-bit GPR definition clears the high bits, and so can
        # implement a wide unsigned return. An AL or AX write cannot.
        if (symbol, -1) in demands and sig.result == integer(4):
            sig.result = integer(8)


def index(compiler, units, image):
    originals = [n for n in compiler.graph["entities"].values() if n["kind"] == "FuncNode"
                 and not n.get("external") and n.get("key") in units]
    addresses = {n["address"]: n["name"] for n in originals}
    signatures, errors, pass_through = {}, {}, {}
    demands, forwards = set(), set()
    for node in originals:
        key, symbol = node["key"], node["name"]
        if compiler.tus[node["tu"]]["language"] != "c" or node.get("signature"):
            continue
        try:
            require(ident(symbol) and not symbol.startswith("_Z") and not node.get("aliases")
                    and key == symbol and not node.get("registrations"), "unavailable-c-identity")
            unit = units[key]
            params = [p for p in unit.get("variables", ()) if p.get("kind") == "arg"]
            widths = {p.get("arg_index"): p.get("size") for p in params}
            require(len(params) <= 24 and set(widths) == set(range(len(params))),
                    "unknown-c-arguments")
            args = [integer(widths[i]) for i in range(len(widths))]
            address = node["address"]
            section, start = image.locate(address)
            require(section is not None and 0 < node["size"] <= 32768, "c-function-extent")
            data = image.data(section)[start:start+node["size"]]
            instructions = {i.ip: i for i in Decoder(64, data, ip=address)}
            analysis, _ = constraints.analyze(data, address, follow_pointers=True)
            require(not analysis["truncated"] and instructions, "partial-c-analysis")
            sites = {}
            for group in ("calls", "tails"):
                for site in unit.get("callEvidence", {}).get(group, ()):
                    pc = int(site["pc"], 16)
                    if site["encoding"] == "direct":
                        sites[pc] = addresses.get(int(site.get("targetPc", "0"), 16))
                    elif site["encoding"] in ("got", "plt"):
                        sites[pc] = site["target"]
            needed, edges = constraints.register_demands(instructions, address, symbol, len(args), sites)
            demands.update(needed)
            forwards.update(edges)
            views = {}
            pointers = set()
            if analysis["indirect"]:
                _, live = flow_joins.analyze(instructions)
                constraints.callback_inputs(instructions, address, live, len(args), pointer_fields=pointers)
            nested = {(v["argument"], tuple(v["path"])): v for v in analysis["pointees"]}
            for layout in analysis["layouts"]:
                idx = layout["argument"]
                require(idx < len(args) and (widths[idx] == 8 or (symbol, idx) in needed), "unbound-c-receiver")
                args[idx], views[idx] = access_view(node, layout, nested, pointers=pointers)
            returned = set()
            width, result = result_class(instructions, returns_from=returned)
            if returned:
                bindings = {pc: sites[pc] for pc in returned if pc in sites}
                if returned == bindings.keys() and all(bindings.values()):
                    pass_through[symbol] = instructions, bindings
            targets = set()
            for event in unit.get("callEvidence", {}).get("tails", ()):
                if event.get("encoding") == "direct":
                    targets.add(addresses.get(int(event.get("targetPc", "0"), 16)))
                elif event.get("encoding") in ("plt", "got"):
                    targets.add(event.get("target"))
            tail = next(iter(targets)) if len(targets) == 1 else None
            require(width is not None or tail, "no-c-return-evidence")
            signatures[symbol] = Signature(node, args, result, views, tail)
        except Unsupported as exc:
            errors[key] = str(exc)
    # A return can be forwarded through a tail jump or through a frame
    # teardown with no intervening RAX write. Reconcile each such exit
    # with the other reaching definitions in a bounded fixed point.
    for _ in range(min(32, len(signatures))):
        changed = False
        for sig in signatures.values():
            if sig.tail in signatures:
                result = signatures[sig.tail].result
            elif sig.tail in LIBC and sig.tail not in addresses.values():
                result = LIBC[sig.tail][0]
            elif sig.node["name"] in pass_through:
                code, sites = pass_through[sig.node["name"]]
                results = {}
                for pc, name in sites.items():
                    if name in signatures:
                        results[pc] = signatures[name].result
                    elif name in LIBC and name not in addresses.values():
                        results[pc] = LIBC[name][0]
                if sites.keys() != results.keys():
                    continue
                _, result = result_class(code, callees=results, returns_from=set())
            else:
                continue
            if result != sig.result:
                sig.result = result
                changed = True
        if not changed:
            break
    reconcile_widths(signatures, set(addresses.values()), demands, forwards)
    return signatures, errors


def spelling(spec):
    if "view" in spec and not spec.get("sparse"):
        return spec["name"] + " *"
    if spec["indirect"]:
        return ("const " if "const_type" in spec["modifiers"] else "") + spec["name"] + " *"
    return spec["name"]


class Function:
    receiver = None
    surface = False
    owner = None

    def __init__(self, types, signature, signatures):
        self.types, self.node, self.props = types, signature.node, Declarations()
        self.args, self.result, self.signatures = signature.args, signature.result, signatures
        self.ret = spelling(self.result)
        self.return_classes = set()
        self.variables = [f"arg_{i}" for i in range(len(self.args))]
        for i, text in signature.views.items():
            if text:
                self.props.forwards.append(text)

    def observe_return(self, value):
        """Refine a width-only hypothesis using all paths of the typed lift."""
        if self.result["indirect"] or self.result.get("size") != 8:
            return
        if value.constant == 0:
            return
        if value.kind == "pointer" and value.width == 8:
            self.return_classes.add("string" if value.spec == STRING else "pointer")
            self.result = STRING if self.return_classes == {"string"} else CONST
            self.ret = spelling(self.result)
        else:
            self.return_classes.add("scalar")
        require(len(self.return_classes) == 1, "incompatible-c-return-paths")

    def render(self, statements):
        symbol = self.node["name"]
        prefix = ""
        if self.node.get("local"):
            prefix = "static __attribute__((used)) "
        elif self.node.get("hidden"):
            prefix = '__attribute__((visibility("hidden"))) '
        if self.node.get("weak"):
            prefix += "__attribute__((weak)) "
        args = ", ".join(spelling(p) + " " + n for p, n in zip(self.args, self.variables, strict=True)) or "void"
        head = f"{prefix}{self.ret} {symbol}({args})"
        code = "\n".join([head + " {", *("    " + s for s in statements), "}"])
        return head + ";", code, self.props


def callback(state, ins):
    """Build a typed function-pointer candidate from a witnessed field load.

    The pointer, including the register-indirect form, is a value read
    from the caller's data. No symbol, address constant or object from
    the input ELF participates in the generated definition.
    """
    from synthesis import elf_calls
    count = state.callback_inputs.get(ins.ip)
    if not count:
        return False
    target = state.read(ins, 0)
    require(target.width == 8 and target.kind in ("pointer", "number")
            and target.constant is None, "unsupported-callback-field")
    args = elf_calls.operands(state, count)
    require(all(arg.width == 8 and arg.kind in ("pointer", "number")
                and arg.constant is None for arg in args), "unproved-callback-arguments")
    name = state.fresh("callback")
    params = ", ".join(spelling(POINTER) for arg in args)
    actuals = ", ".join(f"({spelling(POINTER)})({arg.text})" for arg in args)
    state.body.append(f"void (*{name})({params});")
    state.body.append(f"__builtin_memcpy(&{name}, &({target.text}), sizeof({name}));")
    elf_calls.emit(state, f"{name}({actuals})", "void", tail=False)
    return True


def dispatch(state, symbol, ins, tail):
    from synthesis import elf_calls
    fn = state.fn
    if not isinstance(fn, Function):
        return False
    if symbol in fn.signatures:
        callee = fn.signatures[symbol]
        result, params = callee.result, callee.args
        internal = callee.node.get("local")
        require(not internal or callee.node["tu"] == fn.node["tu"], "cross-file-local")
        fn.props.c_declarations.add(callee.node["key"])
        for spec in params:
            if "view" in spec and not spec.get("sparse"):
                fn.props.forwards.append(spec["name"] + ";")
        storage = "static " if internal else ""
    elif symbol in LIBC and symbol not in state.data.defined:
        result, params = LIBC[symbol]
        storage = "extern "
    else:
        raise Unsupported("unknown-c-callee")
    args = []
    for param, value in zip(params, elf_calls.operands(state, len(params)), strict=True):
        width = fn.types.width(param)
        require(value.width >= width and value.kind in ("pointer", "number"), "c-argument-class")
        if param["indirect"]:
            require(value.kind == "pointer" or value.width == 8 or value.constant == 0, "c-pointer-argument")
        args.append(f"({spelling(param)})({value.text})")
    parameters = ", ".join(spelling(p) for p in params) or "void"
    fn.props.forwards.append(f"{storage}{spelling(result)} {symbol}({parameters});")
    kind = "void" if is_void(result) else "pointer" if result["indirect"] else "number"
    expression = f"{symbol}({', '.join(args)})"
    if tail or kind == "void":
        if tail and kind == "void":
            require(is_void(fn.result), "missing-tail-result")
        elf_calls.emit(state, expression, kind, tail=tail, terminal=symbol == "abort" and symbol not in fn.signatures)
        return True
    from synthesis.elf_expressions import Value
    elf_calls.clobber(state)
    name = state.fresh("result")
    state.body.append(f"{spelling(result)} {name} = {expression};")
    state.regs[R.RAX] = Value(name, fn.types.width(result), kind, spec=result)
    return True
