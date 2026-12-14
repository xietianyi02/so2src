"""Recover typed namespace object initializers, ordered by original side effects.

For a SysV return split between integer registers, associate each store with
its defining call by provenance. Both the return type and the destination
must agree with the original CU and the ELF object extent.
"""

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.dwarf_expr import DWARFExprParser

from forensics import streaming
from dwarf_header_gen import attribute, spelling, wrapped
from forensics import dwarf, graph_types


def callee(event):
    target = event.get("call")
    if not isinstance(target, dict):
        return None
    target = target.get("load", target)
    return target.get("got") or target.get("plt") if isinstance(target, dict) else None


def qualified(entity):
    parents = dwarf.scopes(entity)
    path = [spelling(p) for p in parents] + [spelling(entity)]
    if (all(p.tag == "DW_TAG_namespace" for p in parents)
            and all(s and s.isascii() and s.isidentifier() for s in path) and path[0] != "std"):
        return path


def arguments(event, formals):
    actual = event.get("args", ())
    if len(formals) > len(actual):
        return None
    result = []
    for value, arg in zip(actual, formals):
        if type(value) is not int or arg.get("encoding") not in (2, 5, 6, 7, 8):
            return None
        bits = 8 * arg["size"]
        value &= (1 << bits) - 1
        if arg["encoding"] == 2:
            if value > 1:
                return None
            result.append("true" if value else "false")
        else:
            if arg["encoding"] in (5, 6) and value & (1 << (bits-1)):
                value -= 1 << bits
            text = f"{value}ULL" if value >= 1 << 63 else str(value)
            if value == -(1 << 63):
                text = "(-9223372036854775807LL - 1)"
            result.append(f'static_cast<{arg["name"]}>({text})')
    return result


def direct_address(parser, var):
    loc = var.attributes.get("DW_AT_location")
    if not loc or loc.form != "DW_FORM_exprloc":
        return None
    try:
        expr = parser.parse_expr(loc.value)
    except (IndexError, KeyError, ValueError):
        return None
    if len(expr) == 1 and expr[0].op_name == "DW_OP_addr":
        return expr[0].args[0]


def prototype(die, visible):
    decl = list(dwarf.chain(die))[-1]
    name = qualified(decl)
    if not name or not dwarf.inherited(die, "external"):
        return
    spec = graph_types.describe(dwarf.target(die))
    key = spec.get("record")
    if not key or spec["indirect"] or key not in visible:
        return
    result = visible[key]
    if not 0 < result["size"] <= 16 or result.get("callingConvention") == 4:
        return
    formals = []
    for param in decl.iter_children():
        if param.tag == "DW_TAG_unspecified_parameters":
            return
        if param.tag != "DW_TAG_formal_parameter":
            continue
        typ = graph_types.describe(dwarf.target(param))
        if (attribute(param, "artificial") or typ["indirect"]
                or typ.get("encoding") not in (2, 5, 6, 7, 8)
                or typ.get("size") not in (1, 2, 4, 8)
                or not typ["name"].isascii() or not all(w.isidentifier() for w in typ["name"].split())):
            return
        formals.append(typ)
    params = ", ".join(p["name"] for p in formals) or "void"
    return dict(path=name, result=key, type=result["name"], width=result["size"], formals=formals,
                source=wrapped(name[:-1], f'{result["name"]} {name[-1]}({params});'))


class Objects:
    def __init__(self, cu, manifest, symbols, functions):
        self.cu = cu
        visible = {"type:{cu:x}:{die:x}".format(**t): t for t in manifest.get("types", ())
                   if not t.get("system") and not t.get("opaqueSlot")}
        self.callees, self.storage, self.receivers = {}, {}, {}
        parser = DWARFExprParser(cu.structs)
        for die in cu.iter_DIEs():
            if die.tag == "DW_TAG_subprogram":
                symbol = dwarf.linkage(die)
                if symbol in functions and (p := prototype(die, visible)):
                    if self.callees.setdefault(symbol, p) != p:
                        self.callees[symbol] = None
            if die.tag != "DW_TAG_variable" or "DW_AT_location" not in die.attributes:
                continue
            symbol = dwarf.linkage(die)
            sym = symbols.get(symbol)
            if (not sym or direct_address(parser, die) != sym["st_value"]
                    or sym["st_info"]["bind"] != "STB_LOCAL"):
                continue
            decl = list(dwarf.chain(die))[-1]
            name = qualified(decl)
            spec = graph_types.describe(dwarf.target(die))
            if not name or spec["indirect"]:
                continue
            if set(spec["modifiers"]) - {"const_type", "typedef"}:
                continue
            record = spec.get("record")
            if record:
                obj = visible.get(record)
                if not obj and 0 < sym["st_size"] <= 1 << 20 and spec.get("typeRef", {}).get("cu") == cu.cu_offset:
                    typ = cu.get_DIE_from_refaddr(spec["typeRef"]["die"])
                    if (typ.tag in ("DW_TAG_class_type", "DW_TAG_structure_type")
                            and attribute(typ, "declaration") and qualified(typ)):
                        # The variable's extent belongs to the live object.
                        # It is not a recovered layout for the whole type.
                        item = dict(path=name, type=record, name=spec["name"],
                                    const="const_type" in spec["modifiers"], width=sym["st_size"],
                                    address=sym["st_value"], **dwarf.ref(die))
                        if self.receivers.setdefault(symbol, item) != item:
                            self.receivers[symbol] = None
                if not obj or obj["size"] != sym["st_size"]:
                    continue
                typename = obj["name"]
            elif spec.get("encoding") in (2, 5, 6, 7, 8) and spec.get("size") == sym["st_size"]:
                typename = spec["name"]
            else:
                continue
            item = dict(path=name, type=record, name=typename, const="const_type" in spec["modifiers"],
                        width=sym["st_size"], **dwarf.ref(die))
            if not record:
                item["encoding"] = spec["encoding"]
            if self.storage.setdefault(symbol, item) != item:
                self.storage[symbol] = None

    def call(self, item):
        api = self.callees.get(callee(item))
        if not api:
            return
        args = arguments(item, api["formals"])
        if args is None:
            return
        return api, "::" + "::".join(api["path"]) + "(" + ", ".join(args) + ")"

    def assignment(self, rows, start):
        # Only consume stores which cover this exact return object. A
        # partial write, a second symbol or an interleaved effect stops it.
        event = rows[start]
        call = self.call(event)
        if not call:
            return
        api, expr = call
        end, symbol, occupied = start + 1, None, set()
        register_offset = {"rax": 0, "rdx": 8}
        while end < len(rows):
            store = rows[end]
            value = store.get("value")
            if not isinstance(value, dict) or value.get("returnedAt") != event["pc"]:
                break
            dst = store.get("write") or {}
            symbol = symbol or dst.get("symbol")
            lo, width = dst.get("displacement"), store.get("width")
            if (symbol != dst.get("symbol") or dst.get("size") != api["width"]
                    or type(lo) is not int or lo != register_offset.get(value.get("register"))
                    or width not in (1, 2, 4, 8) or lo + width > api["width"]):
                return
            span = set(range(lo, lo + width))
            if span & occupied:
                return
            occupied.update(span)
            end += 1
        var = self.storage.get(symbol)
        if (not var or var["type"] != api["result"] or var["width"] != api["width"]
                or len(occupied) != api["width"]):
            return
        qualifier = "const " if var["const"] else ""
        line = f'static __attribute__((used)) {qualifier}::{api["type"]} {var["path"][-1]} = {expr};'
        return end, api["source"], wrapped(var["path"][:-1], line), symbol

    def _origin(self, symbol, files):
        # Storage already matched the ELF symbol, CU, address and full object extent.
        # A bad or missing line table must not discard that independent evidence.
        try:
            die = self.cu.get_DIE_from_refaddr(self.storage[symbol]["die"])
            declaration = files.declaration(die, project_path=True)
            return declaration.get("projectPath"), declaration["line"]
        except (DWARFError, ELFError, KeyError, IndexError, TypeError, ValueError,
                AssertionError, NotImplementedError):
            return None, None

    def blocks(self, function, files):
        rows = function["events"]
        blocks, index, names = [], 0, set()
        while index < len(rows):
            candidate = self.assignment(rows, index)
            if not candidate:
                index += 1
                continue
            stop, decl, code, symbol = candidate
            if symbol in names:
                return []
            names.add(symbol)
            target = callee(rows[index])
            path, line = self._origin(symbol, files)
            if (not blocks or blocks[-1]["target"] != target or blocks[-1]["end"] != index
                    or blocks[-1]["path"] != path):
                blocks.append(dict(start=index, target=target, declaration=decl, definitions=[],
                                   path=path, lines=[]))
            group = blocks[-1]
            group["definitions"].append(code)
            group["lines"].append(line)
            group["end"] = stop
            index = stop
        return blocks


def plans(elf, units, manifest, ledger, *, profile=None):
    """Per-CU, per-address descriptions. Keep no open ELF references."""
    table = elf.get_section_by_name(".symtab")
    if not table or not elf.has_dwarf_info(strict=True) or not ledger.get("initializers"):
        return {}
    symbols = {}
    for symbol in table.iter_symbols():
        if (symbol.name and isinstance(symbol["st_shndx"], int)
                and symbol["st_info"]["type"] == "STT_OBJECT" and symbol["st_size"]):
            symbols[symbol.name] = symbol if symbol.name not in symbols else None
    debug = elf.get_dwarf_info(follow_links=False)
    files = dwarf.SourceFiles(debug, profile)
    result = {}
    for tu in units:
        if tu.get("cuOffset") is None or tu["language"] != "c++":
            continue
        work = {a: ledger["initializers"][hex(a)] for a in tu["addresses"] if hex(a) in ledger["initializers"]}
        if not work:
            continue
        targets = {s for fn in work.values() for ev in fn["events"] if (s := callee(ev))}
        index = Objects(streaming.detached(debug.get_CU_at(tu["cuOffset"])), manifest.get(tu["source"], {}), symbols, targets)
        for address, fn in work.items():
            groups = index.blocks(fn, files)
            if groups:
                result[address] = groups
                fn["typedFactories"] = {block["target"]: index.callees[block["target"]] for block in groups}
            for event in fn["events"]:
                dst = event.get("write") or {}
                if ((obj := dst.get("symbol")) and (item := index.storage.get(obj))
                        and dst.get("size") == item["width"]):
                    fn.setdefault("objectStores", {})[obj] = item
                if callee(event) and (args := event.get("args")) and isinstance(args[0], dict):
                    obj = args[0].get("symbol")
                    if (item := index.storage.get(obj)) and item["type"] and args[0].get("displacement") == 0:
                        fn.setdefault("objectArguments", {})[obj] = item
                    elif ((item := index.receivers.get(obj)) and args[0].get("displacement") == 0
                          and args[0].get("size") == item["width"]):
                        fn.setdefault("constructorStorage", {})[obj] = item
    return result


def constructor_parameters(source, linkage, parameters):
    """Canonical integer arguments of the actual proposed C++ declaration.

    The complete constructor linkage has to match the ELF import. This lets
    LLVM interpret the builtin types in the ABI tree independently of how
    the producing compiler printed a base type in another DWARF entry.
    """
    from clang.cindex import CursorKind, Diagnostic, Index, TranslationUnitLoadError, TypeKind

    name = "constructor.cpp"
    try:
        unit = Index.create().parse(
            name, args=["-target", "x86_64-unknown-linux-gnu", "-std=c++14", "-nostdinc"],
            unsaved_files=[(name, source)])
    except TranslationUnitLoadError:
        return
    if any(d.severity >= Diagnostic.Error for d in unit.diagnostics):
        return
    matches = [c for c in unit.cursor.walk_preorder()
               if c.kind == CursorKind.CONSTRUCTOR and c.mangled_name == linkage]
    if len(matches) != 1:
        return
    args = list(matches[0].get_arguments())
    if len(args) != len(parameters):
        return
    encodings = {TypeKind.BOOL: 2, TypeKind.CHAR_S: 6, TypeKind.SCHAR: 6,
                 TypeKind.SHORT: 5, TypeKind.INT: 5, TypeKind.LONG: 5, TypeKind.LONGLONG: 5,
                 TypeKind.CHAR_U: 8, TypeKind.UCHAR: 8, TypeKind.USHORT: 7,
                 TypeKind.UINT: 7, TypeKind.ULONG: 7, TypeKind.ULONGLONG: 7}
    result = []
    for arg, tree in zip(args, parameters, strict=True):
        typ = arg.type.get_canonical()
        if tree[0] != "NameType" or typ.kind not in encodings or typ.get_size() not in (1, 2, 4, 8):
            return
        result.append(dict(name=tree[1], size=typ.get_size(), encoding=encodings[typ.kind],
                           modifiers=[], indirect=False))
    return result
