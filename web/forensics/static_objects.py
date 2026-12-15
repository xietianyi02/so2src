"""Associate ELF initialization events with DWARF objects and call signatures."""

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.dwarf_expr import DWARFExprParser

from forensics import streaming
from dwarf_header_gen import attribute, spelling
from forensics import dwarf, graph_types


def callee(event):
    target = event.get("call")
    if not isinstance(target, dict):
        return None
    target = target.get("load", target)
    if isinstance(target, dict):
        return target.get("got") or target.get("plt") or (
            target.get("symbol") if target.get("displacement") == 0 else None
        )


def qualified(entity):
    parents = dwarf.scopes(entity)
    path = [spelling(p) for p in parents] + [spelling(entity)]
    if (all(p.tag == "DW_TAG_namespace" for p in parents)
            and all(s and s.isascii() and s.isidentifier() for s in path) and path[0] != "std"):
        return path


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


def prototype(die):
    """Describe the declared signature without inferring a return ABI from stores."""
    decl = list(dwarf.chain(die))[-1]
    formals = []
    variadic = False
    for param in decl.iter_children():
        if param.tag == "DW_TAG_unspecified_parameters":
            variadic = True
        elif param.tag == "DW_TAG_formal_parameter":
            typ = graph_types.describe(dwarf.target(param))
            formals.append(dict(typ, artificial=bool(dwarf.inherited(param, "artificial"))))
    return dict(qualified=dwarf.qualified(decl), result=graph_types.describe(dwarf.target(die)),
                formals=formals, variadic=variadic, declaration=dwarf.ref(decl))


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
                if symbol in functions:
                    p = prototype(die)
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

    def origin(self, symbol, files):
        # Storage already matched the ELF symbol, CU, address and full object extent.
        # A bad or missing line table must not discard that independent evidence.
        try:
            die = self.cu.get_DIE_from_refaddr(self.storage[symbol]["die"])
            declaration = files.declaration(die, project_path=True)
            return declaration.get("projectPath"), declaration["line"]
        except (DWARFError, ELFError, KeyError, IndexError, TypeError, ValueError,
                AssertionError, NotImplementedError):
            return None, None


def plans(elf, units, manifest, ledger, *, profile=None, path=None, progress=streaming.quiet):
    """Per-CU, per-address descriptions. Keep no open ELF references."""
    table = elf.get_section_by_name(".symtab")
    if not table or not elf.has_dwarf_info(strict=True) or not ledger.get("initializers"):
        return
    symbols = {}
    for symbol in table.iter_symbols():
        if (symbol.name and isinstance(symbol["st_shndx"], int)
                and symbol["st_info"]["type"] == "STT_OBJECT" and symbol["st_size"]):
            symbols[symbol.name] = (dict(st_value=symbol["st_value"], st_size=symbol["st_size"],
                                        st_info=dict(bind=symbol["st_info"]["bind"]))
                                    if symbol.name not in symbols else None)
    debug = elf.get_dwarf_info(follow_links=False)
    items = []
    for tu in units:
        if tu.get("cuOffset") is None or tu["language"] != "c++":
            continue
        work = {a: ledger["initializers"][hex(a)] for a in tu["addresses"] if hex(a) in ledger["initializers"]}
        if not work:
            continue
        items.append(dict(cuOffset=tu["cuOffset"], work=work,
                          types=manifest.get(tu["source"], {}).get("types", ())))
    for updates in streaming.dwarf_tasks(
        path, debug, items, _objects, (symbols, profile), progress, "映射静态对象类型"
    ):
        for address, fields in updates.items():
            ledger["initializers"][hex(address)].update(fields)


def _objects(debug, task, context):
    symbols, profile = context
    files = dwarf.SourceFiles(debug, profile)
    work = task["work"]
    targets = {s for fn in work.values() for ev in fn["events"] if (s := callee(ev))}
    index = Objects(streaming.detached(debug.get_CU_at(task["cuOffset"])), task, symbols, targets)
    for fn in work.values():
        for event in fn["events"]:
            target = callee(event)
            if target and (api := index.callees.get(target)):
                fn.setdefault("callTypes", {})[target] = api
            dst = event.get("write") or event.get("writeTarget") or {}
            if ((obj := dst.get("symbol")) and (item := index.storage.get(obj))
                    and dst.get("size") == item["width"]):
                stores = fn.setdefault("objectStores", {})
                if obj not in stores:
                    path, line = index.origin(obj, files)
                    stores[obj] = dict(item, sourcePath=path, line=line)
            if target and (args := event.get("args")) and isinstance(args[0], dict):
                obj = args[0].get("symbol")
                if (item := index.storage.get(obj)) and item["type"] and args[0].get("displacement") == 0:
                    fn.setdefault("objectArguments", {})[obj] = item
                elif ((item := index.receivers.get(obj)) and args[0].get("displacement") == 0
                      and args[0].get("size") == item["width"]):
                    fn.setdefault("constructorStorage", {})[obj] = item
    return {a: {k: v for k, v in fn.items() if k not in ("events", "name")}
            for a, fn in work.items()}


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
