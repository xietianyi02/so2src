"""Recover C/C++ storage from non-executable ELF objects and their relocations."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from math import gcd

from elftools.dwarf.dwarf_expr import DWARFExprParser

from dwarf_header_gen import QUALIFIERS, attribute, spelling, wrapped
from forensics import dwarf, graph_types, itanium
from synthesis import elf_layout
from synthesis.elf_expressions import Value
from synthesis.elf_types import Unsupported, canonical, ident, require, scoped


def quoted(data):
    return '"' + "".join(chr(x) if 32 <= x <= 126 and x not in (34, 63, 92)
                         else f"\\{x:03o}" for x in data) + '"'


def unwrap(die):
    seen = set()
    while die and die.tag in QUALIFIERS:
        require(die.offset not in seen, "cyclic-qualifier")
        seen.add(die.offset)
        die = dwarf.target(die)
    return require(die, "unknown-storage-type")


def count(die):
    ranges = [c for c in die.iter_children() if c.tag == "DW_TAG_subrange_type"]
    require(len(ranges) == 1, "unknown-array-dimension")
    bound, = ranges
    require(attribute(bound, "lower_bound", 0) == 0, "array-origin")
    n = attribute(bound, "count")
    if n is None:
        end = attribute(bound, "upper_bound")
        require(type(end) is int, "unknown-array-bound")
        n = end + 1
    require(type(n) is int and 0 < n <= 65536, "invalid-array-bound")
    return n


def size(die):
    die = unwrap(die)
    if die.tag == "DW_TAG_array_type":
        return count(die) * size(dwarf.target(die))
    width = attribute(die, "byte_size", 8 if die.tag == "DW_TAG_pointer_type" else 0)
    require(type(width) is int and 0 < width <= 1 << 20, "invalid-storage-size")
    return width


class Storage:
    def __init__(self, elf, addresses, types):
        self.elf, self.types = elf, types
        self.addresses = addresses
        self.defined = {n["name"] for n in types.nodes.values()
                        if n["kind"] == "FuncNode" and not n.get("external")}
        self.image = addresses.image
        self.reloc = self.image.relocations[None]
        self.boundaries = defaultdict(list)
        dynamic = elf.get_section_by_name(".dynsym")
        self.exported = {(sym.name, sym["st_value"]): sym["st_other"]["visibility"]
                         for sym in dynamic.iter_symbols() if isinstance(sym["st_shndx"], int)} if dynamic else {}
        self.by_symbol = {}
        self.by_address = defaultdict(list)
        self.variables = None
        self.procedures = None
        self.cu = None
        self.sites = sorted(self.reloc)
        self.objects = defaultdict(list)
        symbols = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
        for sym in symbols.iter_symbols() if symbols else ():
            idx = sym["st_shndx"]
            if not sym.name or not isinstance(idx, int):
                continue
            sec = self.image.sections[idx]
            if not sec["sh_flags"] & 2 or sec["sh_flags"] & 4:
                continue
            va = sym["st_value"]
            if sym["st_info"]["type"] == "STT_OBJECT" and sym["st_size"]:
                self.objects[idx].append(sym)
                self.by_address[va].append(sym)
                self.by_symbol[sym.name] = sym if sym.name not in self.by_symbol else None
            if not ident(sec.name) or sec["sh_type"] != "SHT_PROGBITS" or not sec["sh_size"]:
                continue
            for role, offset in (("__start_", 0), ("__stop_", sec["sh_size"])):
                if sym.name == role + sec.name and va == sec["sh_addr"] + offset:
                    self.boundaries[va].append((sym.name, idx))
        self.executable = [(p["p_vaddr"], p["p_vaddr"] + p["p_memsz"]) for p in elf.iter_segments()
                           if p["p_type"] == "PT_LOAD" and p["p_flags"] & 1]
        self.code = [(s["sh_addr"], s["sh_addr"] + s["sh_size"],
                      s["sh_offset"], s["sh_offset"] + s["sh_size"])
                     for s in self.image.sections if s["sh_flags"] & 4 and s["sh_size"]]
        self.function_ranges = [(n["address"], n["address"] + n["size"]) for n in types.nodes.values()
                                if n["kind"] == "FuncNode" and not n.get("external") and n.get("size")]

    def read(self, address, length):
        index, offset = self.image.locate(address)
        require(index is not None and 0 < length <= 1 << 20, "missing-storage")
        section = self.image.sections[index]
        require(section["sh_flags"] & 6 == 2 and section["sh_type"] == "SHT_PROGBITS"
                and 0 <= offset and offset + length <= section["sh_size"]
                and not any(left < address+length and address < right for left, right in self.executable),
                "not-a-data-object")
        return self.image.data(index)[offset:offset+length]

    def debug_unit(self):
        if self.cu is None:
            require(self.types.tu.get("cuOffset") is not None, "missing-storage-cu")
            debug = self.elf.get_dwarf_info(follow_links=False)
            self.cu = debug.get_CU_at(self.types.tu["cuOffset"])
        return self.cu

    def method_result(self, method):
        cu = self.debug_unit()
        require(method["cu"] == cu.cu_offset, "cross-unit-method")
        die = cu.get_DIE_from_refaddr(method["signatureDie"])
        return graph_types.describe(dwarf.target(die))

    def method_declaration(self, owner, symbol, abi):
        """A pointer-only receiver can have real method DIEs but no complete definition."""
        node = self.types.nodes.get(owner, {})
        if (not node or owner in self.types.visible or node["origin"] != "project"
                or node["tag"] not in elf_layout.RECORDS or not abi.get("name")
                or tuple(node["qualified"].split("::")) != abi["name"][:-1]):
            return
        cu = self.debug_unit()
        if node["cu"] != cu.cu_offset:
            return
        cls = cu.get_DIE_from_refaddr(node["die"])
        matches = [m for m in cls.iter_children() if m.tag == "DW_TAG_subprogram" and dwarf.linkage(m) == symbol]
        if len(matches) != 1:
            return
        method, = matches
        require(not attribute(method, "virtuality") and not attribute(method, "deleted")
                and not attribute(method, "artificial"), "unavailable-method-parameters")
        params = []
        receiver = None
        for p in method.iter_children():
            require(p.tag != "DW_TAG_unspecified_parameters", "variadic-method")
            if p.tag != "DW_TAG_formal_parameter":
                continue
            spec = graph_types.describe(dwarf.target(p))
            if attribute(p, "artificial"):
                require(not receiver and spec.get("record") == owner and spec["indirect"],
                        "implicit-parameter-identity")
                receiver = spec
            else:
                params.append(spec)
        require(receiver and len(params) == len(abi["parameters"]), "missing-receiver-declaration")
        return graph_types.describe(dwarf.target(method)), params

    def free_declaration(self, symbol, abi):
        """Match a missing import signature to the original CU declaration."""
        if abi["ref"] or abi["cv"] or not abi["name"] or abi["name"][0] == "std":
            return
        if self.procedures is None:
            self.procedures = defaultdict(list)
            for die in self.debug_unit().iter_DIEs():
                if (die.tag == "DW_TAG_subprogram" and attribute(die, "declaration")
                        and not attribute(die, "artificial") and dwarf.linkage(die)
                        and all(p.tag == "DW_TAG_namespace" for p in dwarf.scopes(die))):
                    self.procedures[dwarf.linkage(die)].append(die)
        rows = self.procedures.get(symbol, ())
        if len(rows) != 1 or dwarf.qualified(rows[0]) != "::".join(abi["name"]):
            return
        proc, = rows
        args = []
        for child in proc.iter_children():
            if child.tag == "DW_TAG_unspecified_parameters":
                return
            if child.tag == "DW_TAG_formal_parameter":
                if attribute(child, "artificial") or not dwarf.target(child):
                    return
                args.append(graph_types.describe(dwarf.target(child)))
        if len(args) == len(abi["parameters"]):
            return graph_types.describe(dwarf.target(proc)), args

    def variable(self, symbol):
        if self.variables is None:
            cu = self.debug_unit()
            self.variables = defaultdict(list)
            parser = DWARFExprParser(cu.structs)
            for die in cu.iter_DIEs():
                if die.tag != "DW_TAG_variable":
                    continue
                loc = die.attributes.get("DW_AT_location")
                if not loc or loc.form != "DW_FORM_exprloc":
                    continue
                try:
                    ops = parser.parse_expr(loc.value)
                except (IndexError, KeyError, ValueError):
                    continue
                if len(ops) == 1 and ops[0].op_name == "DW_OP_addr":
                    self.variables[ops[0].args[0]].append(die)
        matches = [(v, dwarf.target(v)) for v in self.variables[symbol["st_value"]]
                   if not dwarf.linkage(v) or dwarf.linkage(v) == symbol.name]
        require(len(matches) == 1, "ambiguous-data-origin")
        var, typ = matches[0]
        require(size(typ) == symbol["st_size"], "data-size-conflict")
        return var, unwrap(typ)

    def scalar_definition(self, sym, *, namespace_only=False):
        """Bind a scalar definition to its own DWARF declaration chain."""
        var, typ = self.variable(sym)
        require(typ.tag == "DW_TAG_base_type" and attribute(typ, "encoding") in (2, 5, 6, 7, 8),
                "unknown-scalar-storage")
        declaration = list(dwarf.chain(var))[-1]
        parents = dwarf.scopes(declaration)
        path = tuple(dwarf.qualified(declaration).split("::"))
        member = declaration.tag == "DW_TAG_member" and attribute(declaration, "declaration")
        if member:
            owner = declaration.get_parent()
            require(not namespace_only and self.types.names.get("type:" + dwarf.uid(owner)) == "::".join(path[:-1])
                    and attribute(declaration, "external") and "DW_AT_const_value" not in declaration.attributes,
                    "unresolved-static-declaration")
            parents = dwarf.scopes(owner)
        require(scoped(path) and all(p.tag == "DW_TAG_namespace" for p in parents)
                and (dwarf.linkage(var) or (path[-1] if len(path) == 1 else None)) == sym.name
                and dwarf.inherited(var, "external"), "storage-linkage")
        typename = spelling(typ)
        require(typename and all(ident(s) for s in typename.split()), "storage-name")
        if member:
            code = f'{typename} {"::".join(path)};'
        else:
            sec = self.image.sections[sym["st_shndx"]]
            value = "{}" if sec["sh_type"] == "SHT_NOBITS" else self.initializer(None, typ, sym["st_value"])
            code = wrapped(path[:-1], f"{typename} {path[-1]} = {value};")
        return path, size(typ), code

    def exported_scalars(self):
        """Include data-only namespaces in the source of the defining CU.

        Require independent dynamic export, concrete address, type, size and
        storage evidence. Skip qualified data, shared extents and relocations.
        """
        if not self.types.cpp or self.types.tu.get("cuOffset") is None:
            return
        for (name, address), visibility in sorted(self.exported.items(), key=lambda item: item[0][1]):
            sym = self.by_symbol.get(name)
            if (visibility != "STV_DEFAULT" or not sym or sym["st_value"] != address
                    or sym["st_info"]["bind"] != "STB_GLOBAL" or len(self.by_address[address]) != 1
                    or sym["st_size"] not in (1, 2, 4, 8) or self.references(address, sym["st_size"])):
                continue
            idx = sym["st_shndx"]
            sec = self.image.sections[idx]
            if (sec.name not in (".bss", ".data") or sec["sh_flags"] & 7 != 3
                    or sec["sh_type"] not in ("SHT_NOBITS", "SHT_PROGBITS")
                    or not sec["sh_addr"] <= address <= sec["sh_addr"] + sec["sh_size"] - sym["st_size"]
                    or any(s is not sym and s["st_value"] < address + sym["st_size"]
                           and address < s["st_value"] + s["st_size"] for s in self.objects[idx])):
                continue
            try:
                var, _ = self.variable(sym)
                if canonical(graph_types.describe(dwarf.target(var))):
                    continue
                _, _, code = self.scalar_definition(sym, namespace_only=True)
            except Unsupported:
                continue
            yield name, code

    def string(self, address):
        index, off = self.image.locate(address)
        require(index is not None, "missing-string")
        section = self.image.sections[index]
        flags = section["sh_flags"]
        require(flags & 7 == 2 and section["sh_type"] == "SHT_PROGBITS", "unknown-string-pool")
        if any(lo <= address < hi for lo, hi in self.executable):
            # With a combined R-X PT_LOAD the linker can place .rodata
            # alongside .text. Only admit a semantic, referenced string
            # from a non-executable section here, never generic raw reads.
            require(section.name == ".rodata" or section.name.startswith(".rodata."),
                    "unknown-string-pool")
            text = self.addresses.describe(address).get("string")
            require(text and len(text) < 65536, "unknown-string-pool")
            end = address + len(text) + 1
            file_start = section["sh_offset"] + off
            file_end = file_start + len(text) + 1
            require(off >= 0 and off + len(text) < section["sh_size"]
                    and not any((lo < end and address < hi) or (start < file_end and file_start < stop)
                                for lo, hi, start, stop in self.code)
                    and not any(lo < end and address < hi for lo, hi in self.function_ranges)
                    and not any(address - 8 < pc < end for pc in self.sites), "ambiguous-text-data")
            return quoted(text.encode("ascii"))
        data = self.read(address, min(65536, section["sh_size"] - off))
        text, nul, _ = data.partition(b"\0")
        require(nul, "unterminated-string")
        if not flags & 32:
            # GNU ld may coalesce SHF_STRINGS inputs into ordinary .rodata.
            # Only propose delimited text at a real reference, never an
            # arbitrary byte representation of data, pointers or code.
            require((section.name == ".rodata" or section.name.startswith(".rodata."))
                    and text and all(32 <= b <= 126 or b in (9, 10, 13) for b in text)
                    and not any(address <= pc <= address + len(text) for pc in self.sites),
                    "unknown-string-pool")
        return quoted(text)

    def string_table(self, fn, va):
        index, offset = self.image.locate(va)
        section = self.image.sections[index]
        require(section.name.startswith(".data.rel.ro") and not offset % 8, "missing-readonly-table")
        # The operand must denote the beginning of an array. Follow actual
        # R_X86_64_RELATIVE entries, never integer-looking pointer bytes.
        items, targets = [], []
        for pos in range(va, min(section["sh_addr"]+section["sh_size"], va + 8 * 4096), 8):
            ref = self.reloc.get(pos)
            if not ref or ref.kind != 8 or ref.name:
                break
            try:
                items.append(self.string(ref.addend))
                targets.append(ref.addend)
            except Unsupported:
                break
        require(items, "missing-table-relocations")
        self.read(va, 8 * len(items))
        identity = sha256("\n".join(items).encode()).hexdigest()[:16]
        name = "so2src_strings_" + identity
        alignment = min(section["sh_addralign"], va & -va)
        require(alignment >= 8, "under-aligned-pointer-table")
        # Global arrays may receive a stronger alignment than the constant
        # table that survived in the input. Honor its section and offset.
        attr = f"__attribute__((aligned({alignment}))) " if alignment < 16 else ""
        fn.props.storage[name] = (f"static {attr}const char *const {name}[] = {{\n    " +
                                  ",\n    ".join(items) + "\n};")
        # A switch converted to a lookup table by the optimizer has
        # no independent source object. Retain both the case mapping
        # and the order of literals in each linked merge section.
        cases = None
        if not self.by_address.get(va) and all(
                self.image.sections[self.image.locate(t)[0]]["sh_flags"] & 32 for t in targets):
            cases = sorted(zip(targets, range(len(items)), items))
        return Value(name, 8, "strings", spec={"cases": cases})

    def text_array(self, fn, symbol):
        """Keep the identity of a named character array, not just its text."""
        from synthesis import elf_c
        va = symbol["st_value"]
        expr = self.string(va)
        variable, array = self.variable(symbol)
        declaration = list(dwarf.chain(variable))[-1]
        path = tuple(dwarf.qualified(declaration).split("::"))
        require(symbol["st_info"]["bind"] == "STB_LOCAL" and dwarf.linkage(variable) == symbol.name
                and array.tag == "DW_TAG_array_type" and scoped(path) and path[0] != "std"
                and all(d.tag == "DW_TAG_namespace" for d in dwarf.scopes(declaration)),
                "unconfirmed-text-array")
        spec = graph_types.describe(dwarf.target(array))
        # A compiler can qualify the complete array DIE instead of its
        # element. In either representation the elements are read-only.
        modifiers = canonical(graph_types.describe(dwarf.target(variable)))
        n = count(array)
        require(not spec["indirect"] and modifiers in (["const_type", "array_type"],
                                                       ["array_type", "const_type"])
                and all(spec.get(k) == elf_c.STRING[k] for k in ("size", "encoding", "name"))
                and n == symbol["st_size"] and self.read(va, n).find(b"\0") == n - 1
                and not self.references(va, n), "unconfirmed-text-element")
        fn.props.storage[symbol.name] = wrapped(path[:-1], f"static const char {path[-1]}[{n}] = {expr};")
        return Value("::" + "::".join(path), 8, "pointer", spec=elf_c.STRING,
                     literal_text=self.addresses.describe(va).get("string"))

    def data_array(self, fn, symbol):
        """Bind a namespace array only when ELF, DW_OP_addr and its bounds agree."""
        variable, array = self.variable(symbol)
        require(array.tag == "DW_TAG_array_type" and self.types.cpp, "non-array-address")
        element = dwarf.target(array)
        spec = graph_types.describe(element)
        path = tuple(dwarf.qualified(list(dwarf.chain(variable))[-1]).split("::"))
        require(scoped(path) and path[0] != "std"
                and all(p.tag == "DW_TAG_namespace" for p in dwarf.scopes(list(dwarf.chain(variable))[-1]))
                and (not dwarf.linkage(variable) or dwarf.linkage(variable) == symbol.name),
                "unsupported-array-scope")
        stride = size(element)
        n = count(array)
        require(stride == self.types.width(spec) and stride*n == symbol["st_size"]
                and not spec["indirect"] and not set(spec["modifiers"]) - {"typedef"}
                and not self.references(symbol["st_value"], symbol["st_size"]), "array-extent")
        if key := spec.get("record"):
            require(key in self.types.names and self.types.nodes[key]["layout"] == "dwarf-exact",
                    "unavailable-array-record")
        external = dwarf.inherited(variable, "external")
        require((symbol["st_info"]["bind"] == "STB_LOCAL" and not external)
                or (symbol["st_info"]["bind"] == "STB_GLOBAL" and external), "array-binding")
        name = self.types.spell(spec, fn.props)
        prefix = "" if external else "static "
        fn.props.storage[symbol.name] = wrapped(path[:-1], f"{prefix}{name} {path[-1]}[{n}];")
        return Value("::" + "::".join(path), 8, "array",
                     spec=dict(element=spec, stride=stride, count=n))

    def array_address(self, base, index, scale=1):
        """Keep the proved element stride rather than reinterpreting a byte pointer."""
        geo = base.spec
        require(index and index.kind == "number", "unresolved-array-index")
        if index.constant is not None:
            position, remainder = divmod(index.constant * scale, geo["stride"])
            require(not remainder and 0 <= position < geo["count"], "array-bounds")
            text = str(position)
        elif scale == geo["stride"]:
            text = index.text
        else:
            require(index.scaled and index.scaled[1] * scale == geo["stride"], "array-index-stride")
            text = index.scaled[0]
        spec = geo["element"]
        ptr = dict(spec, modifiers=["pointer_type", *spec["modifiers"]], indirect=True)
        return Value(f"&({base.text}[{text}])", 8, "pointer", spec=ptr)

    def reference(self, fn, va, address, width):
        index, _ = self.image.locate(va)
        require(index is not None, "unknown-relative-target")
        ref = self.reloc.get(va)
        got = not address and width == 8 and self.image.sections[index].name == ".got"
        if got and ref and ref.kind == 18 and ref.name in self.types.tls and not ref.addend:
            return Value(ref.name, 8, "tls-offset")
        pointer = va if address else ref.addend if got and ref and ref.kind == 8 and not ref.name else None
        if pointer is not None and len(self.boundaries.get(pointer, ())) == 1:
            symbol, _ = self.boundaries[pointer][0]
            return Value(symbol, 8, "boundary", spec=dict(direct=address, target=pointer))
        if pointer is not None and len(self.by_address.get(pointer, ())) == 1:
            symbol, = self.by_address[pointer]
            sec = self.image.sections[symbol["st_shndx"]]
            if sec["sh_type"] == "SHT_NOBITS":
                return self.data_array(fn, symbol)
            if (address and self.types.cpp and sec["sh_flags"] & 7 == 2
                    and sec["sh_type"] == "SHT_PROGBITS" and not sec.name.startswith(".data.rel.ro")):
                return self.text_array(fn, symbol)
        if address:
            if self.image.sections[index].name.startswith(".data.rel.ro"):
                return self.string_table(fn, va)
            from synthesis import elf_c
            return Value(self.string(va), 8, "pointer", spec=elf_c.STRING,
                         literal_text=self.addresses.describe(va).get("string"))
        if got and ref and ref.kind == 6 and ref.name and not ref.addend:
            from synthesis import elf_c
            if self.types.import_abi(ref.name) or ref.name in elf_c.LIBC and ref.name not in self.defined:
                return Value(ref.name, 8, "callee")
            sym = self.by_symbol.get(ref.name)
            if not sym and (member := self.types.imported_data.get(ref.name)):
                cu = self.debug_unit()
                key = "type:{cu:x}:{owner:x}".format(**member)
                require(cu.cu_offset == member["cu"] and key in self.types.names
                        and ident(member["field"]), "unconfirmed-imported-member")
                spec = graph_types.describe(cu.get_DIE_from_refaddr(member["typeDie"]))
                require(canonical(spec) in (["pointer_type"], ["pointer_type", "const_type"]),
                        "non-pointer-imported-member")
                pointer = dict(spec, modifiers=["pointer_type", *spec["modifiers"]])
                return Value(f'&::{self.types.names[key]}::{member["field"]}', 8, "pointer", spec=pointer)
            if (sym and self.types.cpp and sym["st_info"]["bind"] == "STB_WEAK"
                    and (tree := self.types.abi_tree(ref.name)) and tree[0] == "LocalName"):
                return self.local_static(fn, sym, tree)
            require(sym is not None and sym["st_info"]["bind"] == "STB_GLOBAL"
                    and self.image.sections[sym["st_shndx"]]["sh_type"] == "SHT_NOBITS",
                    "unknown-got-storage")
            path, extent, code = self.scalar_definition(sym)
            fn.props.storage[ref.name] = code
            return Value("::" + "::".join(path), 8, "global", spec=dict(width=extent))
        raise Unsupported("unresolved-global")

    def access(self, fn, base, off, width, index, scale, address):
        if base.kind == "global" and not address and not off and not index and width == base.spec["width"]:
            return Value(base.text, width)
        if base.kind == "strings" and not address and not off and width == scale == 8 and index:
            from synthesis import elf_c
            require(index.kind == "number" and (index.spec and fn.types.simple(index.spec)
                    or not fn.types.cpp and index.width == 8), "table-index")
            return Value(f"{base.text}[(long)({index.text})]", width, "pointer",
                         spec=None if fn.types.cpp else elf_c.STRING)
        if base.kind == "array":
            if index is None:
                from synthesis.elf_expressions import literal
                position, off = divmod(off, base.spec["stride"])
                index, scale = literal(position * base.spec["stride"], 8), 1
            base = self.array_address(base, index, scale)
            if not off and address:
                return base
            index = None
        if not fn.types.cpp and hasattr(fn, "signatures"):
            from synthesis import elf_c
            item = None
            if not address and not index and base.kind == "pointer" and base.spec:
                field = base.spec.get("view", {}).get(off)
                if field and fn.types.width(field[1]) == width:
                    label, spec = field
                    if not base.spec.get("sparse"):
                        kind = "pointer" if spec["indirect"] else "number"
                        return Value(f"({base.text})->{label}", width, kind, spec=spec)
                    item = spec
            require(base.kind in ("pointer", "number") and base.width == 8 and base.constant is None,
                    "unresolved-memory-base")
            span = f"((unsigned char *)({base.text})"
            if off:
                span += f" + ({off})"
            if index:
                require(index.kind == "number" and (index.width == 8 or index.zero_upper), "unbounded-c-index")
                span += f" + (unsigned long)({index.text}) * {scale}U"
            span += ")"
            if address:
                return Value(span, 8, "pointer", spec=elf_c.POINTER)
            return Value(span, width, "byte-span", spec=item or elf_c.integer(width))
        if base.kind == "pointer":
            if address and not index and fn.types.cpp:
                if receiver := elf_layout.receiver_address(fn, base, off):
                    return receiver
            expr, spec, member = elf_layout.member_path(fn, base, off, width, address, index=index, scale=scale)
            if address:
                ptr = dict(spec, indirect=True, modifiers=["pointer_type", *spec["modifiers"]])
                return Value(f"&({expr})", 8, "pointer", spec=ptr, address_of=None if index else (base, off))
            require(elf_layout.integer_object(fn.types, spec), "unsupported-memory-type")
            kind = "pointer" if spec["indirect"] else "number" if fn.types.simple(spec) else "object"
            direct = (member and member[0] == base.spec.get("record") and not member[3]
                      and member[4] is None and canonical(base.spec) in (["pointer_type"],
                                                                          ["pointer_type", "const_type"]))
            return Value(expr, width, kind, spec=spec, member=member,
                         source_field=(base, member[2]) if direct else None)
        raise Unsupported("unresolved-memory")

    def declare_boundary(self, fn, value, typ):
        va = value.spec["target"]
        name, index = self.boundaries[va][0]
        exported = self.exported.get((name, va))
        # The linker itself can give synthetic section boundaries
        # protected visibility. A GOT load in the original still needs
        # a preemptible declaration at the compilation stage.
        if exported == "STV_PROTECTED" and value.spec["direct"]:
            visibility = ' __attribute__((visibility("protected")))'
        elif not exported and value.spec["direct"]:
            visibility = ' __attribute__((visibility("hidden")))'
        else:
            visibility = ""
        fn.props.forwards.append(f'extern "C"{visibility} {typ} {name}[];')
        self.section(fn, index)

    def section(self, fn, idx):
        """Materialize typed data only when the entire boundary is accounted for."""
        section = self.image.sections[idx]
        name = section.name
        if any(isinstance(k, tuple) and k[:2] == ("section", name) for k in fn.props.storage):
            return
        base = section["sh_addr"]
        total = section["sh_size"]
        alignment = section["sh_addralign"] or 1
        require(self.types.cpp and ident(name) and alignment <= 4096
                and alignment & (alignment-1) == 0, "unsupported-data-section")
        self.read(base, total)
        cursor, lines = base, {}
        for i, symbol in enumerate(sorted(self.objects[idx], key=lambda s: s["st_value"])):
            va = symbol["st_value"]
            require(va == cursor, "incomplete-data-section")
            _, typ = self.variable(symbol)
            decl = self.typename(typ)
            init = self.initializer(fn, typ, va)
            # These are private storage for the section, not aliases or
            # declarations of the methods that originally owned the data.
            align = gcd(alignment, va-base)
            label = "so2src_record_" + sha256(name.encode()).hexdigest()[:12] + "_" + str(i)
            attrs = f'__attribute__((used, section("{name}"), aligned({align})))'
            const = "const " if not section["sh_flags"] & 1 else ""
            lines["section", name, symbol.name] = f'static {attrs} {const}{decl} {label} = {init};'
            cursor += symbol["st_size"]
        require(cursor == base + total and lines, "incomplete-data-section")
        fn.props.storage.update(lines)

    def local_static(self, fn, symbol, tree):
        """Place a constant-initialized COMDAT object in its actual owning scope."""
        var, typ = self.variable(symbol)
        function = next((p for p in reversed(dwarf.scopes(var)) if p.tag == "DW_TAG_subprogram"), None)
        sig = fn.node.get("signatureRef", {})
        name = spelling(var)
        require(fn.node.get("weak") and function and sig.get("die") == function.offset
                and sig.get("cu") == function.cu.cu_offset and itanium.qualified(tree[2]) == (name,)
                and ident(name) and name not in fn.variables and attribute(var, "external"),
                "unconfirmed-static-owner")
        owner = fn.node.get("itanium")
        if owner != tree[1]:
            left, right = itanium.lifetime(owner), itanium.lifetime(tree[1])
            require(left and right and {left["variant"], right["variant"]} <= {1, 2}
                    and dict(left, variant=0) == dict(right, variant=0), "different-static-owner")
        section = self.image.sections[symbol["st_shndx"]]
        va = symbol["st_value"]
        alignment = gcd(section["sh_addralign"], va-section["sh_addr"])
        require(ident(section.name) and 0 < alignment <= 4096 and not alignment & (alignment-1)
                and typ.tag in elf_layout.RECORDS
                and dwarf.target(var) == typ, "unsupported-static-section")
        # A constant initializer can contain relocated addresses. The
        # recursive field walk below additionally requires each relocation
        # to belong to an actual pointer with a known, typed target.
        for pos in self.references(va, size(typ)):
            ref = self.reloc[pos]
            require(va <= pos and pos + 8 <= va + size(typ) and ref.kind == 8 and not ref.name,
                    "unbound-static-address")
        key = "type:" + dwarf.uid(typ)
        node = self.types.nodes.get(key, {})
        require(node.get("layout") == "dwarf-exact" and not node.get("specialMembers")
                and not node.get("virtualMethods"), "dynamic-static-object")
        attrs = f'__attribute__((used, section("{section.name}"), aligned({alignment})))'
        decl = f"static {attrs} {self.typename(typ)} {name} = {self.initializer(fn, typ, va)};"
        require(fn.props.local_storage.setdefault(symbol.name, decl) == decl, "conflicting-static-storage")
        spec = dict(graph_types.describe(typ), indirect=True, modifiers=["pointer_type"])
        return Value("&" + name, 8, "pointer", spec=spec)

    def typename(self, typ):
        key = "type:" + dwarf.uid(typ)
        return require(self.types.names.get(key), "unavailable-data-type")

    def references(self, va, length):
        return self.sites[bisect_left(self.sites, va-7):bisect_left(self.sites, va+length)]

    def empty(self, va, length):
        return not length or (not self.references(va, length) and not any(self.read(va, length)))

    def pointer(self, fn, typ, va, depth):
        if self.empty(va, 8):
            return "nullptr"
        ref = self.reloc.get(va)
        require(ref and ref.kind == 8 and not ref.name and self.references(va, 8) == [va],
                "unsupported-data-relocation")
        pointee = unwrap(dwarf.target(typ))
        matches = self.by_address.get(ref.addend, ())
        if pointee.tag == "DW_TAG_base_type" and attribute(pointee, "encoding") in (6, 8):
            if matches and self.types.cpp:
                require(len(matches) == 1, "ambiguous-text-object")
                return self.text_array(fn, matches[0]).text
            return self.string(ref.addend)
        require(len(matches) == 1, "unknown-data-pointer")
        symbol, = matches
        var, array = self.variable(symbol)
        require(array.tag == "DW_TAG_array_type" and symbol["st_info"]["bind"] == "STB_LOCAL"
                and dwarf.uid(unwrap(dwarf.target(array))) == dwarf.uid(pointee)
                and var.get_parent().tag == "DW_TAG_compile_unit" and ident(spelling(var))
                and dwarf.linkage(var) == symbol.name, "unconfirmed-array-owner")
        element = dwarf.target(array)
        require(element.tag == "DW_TAG_const_type" or dwarf.target(var).tag == "DW_TAG_const_type",
                "mutable-array")
        if symbol.name not in fn.props.storage:
            init = self.initializer(fn, array, ref.addend, depth+1)
            typ = self.typename(pointee)
            fn.props.storage[symbol.name] = f"static const {typ} {spelling(var)}[{count(array)}] = {init};"
        return spelling(var)

    def initializer(self, fn, typ, va, depth=0):
        """Map DWARF fields to aggregate initializers, including explicit
        padding fields in the generated layout. Never serialize a pointer as
        a number or copy an untyped buffer to stand in for a record.
        """
        require(depth < 24, "recursive-initializer")
        typ = unwrap(typ)
        length = size(typ)
        raw = self.read(va, length)
        if typ.tag == "DW_TAG_pointer_type":
            require(length == 8, "pointer-width")
            return self.pointer(fn, typ, va, depth)
        if typ.tag in ("DW_TAG_base_type", "DW_TAG_enumeration_type"):
            require(length in (1, 2, 4, 8) and not self.references(va, length), "unresolved-scalar")
            enum = typ.tag == "DW_TAG_enumeration_type"
            integer = unwrap(dwarf.target(typ)) if enum else typ
            encoding = attribute(integer, "encoding")
            require(encoding in (2, 5, 6, 7, 8), "nonintegral-initializer")
            n = int.from_bytes(raw, "little", signed=encoding in (5, 6))
            if encoding == 2:
                require(n <= 1, "invalid-boolean")
                return "true" if n else "false"
            number = str(n) if n < 1 << 63 else f"{n}ULL"
            if enum:
                name = self.typename(typ)
                for member in typ.iter_children():
                    if (member.tag == "DW_TAG_enumerator" and attribute(member, "const_value") == n
                            and ident(spelling(member))):
                        return name + "::" + spelling(member)
                return f"static_cast<{name}>({number})"
            return number
        if typ.tag == "DW_TAG_array_type":
            element = unwrap(dwarf.target(typ))
            if (element.tag == "DW_TAG_base_type" and attribute(element, "encoding") in (6, 8)
                    and size(element) == 1 and not self.references(va, length) and raw.endswith(b"\0")):
                return quoted(raw.rstrip(b"\0"))
            stride = size(element)
            items = [self.initializer(fn, element, va + i*stride, depth+1) for i in range(count(typ))]
        else:
            union = typ.tag == "DW_TAG_union_type"
            require(union or typ.tag in ("DW_TAG_structure_type", "DW_TAG_class_type"),
                    "unsupported-aggregate")
            require(self.typename(typ), "unavailable-record")
            items, cursor = [], 0
            for member in typ.iter_children():
                require(not attribute(member, "virtuality") and member.tag != "DW_TAG_inheritance",
                        "nonaggregate-layout")
                if member.tag != "DW_TAG_member" or attribute(member, "declaration"):
                    continue
                require(not attribute(member, "artificial") and attribute(member, "bit_size") is None,
                        "unsupported-field")
                if union and items:
                    continue
                off = attribute(member, "data_member_location", 0 if union else None)
                field = dwarf.target(member)
                require(type(off) is int and cursor <= off and off + size(field) <= length
                        and self.empty(va+cursor, off-cursor), "unproven-field-offset")
                if off > cursor:
                    items.append("{}")
                items.append(self.initializer(fn, field, va+off, depth+1))
                cursor = off + size(field)
            require(items and self.empty(va+cursor, length-cursor), "unproven-aggregate-tail")
            if not union and cursor < length:
                items.append("{}")
        return "{}" if self.empty(va, length) else "{" + ", ".join(items) + "}"
