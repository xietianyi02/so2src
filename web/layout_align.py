"""Derive measurable compiler/linker layout trials from two x86-64 ELF images."""

from collections import defaultdict
from pathlib import Path
import ast
import json
import re

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from clang_frontend import tree as clang_tree
import project_layout
import link_gc
import initializer_alignment
import weak_binding
import alias_types
from source_batches import descendants, parse, special_members

SECTIONS = (".text", ".data.rel.ro", ".rodata", ".data", ".bss")
SYMBOL = re.compile(r"[a-zA-Z_.$][\w.$]*", re.ASCII)
AUX_FILES = ("symbol-order.txt", "section-order.ld", "input-order.ld", "layout-pool.h", "local.map")


def dynamic_options(elf):
    """Recover public linker settings whose effects are recorded in dynamic metadata."""
    flags = []
    gnu = elf.get_section_by_name(".gnu.hash") is not None
    sysv = elf.get_section_by_name(".hash") is not None
    if gnu or sysv:
        flags.append("--hash-style=" + ("both" if gnu and sysv else "gnu" if gnu else "sysv"))
    if elf.get_section_by_name(".eh_frame_hdr") is not None:
        flags.append("--eh-frame-hdr")
    dynamic = elf.get_section_by_name(".dynamic")
    for tag in dynamic.iter_tags() if dynamic else ():
        if tag.entry.d_tag in ("DT_RPATH", "DT_RUNPATH"):
            modern = tag.entry.d_tag == "DT_RUNPATH"
            flags += [
                "--enable-new-dtags" if modern else "--disable-new-dtags",
                "--rpath=" + (tag.runpath if modern else tag.rpath),
            ]
        if tag.entry.d_tag == "DT_BIND_NOW" or (tag.entry.d_tag == "DT_FLAGS" and tag.entry.d_val & 8):
            flags.extend(["-z", "now"])
    return flags


def import_bindings(elf):
    found = defaultdict(set)
    for section in elf.iter_sections():
        if not isinstance(section, RelocationSection) or not section["sh_flags"] & 2:
            continue
        symbols = elf.get_section(section["sh_link"])
        for relocation in section.iter_relocations():
            kind = relocation["r_info_type"]
            if kind in (6, 7):
                symbol = symbols.get_symbol(relocation["r_info_sym"])
                if symbol["st_shndx"] == "SHN_UNDEF":
                    found[symbol.name].add("got" if kind == 6 else "plt")
    return found


def binding_differences(original, candidate):
    with original.open("rb") as left, candidate.open("rb") as right:
        old, new = (import_bindings(ELFFile(stream)) for stream in (left, right))
    return {
        name: {"original": sorted(old.get(name, ())), "candidate": sorted(new.get(name, ()))}
        for name in sorted(old.keys() | new.keys())
        if old.get(name) != new.get(name)
    }


def evidence(path):
    order, aliases, strings = defaultdict(list), defaultdict(set), []
    got_slots, plt_slots = [], []
    with path.open("rb") as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
        bindings = import_bindings(elf)
        tls = defaultdict(set)
        symbols = elf.get_section_by_name(".dynsym")
        exports = {}
        for entry in symbols.iter_symbols() if symbols else ():
            if (entry["st_info"]["type"] == "STT_FUNC" and isinstance(entry["st_shndx"], int)
                    and entry["st_other"]["visibility"] == "STV_DEFAULT" and SYMBOL.fullmatch(entry.name)):
                exports[entry.name] = entry["st_info"]["bind"] if entry.name not in exports else None
        weak = (
            {
                s.name
                for s in symbols.iter_symbols()
                if s["st_info"]["bind"] == "STB_WEAK" and s["st_shndx"] == "SHN_UNDEF"
            }
            if symbols
            else set()
        )
        excluded = []
        for sym in table.iter_symbols() if table else ():
            index, addr, name = sym["st_shndx"], sym["st_value"], sym.name
            if not isinstance(index, int) or not SYMBOL.fullmatch(name):
                continue
            sec = elf.get_section(index)
            if name.startswith("_ZTS"):
                excluded.append((addr, addr + sym["st_size"]))
            if sec.name in SECTIONS and (
                sym["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT") or name == "__dso_handle"
            ):
                order[sec.name].append((addr, name))
                if sym["st_info"]["type"] == "STT_FUNC":
                    aliases[addr].add(name)
        init = elf.get_section_by_name(".init_array")
        addresses = {}
        if init:
            for i in range(0, init["sh_size"], 8):
                addresses[init["sh_addr"] + i] = int.from_bytes(init.data()[i : i + 8], "little")
        for sec in elf.iter_sections():
            if isinstance(sec, RelocationSection):
                symbols = elf.get_section(sec["sh_link"])
                for rel in sec.iter_relocations():
                    kind = rel["r_info_type"]
                    if kind == 6 and rel["r_info_sym"]:
                        got_slots.append((rel["r_offset"], symbols.get_symbol(rel["r_info_sym"]).name))
                    if kind == 7 and rel["r_info_sym"]:
                        plt_slots.append((rel["r_offset"], symbols.get_symbol(rel["r_info_sym"]).name))
                    if kind in (16, 17, 18) and rel["r_info_sym"]:
                        tls[symbols.get_symbol(rel["r_info_sym"]).name].add(kind)
                    if rel["r_offset"] in addresses and kind == 8 and sec.is_RELA():
                        addresses[rel["r_offset"]] = rel["r_addend"]
            if (
                sec.name.startswith(".rodata")
                and sec["sh_type"] == "SHT_PROGBITS"
                and sec["sh_flags"] & 0x26 == 0x22
                and sec["sh_entsize"] in (0, 1)
            ):
                for m in re.finditer(rb"[^\0]+\0", sec.data()):
                    start = sec["sh_addr"] + m.start()
                    if not any(a < start + len(m[0]) and start < b for a, b in excluded):
                        strings.append((start, m[0][:-1]))
    return dict(
        order={k: sorted(v) for k, v in order.items()},
        aliases=[sorted(v) for v in aliases.values() if len(v) > 1],
        init=list(addresses.values()),
        strings=strings,
        tls=tls,
        weakImports=weak,
        functionBindings=exports,
        bindings=bindings,
        gotOrder=[name for _, name in sorted(got_slots)],
        pltOrder=[name for _, name in sorted(plt_slots)],
    )


def defer_aliases(parts, project, old, new):
    """Early alias declarations can force Clang to emit the target before its peers."""
    shared = set(old["gotOrder"]) & set(new["gotOrder"])
    if [n for n in old["gotOrder"] if n in shared] == [n for n in new["gotOrder"] if n in shared]:
        return
    aliases = [set(group) for group in new["aliases"]]
    original = {name for _, name in old["order"].get(".text", ())}
    edited = []
    for part, tu in zip(parts, project, strict=True):
        data = part.encode()
        move = []
        for node in parse(part, tu["language"]).named_children:
            decl = node.child_by_field_name("body") if node.type == "linkage_specification" else node
            if not decl or decl.type != "declaration" or len(decl.children_by_field_name("declarator")) != 1:
                continue
            fn = decl.child_by_field_name("declarator")
            if fn.type != "function_declarator":
                continue
            ident = fn.child_by_field_name("declarator")
            if not ident or ident.type != "identifier" or ident.text.decode() not in original:
                continue
            name = ident.text.decode()
            attributes = [a for a in decl.named_children if a.type == "attribute_specifier"]
            targets = [
                m.decode()
                for a in attributes
                for m in re.findall(rb'\b(?:__)?alias(?:__)?\s*\(\s*"([\w.$]+)"\s*\)', a.text)
            ]
            if len(targets) != 1 or not any({name, targets[0]} <= group for group in aliases):
                continue
            if len(re.findall(rb"\b" + re.escape(ident.text) + rb"\b", data)) == 1:
                move.append(node)
        if move and data[move[-1].end_byte :].strip():
            for node in reversed(move):
                data = data[: node.start_byte] + data[node.end_byte :]
            data = data.rstrip() + b"\n" + b"\n".join(n.text for n in move) + b"\n"
        edited.append(data.decode())
    if edited != parts:
        return edited


def link_order(project, initializers):
    owners = {a: tu["object"] for tu in project for a in tu["addresses"]}
    desired = list(dict.fromkeys(owners[a] for a in initializers if a in owners))
    reordered = iter(desired)
    return [next(reordered) if tu["object"] in desired else tu["object"] for tu in project]


def tls_binding_trial(parts, project, old, new):
    # TPOFF64 is an initial-exec slot. A DTPMOD64/DTPOFF64 pair uses the
    # dynamic TLS resolver. Change only imports present in both images.
    changed = {
        name
        for name, kinds in old["tls"].items()
        if kinds == {18} and new["tls"].get(name, set()).intersection({16, 17})
    }
    if not changed:
        return
    parts_out = []
    for body, tu in zip(parts, project, strict=True):
        raw = body.encode()
        edits = []
        for decl in descendants(parse(body, tu["language"]), "declaration"):
            ids = decl.children_by_field_name("declarator")
            if len(ids) != 1:
                continue
            ident = ids[0]
            while ident and ident.type != "identifier":
                ident = ident.child_by_field_name("declarator")
            if not ident or (name := ident.text.decode()) not in changed:
                continue
            tokens = {child.text: child for child in decl.named_children}
            if b"extern" not in tokens or not (
                {b"__thread", b"thread_local", b"_Thread_local"} & tokens.keys()
            ):
                continue
            edits.append((decl.start_byte, decl.start_byte, b'__attribute__((tls_model("initial-exec"))) '))
            wrapper = "_ZTH" + str(len(name)) + name
            if b"thread_local" in tokens and wrapper in new["bindings"] and wrapper not in old["bindings"]:
                # An extern "C" identifier that already spells an Itanium name
                # gets a second layer of mangling in Clang's TLS initializer.
                # Recover the real optional hook only if both ELF names prove it.
                actual = "_ZTH" + name[2:] if name.startswith("_Z") else None
                if actual in old["bindings"]:
                    if actual not in old["weakImports"]:
                        continue
                    ref = "so2src_tls_ref_" + name
                    accessor = (
                        f'\nextern "C" __attribute__((weak)) void {actual}();\n'
                        f"static inline auto {ref}() -> decltype(({name})) {{\n"
                        f"    if ({actual}) {actual}();\n    return {name};\n}}\n"
                        f"#define {name} ({ref}())\n"
                    )
                    edits.append((decl.end_byte, decl.end_byte, accessor.encode()))
                token = tokens[b"thread_local"]
                edits.append((token.start_byte, token.end_byte, b"__thread"))
        for lo, hi, replacement in sorted(edits, reverse=True):
            raw = raw[:lo] + replacement + raw[hi:]
        parts_out.append(raw.decode())
    if parts_out != parts:
        return parts_out


def call_sites(tree):
    """Include arguments and the bodies of immediately invoked lambdas."""
    nodes = [tree]
    while nodes:
        node = nodes.pop()
        if node.type == "call_expression":
            yield node
        nodes.extend(reversed(node.named_children))


def bindings_for_sources(parts, project, original, candidate):
    flags, edits = {}, []
    for body, tu in zip(parts, project, strict=True):
        tree = parse(body, tu["language"])
        data = body.encode()
        calls = {
            n.child_by_field_name("function").text.decode()
            for n in call_sites(tree)
            if n.child_by_field_name("function")
        }
        modes = {n: original[n] for n in calls & original.keys() if len(original[n]) == 1}
        if not any(v != candidate.get(n) for n, v in modes.items()):
            edits.append(body)
            continue
        flags[tu["object"]] = ["-fno-plt"] if all(v == {"got"} for v in modes.values()) else ["-fplt"]
        # With a mixed TU the default remains PLT and individual declarations
        # opt in to direct GOT calls on compilers that implement noplt.
        if flags[tu["object"]] == ["-fplt"]:
            positions = set()
            for node in descendants(tree, "function_declarator"):
                ident = node.child_by_field_name("declarator")
                if ident and modes.get(ident.text.decode()) == {"got"}:
                    positions.add(ident.start_byte)
            for pos in sorted(positions, reverse=True):
                data = data[:pos] + b"__attribute__((noplt)) " + data[pos:]
        edits.append(data.decode())
    return flags, edits


def shared_type(node):
    if node.type == "namespace_definition":
        name = node.child_by_field_name("name")
        items = [s for c in node.child_by_field_name("body").named_children if (s := shared_type(c))]
        return (
            ("namespace " + (name.text.decode() if name else "") + " {\n" + "\n".join(items) + "\n}")
            if items
            else ""
        )
    if node.type in (
        "struct_specifier",
        "class_specifier",
        "union_specifier",
        "enum_specifier",
        "type_definition",
        "alias_declaration",
        "using_declaration",
        "namespace_alias_definition",
    ):
        return node.text.decode().rstrip(";") + ";"
    if node.type == "template_declaration" and any(
        c.type in ("class_specifier", "struct_specifier", "alias_declaration") for c in node.named_children
    ):
        return node.text.decode().rstrip(";") + ";"
    if node.type == "preproc_include" and node.child_by_field_name("path").type == "system_lib_string":
        return node.text.decode()
    return ""


def helper_types(tree):
    # A non-type template parameter can refer to a previously declared free
    # function (decltype(&::f), &::f). Keep only the actual prototype, at its
    # original position and with its language linkage. Never carry a body.
    types = [(node, shared_type(node)) for node in tree.named_children]
    needed = {n for _, text in types for n in re.findall(r"&\s*::\s*(\w+)", text, re.ASCII)}
    result = []
    for node, text in types:
        if text:
            result.append(text)
        if not needed:
            continue
        linkage = node.type == "linkage_specification"
        body = node.child_by_field_name("body") if linkage else node
        if not body:
            continue
        for decl in body.named_children if body.type == "declaration_list" else [body]:
            if decl.type != "declaration" or len(decl.children_by_field_name("declarator")) != 1:
                continue
            fn = decl.child_by_field_name("declarator")
            ident = fn.child_by_field_name("declarator") if fn and fn.type == "function_declarator" else None
            if ident and ident.type == "identifier" and ident.text.decode() in needed:
                external = 'extern "C" ' if linkage and node.child_by_field_name("value").text == b'"C"' else ""
                result.append(external + decl.text.decode())
    return result


def inline_imports(parts, project, old, new, *, helper_mode="got"):
    """Compile typed forwarding functions with a per-import PLT/GOT setting.

    This uses Clang's bitcode-library input. The driver never reads or edits IR.
    Limit synthesis to explicit, non-variadic free-function prototypes. The
    compiler and the object verifier check the resulting call instructions.
    """
    edits, helpers, flags = [], {}, {}
    for tu, body in zip(project, parts, strict=True):
        tree, raw = parse(body, tu["language"]), body.encode()
        calls = defaultdict(list)
        for node in call_sites(tree):
            callee = node.child_by_field_name("function")
            if callee and callee.type == "identifier":
                calls[callee.text.decode()].append(callee)
        if not any(old.get(n) == {"plt"} for n in calls) or not any(
            old.get(n) != new.get(n) for n in calls if n in old
        ):
            edits.append(body)
            continue
        replacements, wrappers, handled = [], [], set()
        for fn in descendants(tree, "function_declarator"):
            decl = fn.parent
            while decl and decl.type in ("pointer_declarator", "reference_declarator"):
                decl = decl.parent
            ident, params = fn.child_by_field_name("declarator"), fn.child_by_field_name("parameters")
            if not ident or not params or not decl or decl.type != "declaration":
                continue
            name = ident.text.decode()
            if name in handled or name not in calls or old.get(name) != {helper_mode}:
                continue
            scope = decl.parent
            while scope and scope.type in ("declaration_list", "linkage_specification"):
                scope = scope.parent
            if not scope or scope.type != "translation_unit":
                # Linkage specifications are not permitted inside a function.
                continue
            if not SYMBOL.fullmatch(name) or len(decl.children_by_field_name("declarator")) != 1:
                continue
            prefix = raw[decl.start_byte : ident.start_byte].decode().strip()
            if not re.fullmatch(r"[\w: *&]+", prefix) or "static" in prefix.split():
                continue
            prefix = re.sub(r"\bextern\s+", "", prefix)
            args, formal = [], []
            for param in params.named_children:
                if param.type != "parameter_declaration":
                    break
                text = param.text.decode()
                if text == "void":
                    continue
                if not re.fullmatch(r"[\w: *&]+", text):
                    break
                arg = "so2src_arg_" + str(len(args))
                pd = param.child_by_field_name("declarator")
                while pd and pd.type in ("pointer_declarator", "reference_declarator"):
                    pd = pd.child_by_field_name("declarator") or next(iter(pd.named_children), None)
                if pd and pd.type == "identifier":
                    size = pd.start_byte - param.start_byte
                    text = text[:size] + arg + text[size + len(pd.text) :]
                elif pd and pd.type not in ("abstract_pointer_declarator", "abstract_reference_declarator"):
                    break
                else:
                    text += " " + arg
                args.append(arg)
                formal.append(text)
            else:
                # The ELF and source identifiers agree for these free imports.
                # Preserve that C linkage in both translation units.
                wrapper = "so2src_import_" + name
                proto = f"{prefix} {wrapper}(" + ", ".join(formal or ["void"]) + ")"
                external = 'extern "C" ' if tu["language"] == "c++" else "extern "
                orig = f"{prefix} {name}(" + ", ".join(formal or ["void"]) + ");"
                wrappers.extend(
                    [
                        external + orig,
                        external
                        + "__attribute__((always_inline)) "
                        + proto
                        + " { "
                        + ("" if prefix == "void" else "return ")
                        + name
                        + "("
                        + ", ".join(args)
                        + "); }",
                    ]
                )
                replacements.append((decl.end_byte, decl.end_byte, ("\n" + external + proto + ";").encode()))
                replacements.extend((c.start_byte, c.end_byte, wrapper.encode()) for c in calls[name])
                handled.add(name)
        if wrappers:
            helpers[tu["object"]] = (
                '#include "'
                + Path(tu["header"]).name
                + '"\n'
                + "\n".join([*helper_types(tree), *wrappers])
                + "\n"
            )
            flags[tu["object"]] = ["-fplt" if helper_mode == "got" else "-fno-plt"]
            for start, end, code in sorted(replacements, reverse=True):
                raw = raw[:start] + code + raw[end:]
        edits.append(raw.decode())
    return edits, helpers, flags


def discard_unused_results(folder, parts, project, paths, old_symbols, profile):
    from init_evidence import collect, unused_factory_results

    if not any(
        Path(h).name.startswith("so2src_factory_") for tu in project for h in tu.get("extraHeaders", ())
    ):
        return
    programs = []
    for path in paths:
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            if not table:
                return
            units = [
                dict(name=s.name, address=s["st_value"], size=s["st_size"])
                for s in table.iter_symbols()
                if s.name.startswith("_GLOBAL__sub_I_")
                and s["st_info"]["type"] == "STT_FUNC"
                and s["st_size"]
            ]
        programs.append({fn["name"]: fn for fn in collect(path, units)["initializers"].values()})
    targets = {}
    original, candidate = programs
    for name in sorted(original.keys() & candidate.keys()):
        targets.update(unused_factory_results(original[name], candidate[name]))
    targets = {name: fn for name, fn in targets.items() if name not in old_symbols}
    if not targets:
        return
    edited = []
    for body, tu in zip(parts, project, strict=True):
        raw = body.encode()
        edits = []
        headers = {
            Path(h).stem for h in tu.get("extraHeaders", ()) if Path(h).name.startswith("so2src_factory_")
        }
        if headers and tu["language"] == "c++":
            nodes = clang_tree(folder, tu, profile)
            names = {}
            while nodes:
                node = nodes.pop()
                nodes.extend(node.get("inner", ()))
                if (
                    node.get("kind") == "VarDecl"
                    and node.get("mangledName") in targets
                    and node.get("storageClass") == "static"
                    and not node.get("isUsed")
                    and not node.get("isReferenced")
                ):
                    names[node["name"]] = targets[node["mangledName"]]
            tree = parse(body, "c++")
            for decl in descendants(tree, "init_declarator"):
                ident, call = decl.child_by_field_name("declarator"), decl.child_by_field_name("value")
                if not ident or ident.type != "identifier" or not call or call.type != "call_expression":
                    continue
                name = ident.text.decode()
                if name not in names or len(re.findall(rb"\b" + re.escape(ident.text) + rb"\b", raw)) != 1:
                    continue
                fn = call.child_by_field_name("function").text.decode()
                if not any(fn == ns + "::" + names[name] for ns in headers):
                    continue
                # Only our known trivial two-word aggregate is eligible. Keep the
                # external call and its arguments, while discarding its result.
                if not re.search(rb"\bauto\b", decl.parent.text[: ident.start_byte - decl.parent.start_byte]):
                    continue
                # A scalar dummy would itself generate a global store with
                # -femit-all-decls. An empty aggregate has no fields to store.
                value = b"(static_cast<void>(" + call.text + b"), [] { struct Empty {}; return Empty{}; }())"
                edits.append((call.start_byte, call.end_byte, value))
        for lo, hi, text in sorted(edits, reverse=True):
            raw = raw[:lo] + text + raw[hi:]
        edited.append(raw.decode())
    if edited != parts:
        return edited


def emit_inline_members(folder, parts, project, original, candidate, profile):
    original_names = {name for _, name in original["order"].get(".text", [])}
    candidate_names = {name for _, name in candidate["order"].get(".text", [])}

    def family(name):
        return re.sub(r"([CD])[12]E", r"\g<1>_E", name)

    missing = {family(name) for name in special_members(original_names - candidate_names)}
    if not missing:
        return
    edited = []
    for tu, body in zip(project, parts, strict=True):
        raw = body.encode()
        path = folder / tu["source"]
        if tu["language"] == "c++" and path.is_file() and path.read_bytes().endswith(raw):
            delta = path.stat().st_size - len(raw)
            pending = clang_tree(folder, tu, profile)
            edits = {}
            while pending:
                node = pending.pop()
                children = node.get("inner", ())
                pending.extend(children)
                if (
                    node.get("kind") not in {"CXXConstructorDecl", "CXXDestructorDecl"}
                    or node.get("isImplicit")
                    or family(node.get("mangledName", "")) not in missing
                    or not (
                        node.get("explicitlyDefaulted") == "default"
                        or any(c.get("kind") == "CompoundStmt" for c in children)
                    )
                    or any(c.get("kind") == "UsedAttr" for c in children)
                ):
                    continue
                begin = node.get("range", {}).get("begin", {})
                if (
                    "offset" in begin
                    and "includedFrom" not in begin
                    and 0 <= begin["offset"] - delta < len(raw)
                ):
                    lo = begin["offset"] - delta
                    if node.get("explicitlyDefaulted") == "default":
                        if node["kind"] != "CXXDestructorDecl" or not (
                            node.get("virtual") or any(c.get("kind") == "OverrideAttr" for c in children)
                        ):
                            continue
                        end = node["range"]["end"]
                        hi = end.get("offset", -1) - delta + end.get("tokLen", 0)
                        tail = re.search(rb"=\s*default\s*;?$", raw[lo:hi]) if lo < hi <= len(raw) else None
                        if not tail:
                            continue
                        # A virtual destructor is already nontrivial. An empty
                        # body still invokes the same base and member destructors.
                        edits[lo + tail.start(), hi] = b"{}"
                    edits[lo, lo] = b"__attribute__((used)) "
            for (lo, hi), replacement in sorted(edits.items(), reverse=True):
                raw = raw[:lo] + replacement + raw[hi:]
        edited.append(raw.decode())
    if edited != parts:
        return edited


def operator_bindings(folder, parts, project, old, new, profile):
    """Resolve overloaded operators by their Clang declarations and exact source ranges."""
    changed = {name for name in old if old[name] == {"plt"} and new.get(name) == {"got"}}
    if not changed:
        return
    edited, files, modes = [], {}, {}
    scalar = re.compile(
        r"(?:bool|char|int|long|short|float|double|unsigned|signed)(?: (?:long|short|char|int|unsigned|signed|double))*"
    )
    operators = {"+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "==", "!=", "<", ">", "<=", ">="}
    for tu, body in zip(project, parts, strict=True):
        edited.append(body)
        if tu["language"] != "c++":
            continue
        path = folder / tu["source"]
        nodes = list(clang_tree(folder, tu, profile))
        targets, expressions = {}, []
        while nodes:
            node = nodes.pop()
            nodes.extend(node.get("inner", ()))
            if node.get("mangledName") in changed and node.get("kind") == "CXXMethodDecl":
                targets[node["id"]] = node
            if node.get("kind") == "CXXOperatorCallExpr":
                expressions.append(node)
        raw = body.encode()
        delta = len(path.read_bytes()) - len(raw)

        def span(node):
            pos = node.get("range", {})
            begin, end = pos.get("begin", {}), pos.get("end", {})
            if "includedFrom" in begin or "offset" not in begin or "offset" not in end:
                return None
            lo, hi = begin["offset"] - delta, end["offset"] - delta + end["tokLen"]
            return (lo, hi) if 0 <= lo < hi <= len(raw) else None

        tree = parse(body, "c++")
        replacements, insertions, impl = {}, defaultdict(set), {}
        for expr in expressions:
            kids = expr.get("inner", [])
            if len(kids) != 3 or expr.get("valueCategory") != "lvalue":
                continue
            ref, left, right = kids
            while ref.get("inner"):
                ref = ref["inner"][0]
            method = targets.get(ref.get("referencedDecl", {}).get("id"))
            if not method:
                continue
            param = [c for c in method.get("inner", []) if c.get("kind") == "ParmVarDecl"]
            result = expr["type"].get("desugaredQualType", expr["type"]["qualType"])
            owner = left["type"].get("desugaredQualType", left["type"]["qualType"])
            op = method["name"].removeprefix("operator")
            if (
                op not in operators
                or len(param) != 1
                or result != owner
                or left.get("valueCategory") != "lvalue"
                or not re.fullmatch(r"[a-zA-Z_][\w:, <>]*", owner)
            ):
                continue
            arg = param[0]["type"].get("desugaredQualType", param[0]["type"]["qualType"])
            site, lhs, rhs = span(expr), span(left), span(right)
            if not scalar.fullmatch(arg) or not all((site, lhs, rhs)):
                continue
            if site[0] != lhs[0] or site[1] != rhs[1] or raw[lhs[1] : rhs[0]].strip() != op.encode():
                continue
            if any(lo < site[1] and site[0] < hi for lo, hi in replacements):
                continue
            block = tree.descendant_for_byte_range(*site)
            while block.parent and block.parent.type not in ("translation_unit", "declaration_list"):
                block = block.parent
            if not block.parent:
                continue
            wrapper = "so2src_import" + method["mangledName"]
            proto = f'extern "C" {owner}& {wrapper}({owner}& self, {arg} value)'
            insertions[block.start_byte].add(proto + ";\n")
            impl[wrapper] = (
                proto.replace('extern "C"', 'extern "C" __attribute__((always_inline))')
                + " { return self "
                + op
                + " value; }"
            )
            replacements[site] = wrapper.encode() + b"(" + raw[slice(*lhs)] + b", " + raw[slice(*rhs)] + b")"
        if not replacements:
            continue

        declarations = helper_types(tree)
        helper = helper_name(tu["object"], "c++")
        files[helper] = "\n".join(
            [f'#include "{Path(tu["header"]).name}"', *declarations, *impl.values(), ""]
        )
        modes[tu["object"]] = ["-fno-plt"]
        replacements.update({(at, at): "".join(sorted(lines)).encode() for at, lines in insertions.items()})
        for (lo, hi), replacement in sorted(replacements.items(), reverse=True):
            raw = raw[:lo] + replacement + raw[hi:]
        edited[-1] = raw.decode()
    if files:
        return edited, files, modes


def helper_name(obj, language):
    if not re.fullmatch(r"unit_[0-9]+\.o", obj):
        raise ValueError("无效的编译单元名")
    return "bindings_" + Path(obj).stem + (".cpp" if language == "c++" else ".c")


def auxiliary_files(folder):
    return [
        *(n for n in AUX_FILES if (folder / n).is_file()),
        *(p.name for p in sorted(folder.glob("bindings_unit_*.*")) if p.suffix in (".c", ".cpp")),
    ]


def string_pool(parts, project, sequence):
    sites, values = [], set()
    for i, (body, tu) in enumerate(zip(parts, project, strict=True)):
        for n in descendants(parse(body, tu["language"]), "string_literal"):
            if n.parent.type not in (
                "argument_list",
                "return_statement",
                "pointer_expression",
                "initializer_list",
                "subscript_expression",
            ):
                continue
            if n.parent.parent and n.parent.parent.type in ("attribute", "attribute_specifier"):
                continue
            try:
                v = ast.literal_eval(n.text.decode("ascii")).encode("ascii")
            except (ValueError, SyntaxError, UnicodeError, AttributeError):
                continue
            values.add(v)
            sites.append((i, n.start_byte, n.end_byte, v))
    selected = [(a, v) for a, v in sequence if v in values]
    if len(selected) < 2 or len(set(v for _, v in selected)) != len(selected):
        return
    # Keep original relative offsets only for a contiguous run whose contents
    # are all source literals. Never import unrelated bytes into the project.
    runs = []
    for a, v in selected:
        if not runs or a != runs[-1][-1][0] + len(runs[-1][-1][1]) + 1:
            runs.append([])
        runs[-1].append((a, v))
    rows = max(runs, key=len)
    if len(rows) < 2:
        return
    fields = {v: f"s{i}" for i, (_, v) in enumerate(rows)}
    buffers = [b.encode() for b in parts]
    for i, start, end, v in reversed(sites):
        if v in fields:
            buffers[i] = buffers[i][:start] + ("so2src_literals." + fields[v]).encode() + buffers[i][end:]
    header = ["#pragma once", "struct so2src_literal_pool {"]
    header += [f"    char {fields[v]}[{len(v) + 1}];" for _, v in rows]
    header += [
        "};",
        "#ifdef __cplusplus",
        'extern "C" {',
        "#endif",
        'extern __attribute__((visibility("hidden"))) const struct so2src_literal_pool so2src_literals;',
        "#ifdef SO2SRC_DEFINE_LITERALS",
        "const struct so2src_literal_pool so2src_literals = {",
    ]
    header += ["    " + json.dumps(v.decode("ascii")) + "," for _, v in rows]
    header += ["};", "#endif", "#ifdef __cplusplus", "}", "#endif", ""]
    return [b.decode() for b in buffers], "\n".join(header)


def trials(raw, config, original, candidate, profile, project, *, before_body_repair=False, units=()):
    if not project:
        return
    old, new = evidence(original), evidence(candidate)
    parts = project_layout.parts(raw.decode(), project)
    symbols = {name for sec in old["order"].values() for _, name in sec}
    discarded = discard_unused_results(
        candidate.parent, parts, project, (original, candidate), symbols, profile
    )
    if discarded:
        yield (
            "按初始化账本保留工厂调用并丢弃未使用的返回值",
            project_layout.SEPARATOR.join(discarded).encode(),
            config,
        )
    startup = initializer_alignment.trial(candidate.parent, parts, project, (original, candidate), profile)
    if startup:
        yield (
            "按初始化写入与尾调用修正 C++ 静态初始化",
            project_layout.SEPARATOR.join(startup).encode(),
            config,
        )
    members = emit_inline_members(candidate.parent, parts, project, old, new, profile)
    if members:
        yield ("生成原库中的内联构造或析构变体", project_layout.SEPARATOR.join(members).encode(), config)
    if units:
        from permuter import call_layout, cxx_abi, initializer_records, placement, value_paths
        args = original, candidate.parent, profile, units, project, raw, config, old, new
        trial = placement.proposal(*args)
        if trial:
            yield ("按调用依赖和独立输入节对齐函数、变量与链接绑定", *trial)
        trial = placement.proposal(*args, layout_only=True)
        if trial:
            yield ("保留函数体和调用绑定，仅重排独立输入节", *trial)
        for label, edited in call_layout.trials(original, candidate.parent, parts, project, profile):
            yield label, project_layout.SEPARATOR.join(edited).encode(), config
        abi = cxx_abi.trial(original, candidate.parent, project, parts, profile, config, old, new)
        if abi:
            edited, options = abi
            yield "按 C++ 导入签名、弱定义和比较路径对齐调用", project_layout.SEPARATOR.join(edited).encode(), options
        if config.get("layout", {}).get("linkScript"):
            def remeasure():
                if "-ffunction-sections" in config["flags"] and not config["layout"].get("pool"):
                    return dict(config, layout=dict(config["layout"]), placeInputs=True)
                return config
            fields = initializer_records.trial(candidate.parent, project, parts, profile, original, candidate)
            if fields:
                yield "按静态对象写入顺序、字段宽度和对齐重编", project_layout.SEPARATOR.join(fields).encode(), remeasure()
            values = value_paths.trial(original, candidate.parent, project, parts, profile)
            if values:
                yield "按比较、指针读写和异常清理路径调整函数体", project_layout.SEPARATOR.join(values).encode(), remeasure()
            from permuter import emission
            order = link_gc.relocation_order(candidate.parent, original, project, profile, config, old, new)
            for label, edited, settings in emission.trials(original, candidate, project, parts, profile,
                                                            config, old, units, prelink=order):
                yield label, project_layout.SEPARATOR.join(edited).encode(), settings
            if order:
                yield "按原库函数顺序安排链接器扫描的输入重定位", raw, order
    tls = tls_binding_trial(parts, project, old, new)
    if tls:
        yield ("按动态重定位对齐线程局部变量绑定", project_layout.SEPARATOR.join(tls).encode(), config)
    if profile["kind"] == "blink":
        mixed = operator_bindings(candidate.parent, parts, project, old["bindings"], new["bindings"], profile)
        if mixed:
            edited, files, flags = mixed
            yield (
                "按 C++ 重载声明对齐导入绑定",
                project_layout.SEPARATOR.join(edited).encode(),
                dict(
                    config,
                    layout=dict(
                        config.get("layout", {}),
                        helpers=files,
                        unitFlags=flags,
                        helperMode={n: "-fplt" for n in files},
                    ),
                ),
            )
        for mode, cc_flag in (("plt", "-fplt"), ("got", "-fno-plt")):
            if not any(
                wanted == {mode} and wanted != new["bindings"].get(name)
                for name, wanted in old["bindings"].items()
            ):
                continue
            edited, helpers, flags = inline_imports(
                parts, project, old["bindings"], new["bindings"], helper_mode=mode
            )
            if helpers:
                files = {
                    helper_name(tu["object"], tu["language"]): helpers[tu["object"]]
                    for tu in project
                    if tu["object"] in helpers
                }
                current = config.get("layout", {})
                if files.keys() & current.get("helpers", {}).keys():
                    continue
                settings = dict(
                    config,
                    layout=dict(
                        current,
                        helpers={**current.get("helpers", {}), **files},
                        unitFlags={**current.get("unitFlags", {}), **flags},
                        helperMode={**current.get("helperMode", {}), **{n: cc_flag for n in files}},
                    ),
                )
                combined = weak_binding.trial(edited, project, old, new, settings)
                if combined:
                    both, combined_config = combined
                    yield (
                        "按混合导入和弱引用对齐 GOT 与 PLT",
                        project_layout.SEPARATOR.join(both).encode(),
                        combined_config,
                    )
                yield (
                    "按编译器导入声明内联绑定 " + cc_flag,
                    project_layout.SEPARATOR.join(edited).encode(),
                    settings,
                )
        weak = weak_binding.trial(parts, project, old, new, config)
        if weak:
            edited, settings = weak
            yield "按弱导入保留 GOT 判空和 PLT 调用", project_layout.SEPARATOR.join(edited).encode(), settings
    flags, edited = bindings_for_sources(parts, project, old["bindings"], new["bindings"])
    if flags:
        yield (
            "按逐符号导入绑定试编",
            project_layout.SEPARATOR.join(edited).encode(),
            dict(config, layout=dict(config.get("layout", {}), unitFlags=flags)),
        )
    if not before_body_repair:
        sections = link_gc.sections_trial(original, candidate, profile, config, old, new)
        if sections:
            sections["layout"]["objects"] = link_order(project, old["init"])
        # Public aliases can affect both vtable relocations and emission order.
        # Test the coupled changes first, then isolate them if the compiler
        # rejects the combination or a frozen function would regress.
        renamed = alias_types.trial(parts, project, old, new)
        aliases = defer_aliases(parts, project, old, new) if new["aliases"] else None
        deferred = link_gc.defer_members(parts, project, old, new)
        if sections:
            grouped = renamed or aliases or parts
            grouped = link_gc.defer_members(grouped, project, old, new) or grouped
            pool = string_pool(grouped, project, old["strings"])
            if pool and not config.get("layout", {}).get("pool"):
                edited, header = pool
                yield (
                    "合并验证加载段、C++ 声明顺序和常量池",
                    project_layout.SEPARATOR.join(edited).encode(),
                    dict(sections, layout=dict(sections["layout"], pool=header)),
                )
            if grouped != parts:
                yield (
                    "按 ELF 加载段和 C++ 声明顺序重链",
                    project_layout.SEPARATOR.join(grouped).encode(),
                    sections,
                )
            if aliases:
                yield (
                    "同时对齐加载段和别名声明顺序",
                    project_layout.SEPARATOR.join(aliases).encode(),
                    sections,
                )
            yield "按 ELF 加载段合成节排序脚本", raw, sections
        if renamed:
            settings = link_gc.alias_settings(config, old, new)
            if settings:
                edited = link_gc.defer_members(renamed, project, old, new) or renamed
                yield (
                    "按别名修正方法输入节并合并相同析构变体",
                    project_layout.SEPARATOR.join(edited).encode(),
                    settings,
                )
            yield (
                "用原始参数类型恢复虚表中的方法符号",
                project_layout.SEPARATOR.join(renamed).encode(),
                config,
            )
        if aliases:
            yield "延后别名声明以对齐 GOT 顺序", project_layout.SEPARATOR.join(aliases).encode(), config
        if deferred:
            yield "按函数展开表顺序发射内联析构函数", project_layout.SEPARATOR.join(deferred).encode(), config
    collected = link_gc.trial(original, candidate, profile, config, old, new)
    if collected:
        collected["layout"]["objects"] = link_order(project, old["init"])
        yield "按原库保留构造和析构变体并回收未引用的节", raw, collected
    if before_body_repair:
        # Keep direct calls between local definitions relocatable in the
        # object. Otherwise the assembler may have resolved the displacement
        # before we could compare its destination with the reference library.
        if profile["kind"] == "blink" and "-ffunction-sections" not in config["flags"]:
            yield (
                "分离函数节以核对局部调用",
                raw,
                dict(config, flags=[*config["flags"], "-ffunction-sections"]),
            )
        return
    pool = None if config.get("layout", {}).get("pool") else string_pool(parts, project, old["strings"])
    if pool:
        edited, header = pool
        yield (
            "按原库字符串偏移合成常量池",
            project_layout.SEPARATOR.join(edited).encode(),
            dict(config, layout=dict(config.get("layout", {}), pool=header)),
        )
    if config.get("layout", {}).get("order"):
        return
    layout = dict(config.get("layout", {}), objects=link_order(project, old["init"]))
    clang = profile["kind"] in ("host", "blink") or "clang" in profile.get("compiler", "").lower()
    lld = profile["kind"] in ("host", "blink") or "lld" in profile.get("ld", "").lower()
    driver = profile["kind"] in ("native", "sysroot", "oci") and profile.get(
        "linkDriver", "ld" not in profile
    )
    cflags = list(config["flags"])
    ldflags = list(config["ldflags"])
    if old["aliases"]:

        def base(s):
            return re.sub(r"([CD])[012](?=E)", r"\g<1>_", s) if s.startswith("_Z") else s

        if clang and any(len({base(n) for n in group}) < len(group) for group in old["aliases"]):
            cflags += (["-Xclang"] if profile["kind"] != "blink" else []) + ["-mconstructor-aliases"]
        if lld and any(len({base(n) for n in group}) > 1 for group in old["aliases"]):
            ldflags.append(("-Wl," if driver else "") + "--icf=all")
    cflags += [x for x in ("-ffunction-sections", "-fdata-sections") if x not in cflags]
    layout["order"] = {k: [n for a, n in rows] for k, rows in old["order"].items()}
    layout["lld"] = lld
    name = "symbol-order.txt" if lld else "section-order.ld"
    option = "--symbol-ordering-file=" if lld else "--section-ordering-file="
    ldflags.append(("-Wl," if driver else "") + option + name)
    yield "按原库符号、构造器与折叠关系重链", raw, dict(config, flags=cflags, ldflags=ldflags, layout=layout)


def materialize(folder, layout):
    if layout.get("localDestructors"):
        names = layout["localDestructors"]
        if not all(link_gc.SPECIAL.fullmatch(n) and n.endswith("D0Ev") for n in names):
            raise ValueError("无效的析构函数导出范围")
        (folder / "local.map").write_text("{ local: " + "; ".join(names) + "; };\n")
    if layout.get("inputOrder"):
        (folder / "input-order.ld").write_text(
            link_gc.relocation_script(layout["inputOrder"], layout.get("inputAlignments")))
    if layout.get("linkScript"):
        (folder / "section-order.ld").write_text(layout["linkScript"])
    for name, body in layout.get("helpers", {}).items():
        if not re.fullmatch(r"bindings_unit_[0-9]+\.(?:c|cpp)", name):
            raise ValueError("无效的导入声明文件")
        (folder / name).write_text(body)
    if layout.get("pool"):
        (folder / "layout-pool.h").write_text(layout["pool"])
    if "order" not in layout:
        return
    if layout["lld"]:
        lines = list(dict.fromkeys(n for names in layout["order"].values() for n in names))
        (folder / "symbol-order.txt").write_text("\n".join(lines) + "\n")
    else:
        lines = ["SECTIONS {"]
        for sec, names in layout["order"].items():
            lines.append(f"  {sec} : {{")
            for name in names:
                lines.append(f"    *({sec}.{name})")
                if sec == ".data.rel.ro":
                    lines.append(f"    *({sec}.local.{name})")
            lines.append("  }")
        (folder / "section-order.ld").write_text("\n".join([*lines, "}", ""]))
