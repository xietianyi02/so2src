"""Derive measurable compiler/linker layout trials from two x86-64 ELF images."""

from collections import defaultdict
from pathlib import Path
import ast
import json
import re

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from clang_frontend import tree as clang_tree
from permuter import imports as import_ast
from permuter.ast_edits import apply, nodes as ast_nodes, snapshot, span as ast_span, terminated
from permuter.scalars import INTEGERS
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


def _binding_modes(parts, project, original, candidate, folder, profile):
    # A missing candidate relocation is a discrepancy too. Only the original
    # ELF and the compiler's odr-use of its declaration are prerequisites.
    symbols = {n for n, mode in original.items() if mode and mode <= {"plt", "got"}}
    if not any(original[n] != candidate.get(n) for n in symbols):
        return
    for body, tu in zip(parts, project, strict=True):
        refs = import_ast.references(body, tu, symbols, folder=folder, profile=profile)
        changed = {n: original[n] - candidate.get(n, set()) or original[n] for n in refs
                   if original[n] != candidate.get(n)}
        if changed:
            yield tu, body, refs, changed


def _flag_trials(modes):
    """Try the disagreement's direction, including both directions for a mixed TU."""
    preferred, alternate = {}, {}
    for tu, _, _, changed in modes:
        choices = [flag for kind, flag in (("got", "-fno-plt"), ("plt", "-fplt"))
                   if any(kind in wanted for wanted in changed.values())]
        preferred[tu["object"]] = [choices[0]]
        alternate[tu["object"]] = [choices[-1]]
    if preferred:
        yield preferred
    if alternate != preferred:
        yield alternate


def bindings_for_sources(parts, project, original, candidate, *, folder=None, profile=None):
    """Compiler options only. The complete snapshot stays byte-for-byte unchanged."""
    modes = _binding_modes(parts, project, original, candidate, folder, profile)
    return next(_flag_trials(modes), {}), list(parts)


def _annotated_bindings(parts, project, original, modes, folder, profile, source=None):
    """Coalesce attributes by spelling location, including shared headers."""
    flags, updates = {}, defaultdict(set)
    owned = {path for tu in project for path in (tu.get("header"), *tu.get("editableHeaders", ())) if path}
    for tu, body, refs, _ in modes:
        got = {n for n in refs if original[n] == {"got"}}
        if not got or not any(original[n] == {"plt"} for n in refs):
            continue
        resolved = import_ast.resolve(body, tu, got, folder=folder, profile=profile)
        edits = {(tu["source"], v.identifier) for v in resolved.values()}
        if source is not None:
            declarations = import_ast.project_prototypes(source, tu, got, owned, folder, profile)
            edits.update(declarations.values())
        if edits:
            flags[tu["object"]] = ["-fplt"]
            for file, pos in edits:
                updates[file].add(pos)
    if flags:
        trial = dict(source) if source is not None else {tu["source"]: b.encode()
                                                        for tu, b in zip(project, parts, strict=True)}
        for file, positions in updates.items():
            trial[file] = apply(trial[file], [(pos, pos, b"__attribute__((noplt)) ") for pos in positions])
        return flags, trial if source is not None else project_layout.texts(trial, project)


def binding_trials(parts, project, original, candidate, *, folder=None, profile=None, source=None):
    modes = list(_binding_modes(parts, project, original, candidate, folder, profile))
    for flags in _flag_trials(modes):
        yield flags, dict(source) if source is not None else list(parts)
    annotated = _annotated_bindings(parts, project, original, modes, folder, profile, source)
    if annotated:
        yield annotated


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


def helper_types(body, tu, folder=None, profile=None):
    """Copy only prototypes referenced by a shared type, preserving linkage and scope."""
    raw = body.encode()
    tree = parse(body, tu["language"])
    roots, prefix = snapshot(body, tu, folder, profile or {})
    needed = set()
    type_nodes = {"TypeAliasDecl", "TypedefDecl", "ClassTemplateDecl", "CXXRecordDecl",
                  "RecordDecl", "EnumDecl", "TypeAliasTemplateDecl"}
    for node in ast_nodes(roots):
        if node.get("kind") in type_nodes and ast_span(node, prefix, raw):
            for child in ast_nodes([node]):
                ref = child.get("referencedDecl", child.get("decl", {}))
                if ref.get("kind") == "FunctionDecl":
                    needed.add(ref["id"])
    items = [(node.start_byte, text) for node in tree.named_children if (text := shared_type(node))]
    for decl, scope, c_linkage in import_ast.declarations(roots, tu["language"]):
        if decl["id"] not in needed or any(n.get("kind") in ("CompoundStmt", "CXXTryStmt") for n in decl.get("inner", ())):
            continue
        bounds = ast_span(decl, prefix, raw)
        if not bounds or not (end := terminated(bounds[1], raw)):
            continue
        prototype = raw[bounds[0]:end].decode()
        if c_linkage and tu["language"] == "c++":
            prototype = 'extern "C" { ' + prototype + " }"
        for name in reversed(scope):
            prototype = "namespace " + name + " { " + prototype + " }"
        items.append((bounds[0], prototype))
    return [text for _, text in sorted(items)]


def inline_imports(parts, project, old, new, *, helper_mode="got", folder=None, profile=None):
    """Forward only scalar direct calls with unique source and relocation identities."""
    edits, helpers, flags = [], {}, {}
    symbols = {n for n in old.keys() & new.keys() if old[n] in ({"plt"}, {"got"})}
    stable = {n for n in symbols if old[n] == new[n] and old[n] != {helper_mode}}
    for tu, body in zip(project, parts, strict=True):
        edits.append(body)
        if not any(old[n] == {helper_mode} and old[n] != new[n] for n in symbols):
            continue
        resolved = import_ast.resolve(body, tu, symbols, folder=folder, profile=profile, stable=stable)
        if not any(old[n] == {helper_mode} and old[n] != new[n] for n in resolved):
            continue
        changes, wrappers = [], []
        for symbol, binding in sorted(resolved.items(), key=lambda item: item[1].identifier):
            if old[symbol] != {helper_mode} or not import_ast.forwardable(binding):
                continue
            replacements, text = import_ast.wrapper(binding, tu["language"])
            changes.extend(replacements)
            wrappers.extend(text)
        if not changes or not (edited := apply(body.encode(), changes)):
            continue
        helpers[tu["object"]] = "\n".join([
            f'#include "{Path(tu["header"]).name}"', *helper_types(body, tu, folder, profile), *wrappers, ""
        ])
        flags[tu["object"]] = ["-fplt" if helper_mode == "got" else "-fno-plt"]
        edits[-1] = edited.decode()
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
                    loc = node.get("loc", {})
                    if "offset" in loc and "includedFrom" not in loc:
                        names[loc["offset"]] = targets[node["mangledName"]]
            source = (folder / tu["source"]).read_bytes()
            if not source.endswith(raw):
                return
            shift = len(source) - len(raw)
            tree = parse(body, "c++")
            for decl in descendants(tree, "init_declarator"):
                ident, call = decl.child_by_field_name("declarator"), decl.child_by_field_name("value")
                if not ident or ident.type != "identifier" or not call or call.type != "call_expression":
                    continue
                target = names.get(ident.start_byte + shift)
                if not target:
                    continue
                fn = call.child_by_field_name("function").text.decode()
                if not any(fn == ns + "::" + target for ns in headers):
                    continue
                # Only our known trivial two-word aggregate is eligible. Keep the
                # external call and its arguments, while discarding its result.
                typ = decl.parent.child_by_field_name("type")
                if not typ or typ.type != "placeholder_type_specifier":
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
            defaults = list(descendants(parse(body, "c++"), "default_method_clause"))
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
                        clauses = [c for c in defaults if lo < c.start_byte < hi <= c.end_byte]
                        if len(clauses) != 1:
                            continue
                        # A virtual destructor is already nontrivial. An empty
                        # body still invokes the same base and member destructors.
                        clause, = clauses
                        edits[clause.start_byte, clause.end_byte] = b"{}"
                    edits[lo, lo] = b"__attribute__((used)) "
            for (lo, hi), replacement in sorted(edits.items(), reverse=True):
                raw = raw[:lo] + replacement + raw[hi:]
        edited.append(raw.decode())
    if edited != parts:
        return edited


def operator_bindings(folder, parts, project, old, new, profile):
    """Resolve overloaded operators by their Clang declarations and exact source ranges."""
    from forensics import itanium

    changed = {name for name in old if old[name] == {"plt"} and new.get(name) == {"got"}}
    if not changed:
        return
    trees, _ = itanium.parse(changed)
    streams = {name: operand for name, tree in trees.items() if (operand := itanium.stream_insertion(tree))}
    edited, files, modes = [], {}, {}
    scalar = INTEGERS | {"float", "double", "long double"}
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
            symbol = node.get("mangledName")
            if symbol in changed and (node.get("kind") == "CXXMethodDecl"
                                      or symbol in streams and node.get("kind") == "FunctionDecl"):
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
        used = set()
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
            stream = streams.get(method["mangledName"])
            if method["kind"] == "FunctionDecl":
                # A free binary operator has an explicit left operand.
                # The ABI of this overload supplies the stream reference.
                if not stream or len(param) != 2:
                    continue
                param = param[1:]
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
            if (arg not in scalar and not (stream and stream[0] == "PointerType")) or not all((site, lhs, rhs)):
                continue
            if site[0] != lhs[0] or site[1] != rhs[1] or lhs[1] >= rhs[0]:
                continue
            if any(lo < site[1] and site[0] < hi for lo, hi in replacements):
                continue
            block = tree.descendant_for_byte_range(*site)
            while block.parent and block.parent.type not in ("translation_unit", "declaration_list"):
                block = block.parent
            if not block.parent:
                continue
            wrapper = "so2src_import" + method["mangledName"]
            used.add(method["mangledName"])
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

        # Standard operators are declared by the target headers. Pulling
        # unrelated user classes into this helper can break declaration
        # dependencies on private data members and template arguments.
        declarations = []
        if not used <= streams.keys():
            declarations.append(f'#include "{Path(tu["header"]).name}"')
            declarations.extend(helper_types(body, tu, folder, profile))
        if used & streams.keys():
            declarations.insert(0, "#include <ostream>")
        helper = helper_name(tu["object"], "c++")
        files[helper] = "\n".join([*declarations, *impl.values(), ""])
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


def implementation_trials(raw, original, candidate, profile, project, old=None, new=None):
    """Existing compiler-evidenced changes to static storage and inline definitions."""
    old, new = old or evidence(original), new or evidence(candidate)
    parts = project_layout.texts(raw, project)
    symbols = {name for sec in old["order"].values() for _, name in sec}
    discarded = discard_unused_results(candidate.parent, parts, project, (original, candidate), symbols, profile)
    if discarded:
        yield "initializer", "按初始化账本保留工厂调用并丢弃未使用的返回值", project_layout.replace_sources(
            raw, project, discarded)
    startup = initializer_alignment.trial(candidate.parent, parts, project, (original, candidate), profile)
    if startup:
        yield "initializer", "按初始化写入与尾调用修正 C++ 静态初始化", project_layout.replace_sources(
            raw, project, startup)
    members = emit_inline_members(candidate.parent, parts, project, old, new, profile)
    if members:
        yield "lifetime", "生成原库中的内联构造或析构变体", project_layout.replace_sources(raw, project, members)


def local_calls(raw, original, candidate, profile, project, old=None, new=None):
    from permuter import copy_paths
    old, new = old or evidence(original), new or evidence(candidate)
    parts = project_layout.texts(raw, project)
    imports = old["bindings"].keys() & new["bindings"].keys()
    for label, edited in copy_paths.trials(candidate.parent, project, parts, profile, imports):
        yield label, project_layout.replace_sources(raw, project, edited)


def placed_trials(raw, config, original, candidate, profile, project, units, old=None, new=None):
    """Re-evaluate scan order and contiguous emission even with pending bodies."""
    old, new = old or evidence(original), new or evidence(candidate)
    layout = config.get("layout", {})
    if not layout.get("linkScript"):
        # A single TU can emit a continuous .text alongside independently
        # ordered COMDATs. LLD can permute those existing input sections
        # without changing any compiler flag or splitting a contiguous run.
        if (profile["kind"] == "blink" and profile.get("guestFamily") != "gcc"
                and not layout.get("order") and link_gc.ORDER_FILE not in config["ldflags"]):
            before, after = ([n for _, n in image["order"].get(".text", ())]
                             for image in (old, new))
            common = set(before).intersection(after)
            ordered = list(dict.fromkeys(n for n in before if n in common))
            if ordered != list(dict.fromkeys(n for n in after if n in common)):
                options = dict(layout, lld=True, order={".text": ordered})
                yield ("按原库函数顺序重排已有输入节", raw,
                       dict(config, layout=options, ldflags=[*config["ldflags"], link_gc.ORDER_FILE]))
        return
    from permuter import emission
    parts = project_layout.texts(raw, project)
    order = link_gc.relocation_order(candidate.parent, original, project, profile, config, old, new)
    for label, edited, settings in emission.trials(original, candidate, project, parts, profile,
                                                 config, old, units, prelink=order):
        yield label, project_layout.replace_sources(raw, project, edited), settings
    if order:
        yield "按原库函数顺序安排链接器扫描的输入重定位", raw, order


def _table_conversion(comparisons):
    """A candidate replaced branches with an indirect jump or a bit lookup."""
    from iced_x86 import Decoder, FlowControl, Mnemonic, OpKind, Register

    def features(pairs, side):
        branches = lookups = 0
        for pair in pairs:
            entry = pair.get(side)
            if not entry or not entry.get("encoding"):
                continue
            ins = Decoder(64, bytes.fromhex(entry["encoding"])).decode()
            if ins.flow_control == FlowControl.CONDITIONAL_BRANCH:
                branches += 1
            if (ins.flow_control == FlowControl.INDIRECT_BRANCH or
                    ins.mnemonic in (Mnemonic.SHR, Mnemonic.SAR, Mnemonic.SHL)
                    and ins.op1_kind == OpKind.REGISTER and ins.op1_register == Register.CL):
                lookups += 1
        return branches, lookups

    for unit in comparisons:
        if unit.get("classification") != "body-difference":
            continue
        pairs = unit.get("assembly", ())
        before, old = features(pairs, "original")
        after, new = features(pairs, "candidate")
        if before > after and new > old:
            return True
    return False


def trials(raw, config, original, candidate, profile, project, *, before_body_repair=False, units=(),
           compiler_only=False, comparisons=()):
    if not project:
        return
    old, new = evidence(original), evidence(candidate)
    parts = project_layout.texts(raw, project)

    def updated(bodies):
        return project_layout.replace_sources(raw, project, bodies)

    if not compiler_only:
        for _, label, edited in implementation_trials(raw, original, candidate, profile, project, old, new):
            yield label, edited, config
    if units:
        from permuter import cxx_abi, placement
        if not compiler_only:
            args = original, candidate.parent, profile, units, project, raw, config, old, new
            trial = placement.proposal(*args)
            if trial:
                yield ("按调用依赖和独立输入节对齐函数、变量与链接绑定", *trial)
            trial = placement.proposal(*args, layout_only=True)
            if trial:
                yield ("保留函数体和调用绑定，仅重排独立输入节", *trial)
            for label, edited in local_calls(raw, original, candidate, profile, project, old, new):
                yield label, edited, config
        abi = cxx_abi.trial(original, candidate.parent, project, parts, profile, config, old, new)
        if abi:
            edited, options = abi
            yield "按 C++ 导入签名和弱定义对齐调用", updated(edited), options
        if not compiler_only:
            yield from placed_trials(raw, config, original, candidate, profile, project, units, old, new)
    tls = tls_binding_trial(parts, project, old, new)
    if tls:
        yield ("按动态重定位对齐线程局部变量绑定", updated(tls), config)
    if profile["kind"] == "blink":
        mixed = operator_bindings(candidate.parent, parts, project, old["bindings"], new["bindings"], profile)
        if mixed:
            edited, files, flags = mixed
            yield (
                "按 C++ 重载声明对齐导入绑定",
                updated(edited),
                dict(
                    config,
                    layout=dict(
                        config.get("layout", {}),
                        helpers=files,
                        unitFlags=flags,
                        helperMode={n: "-fplt" for n in files},
                        preserveHelperCalls=sorted(files),
                    ),
                ),
            )
        if (not profile.get("flagsKnown") and not {"-fjump-tables", "-fno-jump-tables"}.intersection(config["flags"])
                and _table_conversion(comparisons)):
            yield ("按原始分支与候选表查询差异调整 switch 降低策略", raw,
                   dict(config, flags=[*config["flags"], "-fno-jump-tables"]))
        for mode, cc_flag in (("plt", "-fplt"), ("got", "-fno-plt")):
            if not any(
                wanted == {mode} and wanted != new["bindings"].get(name)
                for name, wanted in old["bindings"].items()
            ):
                continue
            edited, helpers, flags = inline_imports(
                parts, project, old["bindings"], new["bindings"], helper_mode=mode,
                folder=candidate.parent, profile=profile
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
                combined = weak_binding.trial(edited, project, old, new, settings, folder=candidate.parent, profile=profile)
                if combined:
                    both, combined_config = combined
                    yield (
                        "按混合导入和弱引用对齐 GOT 与 PLT",
                        updated(both),
                        combined_config,
                    )
                yield (
                    "按编译器导入声明内联绑定 " + cc_flag,
                    updated(edited),
                    settings,
                )
        weak = weak_binding.trial(parts, project, old, new, config, folder=candidate.parent, profile=profile)
        if weak:
            edited, settings = weak
            yield "按弱导入保留 GOT 判空和 PLT 调用", updated(edited), settings
    for flags, edited in binding_trials(parts, project, old["bindings"], new["bindings"],
                                       folder=candidate.parent, profile=profile, source=raw):
        layout = config.get("layout", {})
        merged = dict(layout.get("unitFlags", {}))
        for obj, options in flags.items():
            keep = [f for f in merged.get(obj, ()) if f not in ("-fplt", "-fno-plt")]
            merged[obj] = keep + options
        option = " ".join(f"{obj} {flags[obj][0]}" for obj in sorted(flags))
        label = "按逐符号导入绑定试编 " if edited != raw else "按 TU 导入引用试编 "
        yield label + option, edited, dict(config, layout=dict(layout, unitFlags=merged))
    if compiler_only:
        return
    if not before_body_repair:
        sections = link_gc.sections_trial(original, candidate, profile, config, old, new)
        if sections:
            sections["layout"]["objects"] = link_order(project, old["init"])
        # Public aliases can affect both vtable relocations and emission order.
        # Test the coupled changes first, then isolate them if the compiler
        # rejects the combination or a frozen function would regress.
        renamed = alias_types.trial(parts, project, old, new)
        aliases = defer_aliases(parts, project, old, new) if new["aliases"] else None
        deferred = link_gc.defer_members(parts, project, old, new, folder=candidate.parent, profile=profile)
        if sections:
            grouped = renamed or aliases or parts
            grouped = link_gc.defer_members(grouped, project, old, new, folder=candidate.parent, profile=profile) or grouped
            pool = string_pool(grouped, project, old["strings"])
            if pool and not config.get("layout", {}).get("pool"):
                edited, header = pool
                yield (
                    "合并验证加载段、C++ 声明顺序和常量池",
                    updated(edited),
                    dict(sections, layout=dict(sections["layout"], pool=header)),
                )
            if grouped != parts:
                yield (
                    "按 ELF 加载段和 C++ 声明顺序重链",
                    updated(grouped),
                    sections,
                )
            if aliases:
                yield (
                    "同时对齐加载段和别名声明顺序",
                    updated(aliases),
                    sections,
                )
            yield "按 ELF 加载段合成节排序脚本", raw, sections
        if renamed:
            settings = link_gc.alias_settings(config, old, new)
            if settings:
                edited = link_gc.defer_members(renamed, project, old, new, folder=candidate.parent, profile=profile) or renamed
                yield (
                    "按别名修正方法输入节并合并相同析构变体",
                    updated(edited),
                    settings,
                )
            yield (
                "用原始参数类型恢复虚表中的方法符号",
                updated(renamed),
                config,
            )
        if aliases:
            yield "延后别名声明以对齐 GOT 顺序", updated(aliases), config
        if deferred:
            yield "按函数展开表顺序发射内联析构函数", updated(deferred), config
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
            updated(edited),
            dict(config, layout=dict(config.get("layout", {}), pool=header)),
        )
    if ordered := symbol_order(config, profile, project, old):
        yield "按原库符号、构造器与折叠关系重链", raw, ordered


def symbol_order(config, profile, project, old):
    if config.get("layout", {}).get("order"):
        return
    layout = dict(config.get("layout", {}), objects=link_order(project, old["init"]))
    llvm = profile["kind"] in ("host", "blink") and profile.get("guestFamily") != "gcc"
    clang = llvm or "clang" in profile.get("compiler", "").lower()
    lld = llvm or "lld" in profile.get("ld", "").lower()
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
    return dict(config, flags=cflags, ldflags=ldflags, layout=layout)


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


def preserves_contiguous(before, after, project):
    """Do not manufacture independently movable code sections in a continuous TU."""
    def split(settings, tu):
        flags = [*settings["flags"], *tu.get("flags", ()),
                 *settings.get("layout", {}).get("unitFlags", {}).get(tu["object"], ())]
        return next((f == "-ffunction-sections" for f in reversed(flags)
                     if f in ("-fno-function-sections", "-ffunction-sections")), False)
    return all(split(before, tu) or not split(after, tu) for tu in project)


def placement_options(before, proposed, project, witnesses):
    """Keep the actual input policy as the control. Split only witnessed TUs."""
    flags = proposed["flags"]
    split = "-ffunction-sections"
    if split in before["flags"] or split not in flags:
        yield "existing", proposed
        return
    control = dict(proposed, flags=[f for f in flags if f != split])
    yield "continuous", control
    if not witnesses or "-fno-function-sections" in before["flags"]:
        return
    specific = proposed["layout"].get("unitFlags", {})
    objects = {tu["object"] for tu in project if tu["object"] in witnesses and
               not {split, "-fno-function-sections"}.intersection(
                   [*tu.get("flags", ()), *specific.get(tu["object"], ())])}
    if not objects:
        return
    if len(objects) == len(project):
        yield "independent", proposed
    else:
        scoped = {**specific, **{obj: [*specific.get(obj, ()), split] for obj in sorted(objects)}}
        yield "independent", dict(control, layout=dict(control["layout"], unitFlags=scoped))


def import_options(source, folder, project, old, new, profile, config):
    """Run Clang on this exact snapshot. A new implementation can introduce the first odr-use."""
    if old == new:
        return
    parts = project_layout.texts(source, project)
    layout = config.get("layout", {})
    modes = _binding_modes(parts, project, old, new, folder, profile)
    for flags in _flag_trials(modes):
        merged = dict(layout.get("unitFlags", {}))
        for obj, choices in flags.items():
            merged[obj] = [f for f in merged.get(obj, ()) if f not in ("-fplt", "-fno-plt")] + choices
        yield "tu-import-binding", dict(config, layout=dict(layout, unitFlags=merged))


def continuous_options(original, candidate, profile, config, project, *, source=None):
    """Independent ELF-backed layout axes. Keep code in the compiler's own input sections."""
    with original.open("rb") as a, candidate.open("rb") as b:
        old, new = ELFFile(a), ELFFile(b)
        hashes = [next((f for f in dynamic_options(elf) if f.startswith("--hash-style=")), None)
                  for elf in (old, new)]
        frames = [elf.get_section_by_name(".eh_frame_hdr") is not None for elf in (old, new)]
        text = [elf.get_section_by_name(".text") for elf in (old, new)]
        alignment = [s["sh_addralign"] if s else 0 for s in text]
        starts = [[(s["st_value"], s.name) for s in t.iter_symbols()
                   if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] == elf.get_section_index(".text")]
                  if (t := elf.get_section_by_name(".symtab")) else [] for elf in (old, new)]
    driver = profile["kind"] in ("native", "sysroot", "oci") and profile.get("linkDriver", "ld" not in profile)
    prefix = "-Wl," if driver else ""
    link = list(config["ldflags"])
    layout = config.get("layout", {})
    if hashes[0] and hashes[0] != hashes[1]:
        flags = [f for f in link if not f.startswith(prefix + "--hash-style=")]
        link = [*flags, prefix + hashes[0]]
        yield "dynamic-hash", dict(config, ldflags=link)
    if frames[0] and not frames[1] and prefix + "--eh-frame-hdr" not in link:
        link = [*link, prefix + "--eh-frame-hdr"]
        yield "unwind-index", dict(config, ldflags=link)
    if len(project) > 1:
        prior = layout.get("objects", [t["object"] for t in project])
        order = link_order(project, evidence(original)["init"])
        if prior != order and set(prior) == set(order):
            yield "initialization-input-order", dict(config, ldflags=link, layout=dict(layout, objects=order))
        # Only try an order of whole TUs if their observed ranges do not interleave.
        spans = sorted((min(t["addresses"]), max(t["addresses"]), t["object"]) for t in project if t["addresses"])
        order = [s[-1] for s in spans]
        if (prior != order and set(prior) == set(order)
                and all(l[1] < r[0] for l, r in zip(spans, spans[1:]))):
            yield "continuous-input-order", dict(config, ldflags=link, layout=dict(layout, objects=order))
    target, current = alignment
    if (profile["kind"] != "blink" and current and target > current and not target & (target-1)
            and len(starts[0]) > 1 and all(addr % target == 0 for addr, _ in starts[0])):
        flags = [f for f in config["flags"] if not f.startswith("-falign-functions=")]
        yield "function-alignment", dict(config, flags=[*flags, f"-falign-functions={target}"], ldflags=link)
    if len(project) == 1 and profile.get("gnuLinker") and "-fno-toplevel-reorder" not in config["flags"]:
        common = {n for _, n in starts[0]} & {n for _, n in starts[1]}
        if len(common) > 1 and ([n for _, n in sorted(starts[0]) if n in common] !=
                                [n for _, n in sorted(starts[1]) if n in common]):
            yield "compiler-emission-order", dict(config, flags=[*config["flags"], "-fno-toplevel-reorder"],
                                                   ldflags=link)
    old, new = evidence(original), evidence(candidate)
    if source is not None:
        yield from import_options(source, candidate.parent, project, old["bindings"], new["bindings"], profile, config)
    collected = link_gc.trial(original, candidate, profile, config, old, new)
    if collected and not preserves_contiguous(config, collected, project):
        # Collect only already separable inputs (e.g. COMDAT and unused data).
        flags = [v for v in collected["flags"] if v != "-ffunction-sections"]
        yield "continuous-special-members", dict(collected, flags=flags)
    if anchored := link_gc.anchor_trial(original, candidate, profile, config):
        yield "continuous-text-address", anchored
