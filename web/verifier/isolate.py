"""Index source definitions by byte extent. Never use textual brace matching."""

from collections import defaultdict
from dataclasses import dataclass
import re
import shutil
import subprocess

from elftools.elf.elffile import ELFFile

import clang_frontend
import rebuild
import source_batches
from verify_boundaries import key

TRAP = b"{ /* UNRECOVERED */ __builtin_trap(); }"
GENERATED = ("_GLOBAL__sub_I_", "__cxx_global_var_init", "__clang_call_terminate")


@dataclass(frozen=True)
class Definition:
    file: str
    start: int
    declaration: int
    body: int
    end: int
    name: str
    symbol: str | None
    instantiate: str | None
    variants: tuple[str, ...] = ()
    inline: bool = False

    @property
    def symbols(self):
        return self.variants or ((self.symbol,) if self.symbol else ())


def _instantiation(symbol):
    # A removed caller may be the only use of an otherwise exact template.
    # Keep simple class specializations emitted, subject to fresh byte checks.
    tool = shutil.which("x86_64-linux-gnu-c++filt") or shutil.which("c++filt")
    if not tool or not re.fullmatch(r"_Z\w+", symbol, re.ASCII):
        return
    text = subprocess.run([tool, "-n", symbol], capture_output=True, text=True, timeout=5).stdout
    match = re.match(r"^([A-Za-z_]\w*(?:::\w+)*<&?[\w:]+>)::\w+\(", text, re.ASCII)
    if match:
        return "template struct " + match[1] + ";"


def _confirmed_bodies(roots, raw, functions, definitions):
    """Accept parser recovery only when Clang proves every standalone body.

    Assignment sequences and pointer-to-member syntax in a valid TU can
    confuse tree-sitter-cpp. Require a bijection of complete definitions
    including each opening brace. Never cut a partially expanded macro.
    """
    if not functions or not definitions or len(functions) != len(definitions):
        return False
    known = {end: start for _, start, end, _ in definitions}
    if len(known) != len(definitions):
        return False
    spans = {}
    stack = list(roots)
    while stack:
        node = stack.pop()
        if node.get("isImplicit") or node.get("kind") == "LambdaExpr":
            continue
        children = node.get("inner", ())
        if node.get("kind") in ("FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl",
                                "CXXDestructorDecl", "CXXConversionDecl"):
            for body in children:
                if body.get("kind") not in ("CompoundStmt", "CXXTryStmt"):
                    continue
                if "includedFrom" in node.get("loc", {}):
                    continue
                span = clang_frontend.extent(body, 0, len(raw))
                if not span or body.get("kind") != "CompoundStmt" or span[1] not in known:
                    return False
                spans[span[1]] = span[0]
            continue
        stack.extend(children)
    if spans.keys() != known.keys():
        return False
    for fn in functions:
        body = fn.child_by_field_name("body")
        if (not body or body.type != "compound_statement" or not fn.child_by_field_name("declarator")
                or body.end_byte != fn.end_byte or spans.get(fn.end_byte) != body.start_byte
                or raw[body.start_byte:body.start_byte+1] != b"{" or raw[body.end_byte-1:body.end_byte] != b"}"):
            return False
        decl = fn.parent if fn.parent.type == "template_declaration" else fn
        if known[fn.end_byte] != decl.start_byte:
            return False
    return True


def _header_tree(root, raw, name, facts):
    """Reparse a header with Clang's proven compile-time assertions elided.

    Preserve all byte coordinates and require the complete set of function
    boundaries to agree. The actual header, including every check, is built
    verbatim in both independent replays.
    """
    spans = {tuple(a["span"]) for a in (facts or {}).get("assertions", ()) if a["file"] == name}
    if not spans:
        return root
    view = bytearray(raw)
    previous = 0
    for start, end in sorted(spans):
        if not previous <= start < end <= len(raw):
            return root
        view[start:end] = bytes(b if b in (10, 13) else 32 for b in raw[start:end])
        previous = end
    parsed = source_batches.parse(view.decode(), "c++")

    def definitions(tree):
        return [(n.start_byte, n.end_byte) for n in source_batches.descendants(tree, "function_definition")]

    return parsed if not parsed.has_error and definitions(root) == definitions(parsed) else root


def index(folder, inputs, profile, units, language, *, facts=None):
    plan = rebuild.project_units(folder) or [
        dict(source="candidate.c", language=language, addresses=[u["address"] for u in units])
    ]
    defs = []
    groups = {(key, arg): label for key, arg, label in (facts or {}).get("groups", ())}
    sources = {tu["source"]: tu for tu in plan}
    families = {(f["file"], f["name"]): tuple(f["keys"]) for f in (facts or {}).get("functions", {}).values()
                if f.get("name") and f.get("keys")}
    defaulted = defaultdict(set)
    for f in (facts or {}).get("functions", {}).values():
        if f.get("defaulted") and f["span"] and f["name"]:
            defaulted[f["file"], f["span"][0]].add((f["span"][1], f["name"]))
    for name in inputs:
        if not name.endswith((".c", ".cpp", ".h", ".hpp")):
            continue
        # Generated link shims are build inputs outside the delivered src/ tree.
        if name not in sources and not name.startswith(("src/", "include/")):
            continue
        tu = sources.get(name)
        lang = (
            tu["language"]
            if tu
            else ("c++" if name.endswith(".hpp") or any(t["language"] == "c++" for t in plan) else "c")
        )
        raw = (folder / name).read_bytes()
        root = source_batches.parse(raw.decode(), lang)
        if root.has_error and not tu and lang == "c++":
            root = _header_tree(root, raw, name, facts)
        if root.has_error and (not tu or lang != "c++"):
            raise ValueError("无法确定定义边界 " + name)
        functions = list(source_batches.descendants(root, "function_definition"))
        by_end = {}
        symbols = {}
        inline = set()
        if tu:
            owners = set(tu["addresses"])
            matching = defaultdict(list)
            for u in units:
                if u["address"] in owners:
                    matching[u["name"]].append(key(u))
            symbols = {n: keys[0] for n, keys in matching.items() if len(keys) == 1}
            roots = clang_frontend.tree(folder, tu, profile)
            # A preprocessor-generated implementation cannot safely be cut
            # from just the macro invocation site.
            stack = list(roots)
            while stack:
                node = stack.pop()
                if node.get("kind") == "LambdaExpr" or node.get("definitionData", {}).get("isLambda"):
                    continue
                if node.get("kind") in ("FunctionDecl", "CXXMethodDecl") and not node.get("isImplicit"):
                    # The inline specifier may be on a previous declaration.
                    # Resolve it in this TU only, by the actual linker name.
                    if lang == "c++" and node.get("inline") and node.get("mangledName"):
                        inline.add(node["mangledName"])
                    for body in node.get("inner", ()):
                        if body.get("kind") == "CompoundStmt":
                            expansion = body.get("range", {}).get("begin", {}).get("expansionLoc")
                            if expansion and "includedFrom" not in expansion:
                                raise ValueError("宏展开的函数定义无法隔离 " + name)
                stack.extend(node.get("inner", ()))
            if lang == "c++":
                definitions = clang_frontend.definitions(roots, 0, raw)
                if root.has_error and not _confirmed_bodies(roots, raw, functions, definitions):
                    raise ValueError("无法确定定义边界 " + name)
                by_end = {end: n for n, _, end, _ in definitions}
        for fn in functions:
            body = fn.child_by_field_name("body")
            n = source_batches.declarator_name(fn) if lang == "c" else by_end.get(fn.end_byte)
            if not body and lang == "c++":
                # Deleted members cannot emit code. Explicitly defaulted members
                # can emit several ABI variants even without a CompoundStmt.
                if any(c.type == "delete_method_clause" for c in fn.named_children):
                    continue
                matches = [(c, method) for c in fn.named_children if c.type == "default_method_clause"
                           for end, method in defaulted[name, fn.start_byte]
                           if c.start_byte < end <= c.end_byte == fn.end_byte]
                if len(matches) == 1:
                    body, n = matches[0]
            if not body or body.type not in ("compound_statement", "default_method_clause") or body.end_byte != fn.end_byte:
                raise ValueError("无法安全隔离函数体 " + name)
            node = fn
            if fn.parent.type == "template_declaration":
                node = fn.parent
            variants = families.get((name, n), ())
            symbol = symbols.get(n) or next(iter(variants), None)
            if body.type == "default_method_clause" and not symbol:
                # Keep the implicit type semantics (including triviality).
                # Any unclaimed emitted variant still fails the object audit.
                continue
            instance = _instantiation(n) if symbol and node != fn else None
            # A constructor initializer or function-try-block can execute code
            # before the body. Do not leave it in a trap stub.
            lo = min(
                [body.start_byte, *(c.start_byte for c in fn.named_children if c.type == "field_initializer_list")]
            )
            defs.append(
                Definition(
                    name, node.start_byte, fn.start_byte, lo, body.end_byte, n or "unmapped", symbol, instance, variants,
                    inline=n in inline and n in symbols and node == fn and len(variants) <= 1
                )
            )
    return defs, groups


def omitted_inline(folder, plan, defs, lost):
    """A trap can remove the last use of an otherwise exact inline body."""
    omitted = set()
    for tu in plan:
        candidates = [d for d in defs if d.inline and d.symbol in lost and d.file == tu["source"]]
        if candidates:
            with (folder / tu["object"]).open("rb") as fp:
                symbols = ELFFile(fp).get_section_by_name(".symtab")
                if symbols:
                    for d in candidates:
                        if not any(s["st_shndx"] != "SHN_UNDEF" for s in symbols.get_symbol_by_name(d.name) or ()):
                            omitted.add(d.symbol)
    return omitted


def materialize(source, dest, inputs, defs, exact, *, whole=False, patches=None, helpers=None, retain=()):
    by_file = defaultdict(list)
    locations, isolated = {}, []
    for d in defs:
        by_file[d.file].append(d)
    for name in inputs:
        if not rebuild.valid_input(name) or (source / name).resolve() != source.resolve() / name:
            raise ValueError("无效的工程路径 " + name)
        raw = (source / name).read_bytes()
        out = dest / name
        out.parent.mkdir(parents=True, exist_ok=True)
        cursor = 0
        result, rejected = bytearray(), bytearray()
        instantiations = set()
        partial = not whole and any(d.symbol not in exact for d in by_file[name])
        # All patches, including declaration changes and traps, use immutable
        # candidate coordinates. Never apply a stale interval to an edited TU.
        edits = [(d.start, d.end, None, d) for d in by_file[name]]
        edits.extend((a, b, text, None) for a, b, text in (patches or {}).get(name, ()))
        for start, end, text, d in sorted(edits, key=lambda e: (e[0], e[1])):
            if not cursor <= start <= end <= len(raw):
                raise ValueError("隔离区间重叠或越界 " + name)
            result.extend(raw[cursor:start])
            if d is None:
                result.extend(text)
                cursor = end
                continue
            location = dict(file=name, line=result.count(b"\n") + 1)
            if (name, d.end) in (helpers or {}):
                location.update(reference=f"unrecovered/{name}.init.cpp")
                result.extend(raw[d.start:d.body] + b";")
                isolated.append(dict(location, key=d.symbol, name=d.name))
            elif whole or d.symbol in exact:
                if (partial and d.instantiate) or (not whole and d.inline and d.symbol in retain):
                    result.extend(
                        raw[d.start : d.declaration] + b"__attribute__((used)) " + raw[d.declaration : d.end]
                    )
                    if d.instantiate:
                        instantiations.add(d.instantiate)
                else:
                    result.extend(raw[d.start : d.end])
            else:
                location.update(reference="unrecovered/" + name, referenceLine=rejected.count(b"\n") + 2)
                rejected.extend(b"/* UNRECOVERED - reference only */\n" + raw[d.start : d.end] + b"\n\n")
                result.extend(raw[d.start : d.body] + TRAP)
                isolated.append(dict(location, key=d.symbol, name=d.name))
            for symbol in d.symbols:
                locations[symbol] = location
            cursor = d.end
        result.extend(raw[cursor:])
        if rejected:
            ref = dest / "unrecovered" / name
            ref.parent.mkdir(parents=True, exist_ok=True)
            ref.write_bytes(rejected)
            for line in sorted(instantiations):
                result.extend(b"\n" + line.encode() + b"\n")
        out.write_bytes(result)
    return locations, isolated
