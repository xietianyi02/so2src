"""Index source definitions by byte extent. Never use textual brace matching."""

from collections import defaultdict
from dataclasses import dataclass
import re
import shutil
import subprocess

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


def _arguments(roots, symbols, groups):
    """Only group unambiguous simple SysV pointer signatures. These are hints."""
    stack = list(roots)
    while stack:
        node = stack.pop()
        children = node.get("inner", ())
        stack.extend(children)
        symbol = symbols.get(node.get("mangledName"))
        if not symbol or node.get("kind") not in ("FunctionDecl", "CXXMethodDecl"):
            continue
        if not any(child.get("kind") == "CompoundStmt" for child in children):
            continue
        arg = 0
        if node["kind"] == "CXXMethodDecl" and node.get("storageClass") != "static":
            # The Itanium nested name can identify a shared this pointer.
            prefix, sep, _ = node["mangledName"].partition(f"{len(node['name'])}{node['name']}E")
            if sep and prefix.startswith("_ZN"):
                owner = prefix[3:].lstrip("KVR")
                names = []
                while part := re.match(r"(\d+)", owner):
                    length = int(part[1])
                    name = owner[part.end() : part.end() + length]
                    if not length or not re.fullmatch(r"[a-zA-Z_]\w*", name, re.ASCII):
                        break
                    names.append(name)
                    owner = owner[part.end() + length :]
                if names and not owner:
                    groups[symbol, 0] = "this/" + "::".join(names)
            arg = 1
        for param in children:
            if param.get("kind") != "ParmVarDecl":
                continue
            typ = param["type"]["qualType"]
            record = re.fullmatch(r"(?:const )?(?:struct |class )?([A-Za-z_][\w:]*) [*&]", typ, re.ASCII)
            if record and record[1] not in ("char", "void", "int", "long", "short", "float", "double"):
                groups[symbol, arg] = "arg/" + record[1]
            elif not typ.endswith(("*", "&")) and not re.fullmatch(
                r"(?:unsigned )?(?:long|int|char|bool|short)", typ
            ):
                break
            arg += 1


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


def index(folder, inputs, profile, units, language):
    plan = rebuild.project_units(folder) or [
        dict(source="candidate.c", language=language, addresses=[u["address"] for u in units])
    ]
    defs, groups = [], {}
    sources = {tu["source"]: tu for tu in plan}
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
        if root.has_error and (not tu or lang != "c++"):
            raise ValueError("无法确定定义边界 " + name)
        functions = list(source_batches.descendants(root, "function_definition"))
        by_end = {}
        symbols = {}
        if tu:
            owners = set(tu["addresses"])
            matching = defaultdict(list)
            for u in units:
                if u["address"] in owners:
                    matching[u["name"]].append(key(u))
            symbols = {n: keys[0] for n, keys in matching.items() if len(keys) == 1}
            roots = clang_frontend.tree(folder, tu, profile)
            _arguments(roots, symbols, groups)
            # A preprocessor-generated implementation cannot safely be cut
            # from just the macro invocation site.
            stack = list(roots)
            while stack:
                node = stack.pop()
                if node.get("kind") == "LambdaExpr" or node.get("definitionData", {}).get("isLambda"):
                    continue
                if node.get("kind") in ("FunctionDecl", "CXXMethodDecl") and not node.get("isImplicit"):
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
            if not body or body.type != "compound_statement" or body.end_byte != fn.end_byte:
                raise ValueError("无法安全隔离函数体 " + name)
            node = fn
            if fn.parent.type == "template_declaration":
                node = fn.parent
            n = source_batches.declarator_name(fn) if lang == "c" else by_end.get(fn.end_byte)
            # Clang names the complete Itanium variant in the AST. A TU
            # may only emit its base variant. Audit that actual symbol.
            if lang == "c++" and n and n.startswith("_ZN") and n not in matching:
                variants = [n.replace(k + "1E", k + "2E") for k in ("C", "D") if n.count(k + "1E") == 1]
                if len(variants) == 1 and variants[0] in symbols:
                    n = variants[0]
            symbol = symbols.get(n)
            instance = _instantiation(n) if symbol and node != fn else None
            # A constructor initializer or function-try-block can execute code
            # before the body. Do not leave it in a trap stub.
            lo = min(
                [body.start_byte, *(c.start_byte for c in fn.named_children if c.type == "field_initializer_list")]
            )
            defs.append(
                Definition(
                    name, node.start_byte, fn.start_byte, lo, body.end_byte, n or "unmapped", symbol, instance
                )
            )
    return defs, groups


def materialize(source, dest, inputs, defs, exact, *, whole=False):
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
        for d in sorted(by_file[name], key=lambda item: item.start):
            if d.start < cursor:
                raise ValueError("函数定义区间重叠")
            result.extend(raw[cursor : d.start])
            location = dict(file=name, line=result.count(b"\n") + 1)
            if whole or d.symbol in exact:
                if partial and d.instantiate:
                    result.extend(
                        raw[d.start : d.declaration] + b"__attribute__((used)) " + raw[d.declaration : d.end]
                    )
                    instantiations.add(d.instantiate)
                else:
                    result.extend(raw[d.start : d.end])
            else:
                location.update(reference="unrecovered/" + name, referenceLine=rejected.count(b"\n") + 2)
                rejected.extend(b"/* UNRECOVERED - reference only */\n" + raw[d.start : d.end] + b"\n\n")
                result.extend(raw[d.start : d.body] + TRAP)
                isolated.append(dict(location, key=d.symbol, name=d.name))
            if d.symbol:
                locations[d.symbol] = location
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
