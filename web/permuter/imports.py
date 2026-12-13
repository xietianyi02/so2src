"""Resolve callable ELF imports from Clang declarations, independent of callee spelling."""

from collections import defaultdict
from dataclasses import dataclass

from permuter.ast_edits import (
    canonical,
    children,
    direct_callee,
    nodes,
    snapshot,
    span,
    terminated,
    unwrap,
)
from permuter.scalars import ARITHMETIC, INTEGERS
from forensics.dwarf import lifetime_symbols


_LIFETIME = {"CXXConstructorDecl": "constructor", "CXXDestructorDecl": "destructor"}
_CALLABLE = {"FunctionDecl", "CXXMethodDecl", "CXXConversionDecl", *_LIFETIME}


def references(body, tu, symbols, *, folder=None, profile=None):
    """Read-only TU flag evidence. This grants no permission to edit a call.

    Clang marks the selected declaration isUsed for an odr-use, including
    implicit construction/destruction and taking an address. isReferenced
    alone also covers unevaluated contexts such as decltype, so ignore it.
    """
    if not symbols:
        return set()
    roots, _ = snapshot(body, tu, folder, profile or {})
    used, defined = set(), set()
    for decl in nodes(roots):
        kind = decl.get("kind")
        name = decl.get("mangledName")
        if kind not in _CALLABLE or not name or not decl.get("id"):
            continue
        # A lifetime declaration may supply the base or complete variant.
        # The spelling of one does not prove a particular call relocation.
        links = (lifetime_symbols(name, _LIFETIME[kind], declaration=True) if kind in _LIFETIME else {name})
        links.intersection_update(symbols)
        if not links:
            continue
        if (kind == "FunctionDecl" and decl.get("storageClass") == "static"
                or decl.get("explicitlyDefaulted") or decl.get("explicitlyDeleted")
                or any(c.get("kind") in ("CompoundStmt", "CXXTryStmt") for c in children(decl))):
            defined.update(links)
        elif decl.get("isUsed"):
            used.update(links)
    return used - defined


@dataclass(frozen=True)
class Import:
    symbol: str
    name: str
    scope: tuple[str, ...]
    c_linkage: bool
    result: str
    parameters: tuple[str, ...]
    identifier: int
    end: int
    calls: tuple[tuple[int, int], ...]

    @property
    def signature(self):
        return self.symbol, self.result, self.parameters


def declarations(roots, language):
    """Only namespace/file-scope free functions. Ignore members, friends and block externs."""
    pending = [(r, (), language == "c") for r in roots]
    while pending:
        parent, scope, c_linkage = pending.pop()
        for node in children(parent):
            kind = node.get("kind")
            if kind == "NamespaceDecl" and node.get("name", "").isidentifier():
                pending.append((node, (*scope, node["name"]), c_linkage))
            elif kind == "LinkageSpecDecl":
                pending.append((node, scope, node.get("language") == "C"))
            elif kind == "FunctionDecl" and not node.get("isImplicit"):
                yield node, scope, c_linkage


def _safe_argument(arg, raw, prefix):
    """Do not move evaluation, cleanup, volatile access or a second call into a helper."""
    simple = {"DeclRefExpr", "ImplicitCastExpr", "ParenExpr", "CStyleCastExpr", "CXXStaticCastExpr",
              "CXXFunctionalCastExpr", "IntegerLiteral", "FloatingLiteral", "CharacterLiteral", "StringLiteral",
              "CXXBoolLiteralExpr", "CXXNullPtrLiteralExpr", "ConditionalOperator", "GNUNullExpr"}
    for node in nodes([arg]):
        if not span(node, prefix, raw) or "volatile" in canonical(node).split():
            return False
        kind = node.get("kind")
        if kind == "UnaryOperator":
            if node.get("opcode") not in {"+", "-", "!", "~", "&"}:
                return False
        elif kind == "BinaryOperator":
            if node.get("opcode") not in ARITHMETIC | {"==", "!=", "<", ">", "<=", ">=", "&&", "||"}:
                return False
        elif kind not in simple:
            return False
    return True


def _opaque_input(arg, stable, raw, prefix):
    """Allow one already-bound scalar result, without moving its evaluation.

    Only the *outer callee* is replaced. The nested call can have effects.
    Keep it at the caller, evaluated exactly once, in the same argument
    position. Never wrap, duplicate or hoist it, or forward a temporary.
    """
    value = unwrap(arg)
    if value.get("kind") in ("CXXReinterpretCastExpr", "CStyleCastExpr", "CXXStaticCastExpr"):
        if value.get("castKind") != "BitCast" or len(children(value)) != 1:
            return False
        value = unwrap(children(value)[0])
    if (value.get("kind") != "CallExpr" or value.get("valueCategory") != "prvalue"
            or not children(value) or not _scalar(canonical(value))
            or any(not span(n, prefix, raw) or "volatile" in canonical(n).split() for n in nodes([arg]))):
        return False
    callee, *arguments = children(value)
    ref = unwrap(callee)
    target = stable.get(ref.get("referencedDecl", {}).get("id"))
    if (not target or ref.get("kind") != "DeclRefExpr" or target.get("variadic")
            or canonical(ref) != canonical(target) or canonical(ref["referencedDecl"]) != canonical(target)):
        return False
    params = [p for p in children(target) if p.get("kind") == "ParmVarDecl"]
    return (len(params) == len(arguments) and all(_scalar(canonical(p)) for p in params)
            and all(_safe_argument(a, raw, prefix) for a in arguments))


def _site(call, decl, raw, prefix, stable=None, *, ref=None):
    ref = ref or direct_callee(call)
    target, *args = children(call)
    if (not ref or ref.get("nonOdrUseReason") or ref["referencedDecl"]["id"] != decl["id"] or not canonical(decl)
            or canonical(ref) != canonical(decl) or canonical(ref["referencedDecl"]) != canonical(decl)
            or call.get("valueCategory") != "prvalue"):
        return None
    bounds, where = span(call, prefix, raw), span(target, prefix, raw)
    if not bounds or not where or not bounds[0] <= where[0] < where[1] <= bounds[1]:
        return None
    if any(not span(n, prefix, raw) for n in nodes([target])):
        return None
    params = [c for c in children(decl) if c.get("kind") == "ParmVarDecl"]
    opaque = [arg for arg in args if not _safe_argument(arg, raw, prefix)]
    if (len(args) != len(params) or len(opaque) > 1
            or any(not _opaque_input(arg, stable or {}, raw, prefix) for arg in opaque)):
        return None
    return where


def resolve(body, tu, symbols, *, folder=None, profile=None, stable=()):
    """Return only uniquely declared and completely located direct calls.

    Declaration IDs are private to one Clang invocation. The stable identity
    uses its linkage name and the canonical parameter and call result types.
    """
    if not symbols:
        return {}
    roots, prefix = snapshot(body, tu, folder, profile or {})
    raw = body.encode()
    decls = {n["id"]: (n, scope, linkage) for n, scope, linkage in declarations(roots, tu["language"])
             if n.get("mangledName") in symbols and n.get("isUsed")}
    if not decls:
        return {}
    by_symbol, calls, owners = defaultdict(set), defaultdict(dict), defaultdict(set)
    declared = set()
    referenced = defaultdict(set)
    inputs = {}
    for node in nodes(roots):
        if "name" in node:
            declared.add(node["name"])
        if node.get("kind") == "FunctionDecl":
            by_symbol[node.get("mangledName")].add(node["id"])
        if node.get("kind") == "DeclRefExpr" and node.get("referencedDecl", {}).get("id") in decls:
            referenced[node["referencedDecl"]["id"]].add(node["id"])
        if (node.get("mangledName") in stable and node.get("isUsed")
                and (node.get("kind") == "FunctionDecl" and node.get("storageClass") != "static"
                     or node.get("kind") == "CXXMethodDecl" and node.get("storageClass") == "static")
                and not any(c.get("kind") in ("CompoundStmt", "CXXTryStmt") for c in children(node))):
            inputs[node["id"]] = node
        if ref := direct_callee(node):
            did = ref["referencedDecl"]["id"]
            if loc := span(children(node)[0], prefix, raw):
                owners[loc].add(did)
            if did in decls:
                calls[did][node["id"]] = node

    result = {}
    for did, (decl, scope, c_linkage) in decls.items():
        symbol, name = decl["mangledName"], decl.get("name", "")
        if (not calls[did] or by_symbol[symbol] != {did} or decl.get("previousDecl")
                or referenced[did] != {direct_callee(call)["id"] for call in calls[did].values()}
                or decl.get("variadic") or decl.get("storageClass") == "static"
                or not canonical(decl).endswith(")") or "__attribute__" in canonical(decl)
                or "noexcept" in canonical(decl) or "throw(" in canonical(decl)
                or tu["language"] == "c" and canonical(decl).endswith("()")
                or not name.isidentifier() or not symbol.isidentifier()
                or (name == symbol) != c_linkage or "so2src_import_" + symbol in declared
                or any(c.get("kind") != "ParmVarDecl" for c in children(decl))):
            continue
        bounds = span(decl, prefix, raw)
        loc = decl.get("loc", {})
        pos = loc.get("offset", -1) - prefix
        if (not bounds or not bounds[0] <= pos < bounds[1] or "includedFrom" in loc
                or not (end := terminated(bounds[1], raw))
                or raw[pos:pos + loc.get("tokLen", 0)] != name.encode()):
            continue
        types = {canonical(call) for call in calls[did].values()}
        params = tuple(canonical(c) for c in children(decl))
        if len(types) != 1 or "" in types or not all(params):
            continue
        sites = {_site(call, decl, raw, prefix, inputs) for call in calls[did].values()}
        if (None in sites or len(sites) != len(calls[did])
                or any(owners[site] != {did} for site in sites)):
            continue
        result[symbol] = Import(symbol, name, scope, c_linkage, types.pop(), params,
                                pos, end, tuple(sorted(sites)))
    return result


def _scalar(typ):
    types = INTEGERS | {"float", "double", "long double", "void"}
    base = typ.rstrip("* ").removeprefix("const ")
    named_pointer = (typ.endswith("*") and all(component.isidentifier()
                                               for component in base.removeprefix("struct ").split("::")))
    return (base in types or named_pointer) and "volatile" not in typ.split()


def forwardable(binding):
    """A by-value record could add a copy or change EH. Use scalar ABI types only."""
    return all(_scalar(t) for t in (binding.result, *binding.parameters))


def wrapper(binding, language):
    """Emit a C-linked helper while retaining the target's own language linkage."""
    args = [f"so2src_arg_{i}" for i in range(len(binding.parameters))]
    formal = ", ".join(f"{typ} {arg}" for typ, arg in zip(binding.parameters, args, strict=True)) or "void"
    c = 'extern "C" ' if language == "c++" else "extern "
    name = "so2src_import_" + binding.symbol
    proto = f"{binding.result} {name}({formal})"
    target = f"{binding.result} {binding.name}({formal});"
    qualifier = "::" + "::".join(binding.scope) + "::" if binding.scope else ""
    call = binding.name
    if binding.c_linkage:
        target = c + target
    else:
        for namespace in reversed(binding.scope):
            target = "namespace " + namespace + " { " + target + " }"
        call = qualifier + call
    action = "" if binding.result == "void" else "return "
    helper = (c + "__attribute__((always_inline)) " + proto + " { " + action
              + call + "(" + ", ".join(args) + "); }")
    edits = [(binding.end, binding.end, ("\n" + c + proto + ";").encode())]
    edits.extend((start, end, (qualifier + name).encode()) for start, end in binding.calls)
    return edits, [target, helper]


def _decl_files(roots):
    """Expand Clang JSON's elided filenames in *serialization* order.

    includedFrom is the includer, never the location of the spelling. Do
    not infer ownership from an offset that happens to fit several files.
    """
    current = None
    stack = list(reversed(roots))
    while stack:
        node = stack.pop()
        locations = [node.get("loc", {}), *node.get("range", {}).values()]
        files = set()
        for loc in locations:
            for site in [loc.get("spellingLoc", loc), loc.get("expansionLoc", {})]:
                current = site.get("file", current)
                if "offset" in site:
                    files.add(current)
        if (node.get("kind") in _CALLABLE and len(files) == 1 and current
                and all("offset" in loc for loc in locations)):
            yield node, current
        stack.extend(reversed(children(node)))


def project_prototypes(source, tu, symbols, owned, folder, profile):
    """Only a declaration attribute can be edited. Never forward a method."""
    if not symbols or not folder:
        return {}
    import project_layout

    try:
        paths = {path for path in owned if path in source and
                 project_layout._checked_file(folder, path).read_bytes() == source[path]}
        main = tu["source"]
        if project_layout._checked_file(folder, main).read_bytes() != source[main]:
            return {}
    except (ValueError, OSError):
        return {}
    roots, _ = snapshot(source[main].decode(), tu, folder, profile or {})
    locations = {node["id"]: path for node, path in _decl_files(roots)
                 if (path in paths or path == main and node["kind"] == "CXXMethodDecl")
                 and node.get("mangledName") in symbols}
    if not locations:
        return {}
    declarations_by_name, refs, calls = defaultdict(dict), defaultdict(set), defaultdict(list)
    for node in nodes(roots):
        if node.get("kind") in _CALLABLE and node.get("mangledName") in symbols:
            declarations_by_name[node["mangledName"]][node["id"]] = node
        if node.get("kind") == "DeclRefExpr":
            refs[node.get("referencedDecl", {}).get("id")].add(node["id"])
        if node.get("kind") == "CallExpr" and children(node):
            ref = unwrap(children(node)[0])
            if ref.get("kind") == "DeclRefExpr":
                calls[ref.get("referencedDecl", {}).get("id")].append((node, ref))

    result = {}
    for symbol, decls in declarations_by_name.items():
        if len(decls) != 1:
            continue
        (did, decl), = decls.items()
        file = locations.get(did)
        method = decl["kind"] == "CXXMethodDecl"
        if (not file or (file != main) != ("includedFrom" in decl["loc"])
                or not decl.get("isUsed") or decl.get("previousDecl") or not calls[did]
                or decl["kind"] not in ("FunctionDecl", "CXXMethodDecl")
                or (decl.get("storageClass") == "static") != method
                or decl.get("variadic") or decl.get("inline") or not decl.get("name", "").isidentifier()
                or decl.get("explicitlyDefaulted") or decl.get("explicitlyDeleted")
                or any(c.get("kind") != "ParmVarDecl" for c in children(decl))
                or any("offset" not in pos for n in nodes([decl]) for pos in n.get("range", {}).values())
                or refs[did] != {ref["id"] for _, ref in calls[did]}
                or any(not _site(call, decl, source[main], 0, ref=ref) for call, ref in calls[did])):
            continue
        loc, raw = decl["loc"], source[file]
        start, end = decl["range"]["begin"], decl["range"]["end"]
        pos = loc["offset"]
        if (0 <= start["offset"] <= pos <= end["offset"] < len(raw)
                and raw[pos:pos + loc["tokLen"]] == decl["name"].encode()
                and terminated(end["offset"] + end["tokLen"], raw)):
            result[symbol] = file, pos
    return result
