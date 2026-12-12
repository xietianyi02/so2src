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
)
from permuter.scalars import ARITHMETIC, INTEGERS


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


def _site(call, decl, raw, prefix):
    ref = direct_callee(call)
    target, *args = children(call)
    if (not ref or ref["referencedDecl"]["id"] != decl["id"] or not canonical(decl)
            or canonical(ref) != canonical(decl) or canonical(ref["referencedDecl"]) != canonical(decl)
            or call.get("valueCategory") != "prvalue"):
        return None
    bounds, where = span(call, prefix, raw), span(target, prefix, raw)
    if not bounds or not where or not bounds[0] <= where[0] < where[1] <= bounds[1]:
        return None
    if any(not span(n, prefix, raw) for n in nodes([target])):
        return None
    params = [c for c in children(decl) if c.get("kind") == "ParmVarDecl"]
    if len(args) != len(params) or not all(_safe_argument(arg, raw, prefix) for arg in args):
        return None
    return where


def resolve(body, tu, symbols, *, folder=None, profile=None):
    """Return only uniquely declared and completely located direct calls.

    Declaration IDs are private to one Clang invocation. The stable identity
    uses its linkage name and the canonical parameter and call result types.
    """
    if not symbols:
        return {}
    roots, prefix = snapshot(body, tu, folder, profile or {})
    raw = body.encode()
    decls = {n["id"]: (n, scope, linkage) for n, scope, linkage in declarations(roots, tu["language"])
             if n.get("mangledName") in symbols}
    if not decls:
        return {}
    by_symbol, calls, owners = defaultdict(set), defaultdict(dict), defaultdict(set)
    declared = set()
    for node in nodes(roots):
        if "name" in node:
            declared.add(node["name"])
        if node.get("kind") == "FunctionDecl":
            by_symbol[node.get("mangledName")].add(node["id"])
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
        sites = {_site(call, decl, raw, prefix) for call in calls[did].values()}
        if (None in sites or len(sites) != len(calls[did])
                or any(owners[site] != {did} for site in sites)):
            continue
        result[symbol] = Import(symbol, name, scope, c_linkage, types.pop(), params,
                                pos, end, tuple(sorted(sites)))
    return result


def forwardable(binding):
    """A by-value record could add a copy or change EH. Use scalar ABI types only."""
    types = INTEGERS | {"float", "double", "long double", "void"}
    for typ in (binding.result, *binding.parameters):
        base = typ.rstrip("* ").removeprefix("const ")
        named_pointer = (typ.endswith("*") and all(component.isidentifier()
                                                   for component in base.removeprefix("struct ").split("::")))
        if (base not in types and not named_pointer) or "volatile" in typ.split():
            return False
    return True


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
