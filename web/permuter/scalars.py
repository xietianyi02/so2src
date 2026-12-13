"""Conservative scalar expressions on the target x86-64 Linux data model."""

from permuter.ast_edits import canonical, children, nodes, only, scalar, span, unwrap
import source_tokens

WIDTHS = {"unsigned char": 8, "unsigned short": 16, "unsigned int": 32,
          "unsigned long": 64, "unsigned long long": 64}
INTEGERS = set(WIDTHS) | {"char", "signed char", "short", "int", "long", "long long", "bool", "_Bool"}
ARITHMETIC = {"+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^"}


def pure(expr, *, pointers=False):
    """Whitelist built-in operations only. In particular, never infer purity of a call."""
    for n in nodes([expr]):
        kind = n.get("kind")
        if "volatile" in canonical(n):
            return False
        if (pointers and (scalar(n).endswith(("*", "*const")) or kind == "CXXNullPtrLiteralExpr")
                and kind in ("DeclRefExpr", "ImplicitCastExpr", "ParenExpr", "CXXNullPtrLiteralExpr")):
            continue
        if scalar(n) not in INTEGERS:
            return False
        if kind == "DeclRefExpr":
            binding = n.get("referencedDecl", {})
            if binding.get("kind") not in ("VarDecl", "ParmVarDecl", "EnumConstantDecl") or scalar(binding) not in INTEGERS:
                return False
        elif kind == "BinaryOperator":
            if n.get("opcode") not in ARITHMETIC | {"&&", "||", "==", "!=", "<", ">", "<=", ">="}:
                return False
        elif kind == "UnaryOperator":
            if n.get("opcode") not in ("+", "-", "!", "~"):
                return False
        elif kind not in ("IntegerLiteral", "CXXBoolLiteralExpr", "CharacterLiteral", "ImplicitCastExpr",
                          "ConditionalOperator", "CStyleCastExpr", "CXXStaticCastExpr", "CXXFunctionalCastExpr", "ParenExpr"):
            return False
    return True


def _index(index, literal, result_type):
    index = unwrap(index)
    literal = unwrap(literal)
    width = WIDTHS.get(scalar(index))
    if (not width or width >= 32 or index.get("kind") != "DeclRefExpr" or not pure(index)
            or literal.get("kind") != "IntegerLiteral"):
        return False
    add = int(literal["value"])
    bits = WIDTHS.get(result_type, 31 if result_type == "int" else 0)
    # No wrap in either the promoted integer addition or ptrdiff_t.
    return 0 < add and (1 << width) - 1 + add < 1 << min(bits, 63)


def index_edits(roots, prefix, raw, *, reverse=False):
    """For valid accesses with nonnegative i,C, the intermediate base+C is also in bounds."""
    occupied = []
    for node in nodes(roots):
        if node.get("kind") != "ArraySubscriptExpr" or len(children(node)) != 2:
            continue
        bounds = span(node, prefix, raw)
        if not bounds or any(a < bounds[1] and bounds[0] < b for a, b in occupied):
            continue
        base, sub = children(node)
        plus = unwrap(base if reverse else sub, ("ParenExpr",))
        if plus.get("kind") != "BinaryOperator" or plus.get("opcode") != "+":
            continue
        left, constant = children(plus)
        array = unwrap(left if reverse else base, ("ParenExpr",))
        idx = sub if reverse else left
        if (array.get("castKind") not in ("ArrayToPointerDecay", "LValueToRValue")
                or unwrap(array).get("kind") != "DeclRefExpr" or not canonical(array).endswith("*")
                or "volatile" in canonical(unwrap(array)) or "volatile" in canonical(node)
                or not _index(idx, constant, scalar(constant) if reverse else scalar(plus))):
            continue
        spans = [span(n, prefix, raw) for n in (array, idx, constant)]
        if not all(spans):
            continue
        arr, i, c = [raw[slice(*s)] for s in spans]
        occupied.append(bounds)
        yield bounds, arr + b"[" + i + b" + " + c + b"]" if reverse else b"(" + arr + b" + " + c + b")[" + i + b"]"


def variable(stmt):
    if stmt.get("kind") != "DeclStmt":
        return
    var = only(children(stmt))
    if (not var or var.get("kind") != "VarDecl" or scalar(var) not in INTEGERS
            or var.get("storageClass") or var.get("tls") or var.get("constexpr")
            or not var.get("name") or any(c.get("kind", "").endswith("Attr") for c in children(var))):
        return
    if children(var) and not (only(children(var)) and pure(only(children(var)))):
        return
    return var


def _transparent(decl):
    """A stationary declaration must have no observable initialization or cleanup."""
    if decl.get("kind") in ("TypeAliasDecl", "TypedefDecl"):
        return all(n is decl or (n.get("kind", "").endswith("Type") and n["kind"] != "VariableArrayType")
                   for n in nodes([decl]))
    if (decl.get("kind") != "VarDecl" or decl.get("storageClass") or decl.get("tls")
            or not (scalar(decl) in INTEGERS | {"float", "double", "long double"} or scalar(decl).endswith("*"))):
        return False
    if not children(decl):
        return not decl.get("init")
    return all(n.get("kind") in ("IntegerLiteral", "FloatingLiteral", "CXXNullPtrLiteralExpr",
                                 "ImplicitCastExpr", "ParenExpr") for n in nodes(children(decl)))


def _bindings(stmt, text):
    declared = {d[k] for d in children(stmt) for k in ("id", "name")}
    # Clang IDs track dependencies even through aliases and casts. Also guard
    # outer names that would become shadowed, including type names for which
    # the JSON AST does not serialize a TypeLoc.
    reads = set(source_tokens.words(text))
    for node in nodes([stmt]):
        for ref in (node.get("referencedDecl", {}), node.get("decl", {})):
            reads.update(ref[k] for k in ("id", "name") if k in ref)
        if alias := node.get("type", {}).get("typeAliasDeclId"):
            reads.add(alias)
    return declared, reads


def declarations(block, raw, prefix):
    """Swap independent integer locals while preserving stationary declarations in place."""
    pending = []
    previous = None
    for stmt in children(block):
        var = variable(stmt)
        bounds = span(stmt, prefix, raw)
        if (not bounds or stmt.get("kind") != "DeclStmt" or not children(stmt)
                or not all(d.get("name") and d.get("id") for d in children(stmt))
                or not var and not all(_transparent(d) for d in children(stmt))
                or any("expansionLoc" in loc for n in nodes([stmt])
                       for loc in (n.get("loc", {}), *n.get("range", {}).values()))):
            pending.clear()
            previous = None
            continue
        if previous is not None and source_tokens.has_directive(raw[previous:bounds[0]]):
            pending.clear()
        previous = bounds[1]
        text = raw[slice(*bounds)]
        if source_tokens.has_directive(text):
            pending.clear()
            continue
        current, names = _bindings(stmt, text)
        crossed, reads = set(), set()
        for other, refs, left in reversed(pending):
            if not var or not current.isdisjoint(refs) or not other.isdisjoint(names):
                break
            if left and other.isdisjoint(reads) and crossed.isdisjoint(refs):
                yield "交换局部声明", [(*left, text), (*bounds, raw[slice(*left)])]
            crossed.update(other)
            reads.update(refs)
        pending.append((current, names, bounds if var else None))


def widening(block, raw, prefix):
    """Materialize one existing unsigned conversion immediately before its full expression."""
    for stmt in children(block):
        start = span(stmt, prefix, raw)
        if not start or stmt.get("kind") not in ("DeclStmt", "ReturnStmt", "CallExpr", "BinaryOperator"):
            continue
        if stmt["kind"] == "DeclStmt":
            var = variable(stmt)
            if not var:
                continue
            expressions = children(var)
        elif stmt["kind"] == "CallExpr":
            callee, *expressions = children(stmt)
            if unwrap(callee).get("referencedDecl", {}).get("kind") != "FunctionDecl":
                continue
        elif stmt["kind"] == "BinaryOperator":
            lhs, rhs = children(stmt)
            if stmt["opcode"] != "=" or lhs.get("kind") != "DeclRefExpr" or not pure(lhs):
                continue
            expressions = [rhs]
        else:
            expressions = children(stmt)
        if not all(pure(e) for e in expressions):
            continue
        for expr in expressions:
            # A conversion already initializing a local of its destination
            # type is materialized. Do not split that same value indefinitely
            # when reparsing an accepted step, including through aliases.
            init = unwrap(expr, ("ParenExpr", "ExprWithCleanups")) if stmt["kind"] == "DeclStmt" else None
            stack = [expr]
            while stack:
                cast = stack.pop()
                if cast.get("kind") == "ConditionalOperator" or cast.get("opcode") in ("&&", "||"):
                    continue
                stack.extend(reversed(children(cast)))
                if cast.get("castKind") != "IntegralCast" or WIDTHS.get(scalar(cast)) != 64:
                    continue
                if init is cast and scalar(var) == scalar(cast):
                    continue
                value = only(children(cast))
                if not value or WIDTHS.get(scalar(value)) != 32:
                    continue
                bounds = span(cast, prefix, raw)
                if not bounds or bounds[0] < start[0] or bounds[1] > start[1]:
                    continue
                if any(n.get("referencedDecl", {}).get("id") == v.get("id")
                       for n in nodes([value]) for v in children(stmt) if v.get("kind") == "VarDecl"):
                    continue
                # Keep the original narrowing, and force a prvalue at the use
                # site so C++ overload resolution cannot bind a new reference.
                name = b"so2src_wide_" + str(bounds[0]).encode()
                if name in raw:
                    continue
                typ = scalar(cast).encode()
                decl = b"const " + typ + b" " + name + b" = (" + raw[slice(*bounds)] + b");\n"
                yield "分离整数扩展", [(start[0], start[0], decl), (*bounds, b"((" + typ + b")" + name + b")")]
