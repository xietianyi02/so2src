"""Local AST trials. The caller measures every candidate in the original TU."""

import os

import run_metrics
import source_tokens
from permuter.ast_edits import (
    apply,
    canonical,
    children,
    nodes,
    only,
    scalar,
    span,
    standalone,
    terminated,
    unwrap,
)
from permuter.scalars import (
    INTEGERS,
    declarations,
    index_edits,
    pure,
    variable,
    widening,
)


def budget(default=4):
    try:
        return max(0, min(32, int(os.environ.get("SO2SRC_LOCAL_TRIALS", str(default)))))
    except ValueError:
        raise ValueError("SO2SRC_LOCAL_TRIALS 需要整数") from None


def applicable(row, language):
    alignment = row.get("object", {}).get("alignment", {})
    eligible = alignment.get("eligibleOperators", {})
    families = [_branches, widening, declarations, _indices]
    if language == "c":
        families.extend((_operands, _expressions))
    return [family for family in families if eligible.get(family.__name__)]


def enabled(row, language="c"):
    return bool(run_metrics.enabled() and budget() and applicable(row, language))


def candidates(fragment, language, row, *, context=None):
    for _, label, code in proposals(fragment, language, row, context=context):
        yield label, code


def proposals(fragment, language, row, *, context=None, locations=None):
    if not enabled(row, language) or source_tokens.has_directive(fragment):
        return
    roots, prefix = context if context is not None else (standalone(fragment, language), 0)
    # Drop nodes outside this definition, including macros and included headers.
    blocks = [n for n in nodes(roots) if n.get("kind") == "CompoundStmt" and span(n, prefix, fragment)]
    if not blocks:
        return
    families = applicable(row, language)
    branch_sites = _branch_sites(roots) if _branches in families else set()
    ranges = row["object"]["alignment"].get("localRanges", {})

    def edits(family):
        scoped = ranges.get(family.__name__)
        points = None
        for block in blocks:
            if family is _branches:
                stream = _branches(block, fragment, prefix, branch_sites)
            else:
                stream = family(block, fragment, prefix)
            for label, changes in stream:
                if scoped is not None:
                    if points is None:
                        pc_ranges = [tuple(int(pc, 16) for pc in r["candidate"]) for r in scoped]
                        points = {pos - prefix for pc, stop, pos in (locations() if locations else ())
                                  if any(lo < stop and pc < hi for lo, hi in pc_ranges)}
                    if not _anchored(family, block, changes, fragment, prefix, points):
                        continue
                yield label, changes

    pending = {family.__name__: edits(family) for family in families}
    seen = set()
    while pending:
        for operator, stream in list(pending.items()):
            entry = next(stream, None)
            if entry is None:
                del pending[operator]
                continue
            label, changes = entry
            candidate = apply(fragment, changes)
            if candidate and candidate != fragment and candidate not in seen:
                seen.add(candidate)
                yield operator, f"{label} · +{changes[0][0]}", candidate


def _anchored(family, block, changes, raw, prefix, points):
    """Match the actual expression, never an adjacent statement on the same line."""
    if not points:
        return False
    if family is _branches:
        for stmt, _, test, _, _ in _conditions(block, raw, prefix):
            bounds = span(stmt, prefix, raw)
            if bounds and test == changes[0][:2]:
                return any(bounds[0] <= p < test[1] for p in points)
        return False
    if family is declarations:
        return all(any(a <= p < b for p in points) for a, b, _ in changes)
    if family is widening:
        lo, hi = min(a for a, _, _ in changes), max(b for _, b, _ in changes)
        touched = [s for stmt in children(block) if (s := span(stmt, prefix, raw))
                   and s[0] < hi and lo < s[1]]
        return bool(touched) and all(any(a <= p < b for p in points) for a, b in touched)
    return all(any(a <= p < b for p in points) for a, b, _ in changes)


def _indices(block, raw, prefix):
    for reverse in (False, True):
        for bounds, text in index_edits([block], prefix, raw, reverse=reverse):
            yield "重结合数组下标", [(*bounds, text)]


def _plain_load(operand):
    """C lvalues reached through identifiers and built-in member access only."""
    if scalar(operand) not in INTEGERS:
        return False
    for node in nodes([operand]):
        if node.get("kind") not in ("ImplicitCastExpr", "DeclRefExpr", "MemberExpr", "ParenExpr"):
            return False
        if "volatile" in canonical(node) or "_Atomic" in canonical(node):
            return False
    return True


def _operands(block, raw, prefix):
    for expr in nodes([block]):
        if expr.get("kind") != "BinaryOperator" or expr.get("opcode") not in ("+", "*", "&", "|", "^"):
            continue
        left, right = children(expr)
        if not (_plain_load(left) and _plain_load(right)):
            continue
        a, b = span(left, prefix, raw), span(right, prefix, raw)
        if a and b and raw[slice(*a)] != raw[slice(*b)]:
            yield "交换操作数", [(*a, raw[slice(*b)]), (*b, raw[slice(*a)])]


def _conditions(block, raw, prefix):
    for stmt in children(block):
        if (stmt.get("kind") != "IfStmt" or stmt.get("hasVar") or stmt.get("hasInit")
                or stmt.get("isConstexpr") or stmt.get("isConsteval")):
            continue
        cond, yes, *rest = children(stmt)
        test = span(cond, prefix, raw)
        if test and pure(cond, pointers=True):
            yield stmt, cond, test, yes, only(rest)


def _statement(node, raw, prefix):
    bounds = span(node, prefix, raw)
    if not bounds:
        return
    a, b = bounds
    if node.get("kind") == "CompoundStmt":
        return bounds
    compound = {"IfStmt", "ForStmt", "WhileStmt", "SwitchStmt", "DoStmt", "LabelStmt"}
    if node.get("kind") not in compound and (end := terminated(b, raw)):
        return a, end


_CLEANUPS = {"CXXConstructExpr", "CXXTemporaryObjectExpr", "CXXBindTemporaryExpr",
             "CXXInheritedCtorInitExpr", "ExprWithCleanups", "CleanupAttr"}
_CONTROL = {"CXXTryStmt", "CXXCatchStmt", "CXXThrowExpr", "GotoStmt", "IndirectGotoStmt",
            "LabelStmt", "CaseStmt", "DefaultStmt", "CoroutineBodyStmt", "LambdaExpr"}


def _branch_sites(roots):
    """Follow active scopes. Completed expressions and sibling blocks do not stay live."""
    safe = set()
    pending = [(node, False) for node in roots]
    exits = {"ReturnStmt", "BreakStmt", "ContinueStmt", "CallExpr", "CXXMemberCallExpr",
             "CXXOperatorCallExpr", "CXXNewExpr", "CXXDeleteExpr"}
    while pending:
        node, live = pending.pop()
        kind = node.get("kind")
        if kind in _CONTROL | _CLEANUPS:
            continue
        if kind == "IfStmt":
            hazards = _CONTROL | _CLEANUPS | (exits if live else set())
            if not any(n.get("kind") in hazards for n in nodes([node])):
                safe.add(id(node))
        for child in children(node):
            pending.append((child, live))
            if child.get("kind") == "DeclStmt":
                for var in children(child):
                    if var.get("kind") == "VarDecl" and any(
                            n.get("kind") == "CleanupAttr" or n.get("storageDuration") == "automatic"
                            or n.get("kind") in _CLEANUPS - {"ExprWithCleanups"} and scalar(n) == scalar(var)
                            for n in nodes([var])):
                        live = True
    return safe


def _branches(block, raw, prefix, safe):
    for stmt, _, test, yes, no in _conditions(block, raw, prefix):
        if id(stmt) not in safe:
            continue
        expr = raw[slice(*test)]
        for hint in (0, 1):
            code = b"__builtin_expect((%s) ? 1L : 0L, %d)" % (expr, hint)
            yield f"条件分支预测 {hint}", [(*test, code)]
        left = _statement(yes, raw, prefix)
        if not left:
            continue
        inverted = (*test, b"(" + expr + b") ? 0 : 1")
        if no:
            right = _statement(no, raw, prefix)
            if right:
                yield "互换条件分支", [inverted, (*left, raw[slice(*right)]), (*right, raw[slice(*left)])]
        elif _early_exit(yes):
            # Both the original arm and the continuation retain their lexical scopes.
            yield "翻转提前返回", [inverted, (*left, b"{} else " + raw[slice(*left)])]


def _early_exit(arm):
    return arm.get("kind") == "ReturnStmt" or (
        arm.get("kind") == "CompoundStmt" and any(n.get("kind") == "ReturnStmt" for n in children(arm))
    )


def _return(node):
    """For expression folding only, retain any observable work in the arm."""
    if node and node.get("kind") == "CompoundStmt":
        for statement in children(node):
            if statement.get("kind") == "ReturnStmt":
                return statement
            if not variable(statement) or children(variable(statement)):
                return None
        return None
    if node and node.get("kind") == "ReturnStmt":
        return node


def _expressions(block, raw, prefix):
    for stmt, cond, test, yes, no in _conditions(block, raw, prefix):
        expr = unwrap(cond)
        if expr.get("opcode") in ("&&", "||"):
            spans = [span(n, prefix, raw) for n in children(expr)]
            if all(spans):
                left, right = [raw[slice(*s)] for s in spans]
                rhs = b"((%s) ? 1 : 0)" % right
                code = b"(%s) ? %s : 0" % (left, rhs) if expr["opcode"] == "&&" else b"(%s) ? 1 : %s" % (left, rhs)
                yield "短路条件改三元式", [(*test, code)]
        if _return(yes) and _return(no):
            values = [only(children(_return(arm))) for arm in (yes, no)]
            start, end = span(stmt, prefix, raw), _statement(no, raw, prefix)
            if (start and end and all(v and unwrap(v).get("kind") == "IntegerLiteral"
                                      and span(v, prefix, raw) for v in values)
                    and scalar(unwrap(values[0])) == scalar(unwrap(values[1]))):
                a, b = [raw[slice(*span(v, prefix, raw))] for v in values]
                yield "合并返回分支", [(start[0], end[1], b"return (%s) ? %s : %s;" % (raw[slice(*test)], a, b))]
    declarations_by_id = {}
    for stmt in children(block):
        v = variable(stmt)
        if v:
            declarations_by_id[v["id"]] = (stmt, v)
            continue
        if stmt.get("kind") != "ReturnStmt" or not (expr := only(children(stmt))):
            declarations_by_id.clear()
            continue
        bounds = _statement(stmt, raw, prefix)
        if not bounds:
            continue
        if expr.get("kind") == "ConditionalOperator" and pure(expr):
            spans = [span(c, prefix, raw) for c in children(expr)]
            if all(spans) and all(scalar(unwrap(c)) == scalar(expr) for c in children(expr)[1:]):
                args = tuple(raw[slice(*s)] for s in spans)
                yield "展开三元返回", [(*bounds, b"if (%s) {return %s;} else {return %s;}" % args)]
        binding = unwrap(expr).get("referencedDecl", {}).get("id")
        definition = declarations_by_id.get(binding)
        if not definition:
            continue
        prev, var = definition
        init = only(children(var))
        at = span(prev, prefix, raw)
        if not init or not at or not (rhs := span(init, prefix, raw)):
            continue
        refs = [r for r in nodes([block]) if r.get("referencedDecl", {}).get("id") == var["id"]]
        # Keep unrelated pure declarations in place. The initializer must
        # resolve to the very same names at the later use site.
        referenced = {n["referencedDecl"].get("name") for n in nodes([init]) if n.get("referencedDecl")}
        shadow = any(v["name"] in referenced and (not (pos := span(s, prefix, raw)) or pos[0] >= at[0])
                     for s, v in declarations_by_id.values())
        if only(refs) is unwrap(expr) and not shadow:
            code = b"return (%s)(%s);" % (scalar(var).encode(), raw[slice(*rhs)])
            yield "内联返回临时量", [(*at, b""), (*bounds, code)]
