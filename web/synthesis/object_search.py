"""Local C expression and flow proposals for a measured ELF definition.

Source coordinates and types are from Clang's AST for the exact TU that
produced the current object. Each alternative needs a fresh target build.
"""
import clang_frontend
import local_search
from permuter.ast_edits import apply, children, scalar, unwrap
from permuter.scalars import INTEGERS, pure


def _membership_input(expr, logic):
    """All the tests must compare one already-read local to integer constants.

    Purity alone is insufficient for short circuiting. Even a side effect
    free second operand may read uninitialized data or divide by zero.
    """
    expr = unwrap(expr)
    if expr.get("kind") != "BinaryOperator":
        return
    if expr["opcode"] == logic:
        keys = {_membership_input(arg, logic) for arg in children(expr)}
        return next(iter(keys)) if len(keys) == 1 else None
    if expr["opcode"] != {"&&": "!=", "||": "=="}[logic]:
        return
    operands = [unwrap(n, ("ParenExpr", "ImplicitCastExpr", "CStyleCastExpr")) for n in children(expr)]
    for subject, value in (operands, reversed(operands)):
        if subject.get("kind") == "DeclRefExpr" and value.get("kind") == "IntegerLiteral":
            decl = subject["referencedDecl"]
            if decl["kind"] in ("VarDecl", "ParmVarDecl"):
                return decl["id"]


def operands(expr, length):
    op = expr.get("opcode")
    if expr.get("kind") != "BinaryOperator" or scalar(expr) not in INTEGERS:
        return
    if op in {"&&", "||"}:
        if not _membership_input(expr, op):
            return
    elif op not in {"+", "*", "&", "^", "|"}:
        return
    left, right = children(expr)
    if scalar(left) != scalar(right) or not pure(left) or not pure(right):
        return
    a = clang_frontend.extent(left, 0, length)
    b = clang_frontend.extent(right, 0, length)
    if a and b and a[0] < a[1] <= b[0] < b[1]:
        return a, b, op in ("&&", "||")


def _hint(raw, span, expected):
    a, b = span
    return (a, b, b"__builtin_expect(((" + raw[a:b] + b") ? 1L : 0L), " +
            str(expected).encode() + b"L)")


def _edits(index, symbol, raw, start, stop):
    decisions = index.get("decisions", {}).get(symbol, ())
    branches = [item["spans"] for item in decisions if item["statement"]
                and all(start <= lo < hi <= stop for lo, hi in item["spans"])]
    # Rank by containment, independent of unrelated statements or names.
    conditions = sorted({spans[0] for spans in branches},
                        key=lambda span: -sum(a <= span[0] < b for _, *arms in branches for a, b in arms))
    members, integers = [], []
    for a, b, membership in index.get("integerOperands", {}).get(symbol, ()):
        if not start <= a[0] < a[1] <= b[0] < b[1] <= stop:
            continue
        x, y = raw[slice(*a)], raw[slice(*b)]
        if x != y:
            (members if membership else integers).append([(*a, b"(" + y + b")"), (*b, b"(" + x + b")")])
    for changes in members:
        yield "commute-membership", changes
    if conditions:
        # The same CFG can be laid out with the taken or fallthrough
        # edge hot. Evaluation and side effects are identical in either
        # presentation. No weight is inferred from a literal or identifier.
        for expected, label in ((0, "prefer-fallthrough"), (1, "prefer-taken")):
            yield label, [_hint(raw, span, expected) for span in conditions]
    for changes in integers:
        yield "commute-integers", changes
    for span in conditions:
        for expected in (1, 0):
            hint = _hint(raw, span, expected)
            for changes in members:
                if all(hi <= span[0] or lo >= span[1] for lo, hi, _ in changes):
                    yield "membership-and-edge", [*changes, hint]
            yield "prefer-edge", [hint]


def variants(snapshot, key, symbol, budget):
    ref = snapshot.spans.get(key)
    if not ref or not (index := snapshot.indices.get(ref["file"])):
        return
    raw = snapshot.files[ref["file"]]
    start, stop = ref["span"]
    fragment = raw[start:stop]
    seen = {fragment}
    for label, edits in _edits(index, symbol, raw, start, stop):
        code = apply(fragment, [(lo-start, hi-start, text) for lo, hi, text in edits])
        if code and code not in seen:
            seen.add(code)
            yield label, code.decode()
            if len(seen) > budget:
                return


def improve(generation, language="c"):
    """Use object differences even if the missing definitions preclude a full link."""
    limit = local_search.budget(default=10)
    if not limit:
        return
    baseline = generation.current
    for key in sorted(generation.repair_queue, key=lambda k: baseline.checks[k].get("originalBytes") or 0):
        tu = generation.compiler.tus[baseline.checks[key]["file"]]
        file = tu["source"]
        if tu["language"] != language or key in generation.held:
            continue
        current = generation.current
        row = current.checks.get(key, {})
        if not row.get("difference"):
            continue
        if language == "c++":
            # Shortening a diamond to a conditional move also shifts
            # later call relocations. Recompile the complete TU and still
            # require all relocation identities in the resulting object.
            if (row["reason"] not in ("encoding", "references")
                    or not row["difference"].get("convertedBranches")):
                continue
        elif row.get("reason") != "encoding":
            continue
        # Multiple interacting differences can require more than one
        # independent proposal. Keep the explicit user budget authoritative.
        for label, body in variants(current, key, generation.compiler.names[key], limit):
            trial = current.edit(file, bodies={key: body})
            try:
                with generation.action("local-expression", file, [key], dict(operator=label, difference=row["difference"])):
                    generation.compiler.build(trial, file, changed=[key], action="local-expression")
                    generation.require_emission(trial, [key])
                    changed = trial.checks.get(key, {})
                    # Do not trade a verified sibling for a newly exact
                    # expression. The linked and isolated stages run later.
                    lost = {k for k, prev in current.checks.items() if prev["status"] == "OBJECT_PROVEN"
                            and trial.checks.get(k, {}).get("status") != "OBJECT_PROVEN"}
                    accepted = changed.get("status") == "OBJECT_PROVEN" and not lost
                    generation.log("expression-result", file=file, function=key, operator=label,
                                   selected=accepted, lost=sorted(lost), matched=changed.get("matchedBytes"),
                                   objectBytes=changed.get("objectBytes"), difference=changed.get("difference"))
                    if accepted:
                        generation.commit(trial, file, [key], "local-expression")
                        draft = generation.drafts[file]
                        if current.definitions.get(key) == draft.bodies.get(key):
                            draft.bodies[key] = body
                        break
            except ValueError as exc:
                generation.log("expression-rejected", function=key, operator=label, reason=str(exc)[:500])
