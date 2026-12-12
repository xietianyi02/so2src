"""Small, deterministic source edits. Every result still needs object and linked proofs."""

import os
import re

import run_metrics
from source_batches import descendants, parse


def budget():
    try:
        return max(0, min(32, int(os.environ.get("SO2SRC_LOCAL_TRIALS", "4"))))
    except ValueError:
        raise ValueError("SO2SRC_LOCAL_TRIALS 需要整数") from None


def candidates(fragment, language, row):
    alignment = row.get("object", {}).get("alignment", {})
    if not run_metrics.enabled() or not alignment.get("localCandidate") or not budget():
        return
    tree = parse(fragment.decode(), language)
    if tree.has_error or b"#" in fragment:
        return
    # Round-robin the edit families so a run with many ifs cannot spend the
    # entire trial budget on branch hints alone.
    pending = [_branches(tree, fragment), _declarations(tree, fragment), _casts(tree, fragment)]
    if language == "c":
        pending.extend((_operands(tree, fragment), _expressions(tree, fragment)))
    while pending:
        for edits in list(pending):
            variant = next(edits, None)
            if variant is None:
                pending.remove(edits)
            else:
                yield variant


def _operands(tree, fragment):
    # C only. C++ may resolve the reversed operands to another overload.
    # Keep the expression tree intact and exclude calls, increments and casts.
    simple = re.compile(rb"[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)?")
    for expr in descendants(tree, "binary_expression"):
        op = expr.child_by_field_name("operator")
        if not op or op.text not in (b"+", b"*", b"&", b"|", b"^"):
            continue
        left, right = expr.child_by_field_name("left"), expr.child_by_field_name("right")
        if not left or not right or left.text == right.text:
            continue
        if simple.fullmatch(left.text) and simple.fullmatch(right.text):
            yield (
                f"对调 {op.text.decode()} 两侧操作数 · +{expr.start_byte}",
                (
                    fragment[: left.start_byte]
                    + right.text
                    + fragment[left.end_byte : right.start_byte]
                    + left.text
                    + fragment[right.end_byte :]
                ),
            )


def _branches(tree, fragment):
    # A conditional expression uses the same contextual bool conversion as
    # if, including in C++ with overloaded operator! or explicit operator bool.
    for stmt in descendants(tree, "if_statement"):
        condition = stmt.child_by_field_name("condition")
        if not condition or len(condition.named_children) != 1:
            continue
        expr = condition.named_children[0]
        if (
            expr.type in ("declaration", "init_statement")
            or b"constexpr" in stmt.text[: condition.start_byte - stmt.start_byte]
        ):
            continue
        test = expr.text
        if b"__builtin_expect" in test:
            continue
        for hint in (0, 1):
            code = b"__builtin_expect((%s) ? 1L : 0L, %d)" % (test, hint)
            yield (
                f"条件分支预测 {hint} · +{expr.start_byte}",
                fragment[: expr.start_byte] + code + fragment[expr.end_byte :],
            )
        yes, alt = stmt.child_by_field_name("consequence"), stmt.child_by_field_name("alternative")
        if not yes or yes.type != "compound_statement" or not alt or len(alt.named_children) != 1:
            continue
        no = alt.named_children[0]
        if no.type == "compound_statement":
            yield (
                f"互换条件分支 · +{expr.start_byte}",
                (
                    fragment[: expr.start_byte]
                    + b"("
                    + test
                    + b") ? 0 : 1"
                    + fragment[expr.end_byte : yes.start_byte]
                    + no.text
                    + fragment[yes.end_byte : no.start_byte]
                    + yes.text
                    + fragment[no.end_byte :]
                ),
            )


def _declarations(tree, fragment):
    # Only reorder adjacent, uninitialized built-in scalars. No constructors,
    # initializers, dependent declarators, attributes, or macro directives.
    scalar = re.compile(rb"(?:unsigned\s+)?(?:int|char|short|long|float|double)\s+[a-zA-Z_]\w*\s*;")
    for decl in descendants(tree, "declaration"):
        nxt = decl.next_named_sibling
        if not nxt or nxt.type != "declaration" or decl.parent.type != "compound_statement":
            continue
        if scalar.fullmatch(decl.text) and scalar.fullmatch(nxt.text):
            yield (
                f"交换局部声明 · +{decl.start_byte}",
                (
                    fragment[: decl.start_byte]
                    + nxt.text
                    + fragment[decl.end_byte : nxt.start_byte]
                    + decl.text
                    + fragment[nxt.end_byte :]
                ),
            )


def _casts(tree, fragment):
    # Keep the operand's original signedness and evaluation count. The
    # selected target is x86-64 Linux (LP64).
    for cast in descendants(tree, "cast_expression"):
        value = cast.child_by_field_name("value")
        typ = cast.child_by_field_name("type")
        if not value or not typ or value.type != "cast_expression":
            continue
        inner = value.child_by_field_name("type")
        if not inner:
            continue
        unsigned = typ.text in (b"unsigned long", b"unsigned long long", b"uint64_t") and inner.text in (
            b"unsigned",
            b"unsigned int",
            b"uint32_t",
        )
        signed = typ.text in (b"long", b"long long", b"int64_t") and inner.text in (b"int", b"int32_t")
        if unsigned:
            code = b"(%s)((%s)(%s) & 0xffffffffULL)" % (typ.text, typ.text, value.text)
            yield (
                f"显式零扩展 · +{cast.start_byte}",
                fragment[: cast.start_byte] + code + fragment[cast.end_byte :],
            )
        stmt = cast.parent
        if (
            not (signed or unsigned)
            or stmt.type != "return_statement"
            or stmt.parent.type != "compound_statement"
        ):
            continue
        name = b"so2src_widen"
        if name not in fragment and len(stmt.named_children) == 1:
            code = b"{ %s %s = %s; return (%s)%s; }" % (inner.text, name, value.text, typ.text, name)
            yield (
                f"分离整数扩展 · +{cast.start_byte}",
                fragment[: stmt.start_byte] + code + fragment[stmt.end_byte :],
            )


def _expressions(tree, fragment):
    """C scalar conditions use the same truth conversion for if, ?:, && and ||."""
    for stmt in descendants(tree, "if_statement"):
        condition = stmt.child_by_field_name("condition")
        if not condition or len(condition.named_children) != 1:
            continue
        expr = condition.named_children[0]
        op = expr.child_by_field_name("operator")
        if expr.type == "binary_expression" and op and op.text in (b"&&", b"||"):
            left = expr.child_by_field_name("left").text
            right = expr.child_by_field_name("right").text
            rhs = b"((%s) ? 1 : 0)" % right
            code = b"(%s) ? %s : 0" % (left, rhs) if op.text == b"&&" else b"(%s) ? 1 : %s" % (left, rhs)
            yield (
                f"短路条件改三元式 · +{expr.start_byte}",
                fragment[: expr.start_byte] + code + fragment[expr.end_byte :],
            )
        alt = stmt.child_by_field_name("alternative")
        if not alt or len(alt.named_children) != 1:
            continue
        parts = [stmt.child_by_field_name("consequence"), alt.named_children[0]]
        returns = [re.fullmatch(rb"\{\s*return\s+([01])\s*;\s*\}", part.text) for part in parts]
        if all(returns):
            code = b"return (%s) ? %s : %s;" % (expr.text, returns[0][1], returns[1][1])
            yield (
                f"合并返回分支 · +{stmt.start_byte}",
                fragment[: stmt.start_byte] + code + fragment[stmt.end_byte :],
            )
    for stmt in descendants(tree, "return_statement"):
        if len(stmt.named_children) != 1 or stmt.parent.type != "compound_statement":
            continue
        expr = stmt.named_children[0]
        if expr.type == "conditional_expression":
            yes, no = (expr.child_by_field_name(k) for k in ("consequence", "alternative"))
            if yes and no and {yes.text, no.text} == {b"0", b"1"}:
                code = b"if (%s) {return %s;} else {return %s;}" % (
                    expr.child_by_field_name("condition").text,
                    yes.text,
                    no.text,
                )
                yield (
                    f"展开三元返回 · +{stmt.start_byte}",
                    fragment[: stmt.start_byte] + code + fragment[stmt.end_byte :],
                )
        prev = stmt.prev_named_sibling
        if expr.type != "identifier" or not prev or prev.type != "declaration" or stmt.next_named_sibling:
            continue
        # Preserve the assignment conversion. Refuse shadowing, self-reference and escaping locals.
        match = re.fullmatch(rb"(int|unsigned int)\s+([a-zA-Z_]\w*)\s*=\s*([^;{}]+);", prev.text)
        if (
            match
            and expr.text == match[2]
            and not re.search(rb"\b" + match[2] + rb"\b", match[3])
            and not re.search(rb"\b(?:setjmp|__attribute__)\b|[&#]", match[3])
        ):
            code = b"return (%s)(%s);" % (match[1], match[3])
            yield (
                f"内联返回临时量 · +{prev.start_byte}",
                fragment[: prev.start_byte] + code + fragment[stmt.end_byte :],
            )
