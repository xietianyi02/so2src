"""Source-level loop peeling for pointer walks with a first-element fast path."""

import re
from textwrap import dedent, indent

from iced_x86 import Mnemonic, OpKind
from source_batches import descendants


def _test(stmt):
    if stmt.type != "if_statement" or stmt.child_by_field_name("alternative"):
        return
    cond = stmt.child_by_field_name("condition")
    if cond and len(cond.named_children) == 1 and cond.named_children[0].type == "binary_expression":
        return cond.named_children[0]


def _operand(expr, field):
    n = expr.child_by_field_name(field)
    return n.text if n else None


def _indent(text, level):
    return indent(text.decode(), " " * level).encode()


def _code(stmt):
    return dedent(" " * stmt.start_point[1] + stmt.text.decode()).encode()


def _one(items, kind):
    values = list(descendants(items, kind))
    if len(values) == 1:
        return values[0]


def _first_element(code):
    """An initial equality and a pointer test, then a recheck on a back edge."""
    loop = any(c.mnemonic == Mnemonic.CMP and j.mnemonic == Mnemonic.JNE and j.near_branch_target < j.ip
               and t.mnemonic == Mnemonic.TEST and t.op0_kind == OpKind.REGISTER and t.op0_register == t.op1_register
               for c, j, t in zip(code, code[1:], code[2:]))
    if loop:
        for c, j, t in zip(code, code[1:], code[2:]):
            if (c.mnemonic == Mnemonic.CMP and j.mnemonic == Mnemonic.JNE and j.near_branch_target > j.ip
                    and t.mnemonic == Mnemonic.TEST and t.op0_kind == OpKind.REGISTER
                    and t.op0_register == t.op1_register and t.op0_register == c.memory_base
                    and OpKind.MEMORY in (c.op0_kind, c.op1_kind)):
                return c.op1_kind == OpKind.MEMORY


def _widen_key(body, spans):
    """Evaluate the existing unsigned extension before reading the divisor."""
    seq = body.named_children
    for a, b in zip(seq, seq[1:]):
        if a.type != b.type or a.type != "declaration":
            continue
        divisor = re.fullmatch(rb"const\s+unsigned long\s+(\w+)\s*=\s*[\w.]+\s*;", a.text)
        if not divisor:
            continue
        expr = _one(b, "binary_expression")
        if not expr or _operand(expr, "operator") != b"%" or _operand(expr, "right") != divisor[1]:
            continue
        left = expr.child_by_field_name("left")
        if not left:
            continue
        key = re.fullmatch(rb"(?:static_cast<unsigned long>\()?(\w+)\)?", left.text)
        if not key or b"so2src_hash" in body.text:
            continue
        if not any(n.get("referencedDecl", {}).get("kind") == "ParmVarDecl"
                   and n["referencedDecl"]["name"].encode() == key[1] and n["type"]["qualType"] == "unsigned int"
                   for (lo, hi, kind), n in spans.items() if kind == "DeclRefExpr"
                   and left.start_byte <= lo < hi <= left.end_byte):
            continue
        yield a.start_byte, a.start_byte, b"const unsigned long so2src_hash = " + key[1] + b";\n    "
        yield left.start_byte, left.end_byte, b"so2src_hash"
        return


def _local_state(start, end, final, variables, spans):
    """Only move local variables whose sole outside use is the replaced test."""
    moved = {}
    for (lo, hi, kind), n in spans.items():
        if not start <= lo < hi <= end:
            continue
        if (kind in ("CXXOperatorCallExpr", "CXXMemberCallExpr", "CallExpr", "CXXConstructExpr")
                or "volatile" in n.get("type", {}).get("qualType", "")):
            return False
        if kind == "VarDecl":
            if not n.get("id") or n.get("storageClass") or not n.get("name"):
                return False
            moved[n["id"]] = n["name"].encode()
    if len(moved) != len(variables) or set(moved.values()) != variables:
        return False
    test = _test(final)
    uses = [(lo, hi) for (lo, hi, kind), n in spans.items()
            if kind == "DeclRefExpr" and n.get("referencedDecl", {}).get("id") in moved
            and not start <= lo < hi <= end]
    return len(uses) == 1 and test.start_byte <= uses[0][0] < uses[0][1] <= test.end_byte


def _walk(loop, reverse, spans):
    """Split the first comparison from the back edge of a link walk.

    Retain the three assignments in order, and fold identical negative
    exits into a local boolean. Only local pointer and scalar state may
    cross the new, immediately invoked lambda.
    """
    block = loop.child_by_field_name("body")
    parent = loop.parent
    cond = loop.child_by_field_name("condition")
    if (not block or block.type != "compound_statement" or len(block.named_children) != 5
            or parent.type != "compound_statement" or not cond or len(cond.named_children) != 1):
        return
    test = re.fullmatch(rb"\(\s*(\w+)\s*!=\s*(\w+)\s*\)", cond.text)
    if not test:
        return
    value, key = test.groups()
    seq = parent.named_children
    pos = seq.index(loop)
    if pos < 3:
        return
    node_decl, init, load = seq[pos-3:pos]
    init_ptr = re.fullmatch(rb"auto\s*\*\s*(\w+)\s*=\s*(\w+)->(\w+);", node_decl.text)
    if not init_ptr:
        return
    node, head, field = init_ptr.groups()
    assign, step, empty, update, stop = block.named_children
    prior = re.fullmatch(rb"(\w+)\s*=\s*" + node + rb";", assign.text)
    if (not prior or not re.fullmatch(node + rb"\s*=\s*" + node + rb"->" + field + rb";", step.text)
            or not load.text.startswith(b"unsigned int " + value + b" ")
            or load.text.removeprefix(b"unsigned int ") != update.text
            or any(n.type != "if_statement" or n.child_by_field_name("alternative") for n in (empty, stop))
            or any(next(descendants(block, k), None) for k in (
                "goto_statement", "declaration", "lambda_expression"))
            or any(not n.text.startswith((b"static_cast<", b"reinterpret_cast<"))
                   for n in descendants(block, "call_expression"))):
        return
    match = prior[1]
    failures = [n.child_by_field_name("consequence") for n in (empty, stop)]
    if not all(failures) or failures[0].text != failures[1].text:
        return
    # The sentinel is either a local initialized to null or a matching
    # early return. Reject any other loop side effects or escape paths.
    if failures[0].type == "return_statement":
        guard = node_decl.prev_named_sibling
        final = loop.next_named_sibling
        if (not guard or not final or not _test(guard) or not _test(final)
                or not re.fullmatch(head + rb"\s*==\s*nullptr", _test(guard).text)
                or not re.fullmatch(match + rb"\s*==\s*nullptr", _test(final).text)
                or any(n.child_by_field_name("consequence").text != failures[0].text for n in (guard, final))
                or not re.fullmatch(rb"auto\s*\*\s*" + match + rb"\s*=\s*" + node + rb";", init.text)):
            return
        a, b = guard.start_byte, loop.end_byte
    else:
        guard = parent.parent
        final = guard.next_named_sibling
        decl = guard.prev_named_sibling
        if (not _test(guard) or not final or not _test(final) or not decl or seq[-1] != loop or pos != 3
                or not re.fullmatch(head + rb"\s*!=\s*nullptr", _test(guard).text)
                or not re.fullmatch(match + rb"\s*==\s*nullptr", _test(final).text)
                or not re.fullmatch(rb"(?:const\s+)?[\w:]+\s*\*\s*" + match + rb"\s*=\s*nullptr;", decl.text)
                or not re.fullmatch(rb"\{\s*" + match + rb"\s*=\s*nullptr;\s*break;\s*\}", failures[0].text)
                or init.text != assign.text):
            return
        a, b = decl.start_byte, guard.end_byte
    if not _local_state(a, b, final, {match, node, value}, spans):
        return
    cmp = key + b" == " + value if reverse else value + b" == " + key
    steps = []
    for s in block.named_children:
        if s in (empty, stop):
            steps.append(b"if " + s.child_by_field_name("condition").text + b" return false;")
        else:
            steps.append(s.text)
    lines = [b"const bool so2src_found = [&]() __attribute__((always_inline)) {",
             b"    if (!" + head + b") return false;", b"    " + node_decl.text, b"    auto *" + assign.text,
             b"    " + load.text, b"    if (" + cmp + b") return " + node + b" != nullptr;",
             b"    do {", *[b"        " + s for s in steps], b"    } while (!(" + cmp + b"));",
             b"    return " + match + b" != nullptr;", b"}();"]
    yield a, b, _indent(b"\n".join(lines), guard.start_point[1]).lstrip()
    test = _test(final)
    yield test.start_byte, test.end_byte, b"!so2src_found"


def _infinite(loop):
    """Rotate a first-match exit, keeping early failures on their own paths."""
    block = loop.child_by_field_name("body")
    if (not block or not re.fullmatch(rb"for\s*\(\s*;\s*;\s*\)\s*", loop.text[:block.start_byte-loop.start_byte])
            or len(block.named_children) < 3 or loop.parent.type != "compound_statement"
            or loop.next_named_sibling or next(descendants(block, "continue_statement"), None)):
        return
    first, *steps, last = block.named_children
    cond = _test(first)
    if (not cond or _operand(cond, "operator") != b"==" or last.type != "if_statement"
            or last.child_by_field_name("alternative") or last.child_by_field_name("consequence").text != b"break;"
            or any(s.type != "expression_statement" for s in steps)):
        return
    yes = first.child_by_field_name("consequence")
    if (not yes or yes.type != "compound_statement" or len(yes.named_children) != 2
            or yes.named_children[1].text != b"break;"):
        return
    hit = yes.named_children[0]
    if (hit.type != "if_statement" or hit.child_by_field_name("alternative")
            or hit.child_by_field_name("consequence").type != "return_statement"
            or next(descendants(hit, "call_expression"), None)):
        return
    text = [b"if (" + cond.text + b") {", _indent(_code(hit), 4), b"} else {",
            b"    do {", *[_indent(_code(s), 8) for s in steps],
            b"        if " + last.child_by_field_name("condition").text + b" goto so2src_done;",
            b"    } while (!(" + cond.text + b"));", _indent(_code(hit), 4), b"}", b"so2src_done: ;"]
    yield loop.start_byte, loop.end_byte, _indent(b"\n".join(text), loop.start_point[1]).lstrip()


def _terminal_call(stmt, spans):
    """A shared result label at the end must not add a fall-through return."""
    if stmt.type != "expression_statement" or len(stmt.named_children) != 1:
        return False
    call = stmt.named_children[0]
    expr = spans.get((call.start_byte, call.end_byte, "CallExpr"), {})
    if not expr.get("inner"):
        return False
    callee = expr["inner"][0]
    while callee.get("kind") == "ImplicitCastExpr" and len(callee.get("inner", ())) == 1:
        callee = callee["inner"][0]
    fn = callee.get("referencedDecl", {})
    return fn.get("kind") == "FunctionDecl" and (
        fn.get("name") == "__builtin_unreachable"
        or fn.get("type", {}).get("qualType", "").endswith(" __attribute__((noreturn))")
    )


def _latch(body, loop, spans):
    """Turn a final conditional break into a do-while test and share its result."""
    block = loop.child_by_field_name("body")
    if (not block or not block.named_children or loop.child_by_field_name("condition").text != b"(true)"
            or next(descendants(block, "continue_statement"), None)
            or not _terminal_call(body.named_children[-1], spans)):
        return
    last = block.named_children[-1]
    cond = _test(last)
    if (not cond or _operand(cond, "operator") != b"==" or last.child_by_field_name("consequence").text != b"break;"
            or any(c.type != "identifier" for c in cond.named_children)):
        return
    key = _operand(cond, "left")
    decls = [n for n in block.named_children if n.type == "declaration"
             and re.fullmatch(rb"const unsigned int\s+" + key + rb"\s*=.*;", n.text)]
    returns = list(descendants(body, "return_statement"))
    if (len(decls) != 1 or len(returns) != 2 or returns[0].text != returns[1].text
            or any(s.parent.type != "if_statement" or s.parent.parent.type != "labeled_statement"
                   or s.parent.parent.parent != body for s in returns)
            or not re.fullmatch(rb"return\s+\w+\s*!=\s*0;", returns[0].text)):
        return
    refs = [n["referencedDecl"].get("id") for (a, b, kind), n in spans.items()
            if kind == "DeclRefExpr" and n.get("referencedDecl")
            and any(r.start_byte <= a < b <= r.end_byte for r in returns)]
    if len(refs) != 2 or not refs[0] or refs[0] != refs[1]:
        return
    decl = decls[0]
    yield loop.start_byte, loop.start_byte, b"unsigned int " + key + b";\n" + b" " * loop.start_point[1]
    yield decl.start_byte, decl.end_byte, decl.text.removeprefix(b"const unsigned int ")
    yield last.start_byte, last.end_byte, b""
    test = loop.child_by_field_name("condition")
    yield test.start_byte, test.end_byte, b"(!(" + cond.text + b"))"
    for s in returns:
        yield s.start_byte, s.end_byte, b"goto so2src_result;"
    yield body.end_byte-1, body.end_byte-1, b"so2src_result:\n    " + returns[0].text + b"\n"


def edits(body, old, new, spans):
    if (len(old) == len(new) and all(x.code == y.code for x, y in zip(old, new))
            or any(n in body.text for n in (b"so2src_found", b"so2src_result", b"so2src_done", b"#"))
            or re.search(rb"\b(?:static|thread_local|__LINE__|__func__|__FUNCTION__|__PRETTY_FUNCTION__)\b", body.text)):
        return
    reverse = _first_element(old)
    if reverse is None:
        return
    variants = []
    if loop := _one(body, "while_statement"):
        variants.extend(_walk(loop, reverse, spans))
    elif loop := _one(body, "for_statement"):
        variants.extend(_infinite(loop))
    elif loop := _one(body, "do_statement"):
        variants.extend(_latch(body, loop, spans))
    if variants:
        yield from _widen_key(body, spans)
        yield from variants
