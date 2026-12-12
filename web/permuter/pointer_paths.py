"""Reconstruct inlined pointer walks using branch, store and EH evidence."""

import re

from iced_x86 import Mnemonic, OpKind, Register

from permuter.loop_paths import _indent, _one
from source_batches import descendants


def _cleanup(code):
    """Two landing pads pass the exception to the same non-returning callee."""
    if len(code) < 4:
        return False
    a, b, c, d = code[-4:]
    return (a.mnemonic == c.mnemonic == Mnemonic.MOV and b.mnemonic == d.mnemonic == Mnemonic.CALL
            and b.op0_kind == d.op0_kind == OpKind.NEAR_BRANCH64 and b.near_branch_target == d.near_branch_target
            and a.op0_register == c.op0_register == Register.RDI and a.op1_register == c.op1_register == Register.RAX)


def _indexed_tail(code, kind):
    # The optimizer can combine the stores at a loop latch by computing
    # the address in one arm and jumping to a single shared assignment.
    return any(a.mnemonic == kind and a.memory_base and a.memory_index and a.memory_index_scale == 8
               and a.op_kind(int(kind == Mnemonic.LEA)) == OpKind.MEMORY
               and b.mnemonic == Mnemonic.JMP and b.near_branch_target < b.ip
               for a, b in zip(code, code[1:]))


def _peeled(code):
    """Comparison against the first entry, with the walk in a later block."""
    return (any(a.mnemonic == Mnemonic.CMP and a.op1_kind == OpKind.MEMORY and b.is_jcc_near
                and b.mnemonic == Mnemonic.JNE and b.near_branch_target > b.ip and c.mnemonic == Mnemonic.MOV
                for a, b, c in zip(code, code[1:], code[2:]))
            and any(a.mnemonic == Mnemonic.CMP and b.mnemonic == Mnemonic.JNE and b.near_branch_target < b.ip
                    and c.mnemonic == Mnemonic.TEST for a, b, c in zip(code, code[1:], code[2:])))


def hints(old, new):
    if (_cleanup(old) and not _cleanup(new) and _indexed_tail(old, Mnemonic.MOV)
            and _indexed_tail(new, Mnemonic.LEA)):
        return "stores"
    if _peeled(old) and not _peeled(new):
        return "walk"


def _condition(stmt):
    node = stmt.child_by_field_name("condition")
    if node and len(node.named_children) == 1:
        return node.named_children[0]


def _block(stmt, field="consequence"):
    node = stmt.child_by_field_name(field)
    if field == "alternative" and node and len(node.named_children) == 1:
        node = node.named_children[0]
    if node and node.type == "compound_statement":
        return node


def _plain(start, end, spans):
    """No overloads, volatile reads, callbacks or mutation through a call."""
    return not any(start <= lo < hi <= end and (
        "volatile" in n.get("type", {}).get("qualType", "")
        or kind in {"CXXOperatorCallExpr", "CXXMemberCallExpr", "CallExpr", "LambdaExpr",
                    "CXXConstructExpr", "CXXNewExpr", "CXXDeleteExpr", "CXXThrowExpr"}
        or kind == "UnaryOperator" and n.get("opcode") in ("++", "--"))
        for (lo, hi, kind), n in spans.items())


def _replace(node, edits):
    raw = node.text
    for a, b, value in sorted(edits, reverse=True):
        raw = raw[:a-node.start_byte] + value + raw[b-node.start_byte:]
    return raw


def _inline(node, text):
    col = node.start_point[1]
    return (b"[&]() __attribute__((always_inline)) {\n" + b" " * (col+4)
            + text.replace(b"\n", b"\n    ") + b"\n" + b" " * col + b"}();")


def _distinct_stores(loop, spans):
    """Invert a built-in pointer test and keep two indexed stores independent.

    Reuse an already stored pointer only across an assignment to a separate
    freshly allocated array. The object containing the saved field predates
    that allocation. No other store or callback can intervene.
    """
    branch = _one(loop, "if_statement")
    if not branch or not _plain(loop.start_byte, loop.end_byte, spans):
        return
    cond, yes, no = _condition(branch), _block(branch), _block(branch, "alternative")
    if not cond or not yes or not no:
        return
    sub = re.fullmatch(rb"(\w+)\[(\w+)\]", cond.text)
    expr = spans.get((cond.start_byte, cond.end_byte, "ArraySubscriptExpr"))
    if not sub or not expr or not expr["type"]["qualType"].endswith("*"):
        return
    array = sub[1]
    prior = loop.parent.text[:loop.start_byte-loop.parent.start_byte]
    alloc = re.search(rb"auto\s*\*\*\s*" + array + rb"\s*=\s*static_cast<[\w: ]+\*\*>\(::operator new\(\w+\)\);", prior)
    if not alloc:
        return
    after = prior[alloc.end():]
    after = re.sub(rb"::memset\(" + array + rb",\s*0,\s*\w+\);", b"", after)
    if re.search(rb"\b" + array + rb"\b", after):
        return
    seq = no.named_children
    for save, slot, check in zip(seq, seq[1:], seq[2:]):
        field = re.fullmatch(rb"(\w+)\.(\w+)\s*=\s*(\w+);", save.text)
        if (not field or check.type != "if_statement" or check.child_by_field_name("alternative")
                or not _condition(check) or not re.fullmatch(re.escape(cond.text) + rb"\s*=\s*&" + field[1] + rb";", slot.text)):
            continue
        target = check.child_by_field_name("consequence")
        if not target or not re.fullmatch(array + rb"\[\w+\]\s*=\s*" + field[3] + rb";", target.text):
            continue
        if not re.fullmatch(field[3] + rb"->" + field[2], _condition(check).text):
            continue
        assign = spans.get((save.start_byte, save.end_byte-1, "BinaryOperator"), {})
        if not assign.get("type", {}).get("qualType", "").endswith("*"):
            continue
        changed = target.text[:-(len(field[3])+1)] + field[1] + b"." + field[2] + b";"
        cold = _replace(no, [(target.start_byte, target.end_byte, changed)])
        return branch.start_byte, branch.end_byte, b"if (!" + cond.text + b") " + cold + b" else " + yes.text


def _copy_store(block, spans):
    """A pointer copy with a following reload should keep byte-wise aliasing."""
    for s in descendants(block, "condition_clause"):
        if not re.fullmatch(rb"\(\w+->\w+\)", s.text):
            continue
        store = s.parent.prev_named_sibling
        before = store.prev_named_sibling if store else None
        if not before or store.type != "expression_statement":
            continue
        m = re.fullmatch(rb"(\w+\.\w+)\s*=\s*(\w+);", store.text)
        if (not m or not re.fullmatch(re.escape(s.text[1:-1]) + rb"\s*=\s*" + re.escape(m[1]) + rb";", before.text)
                or not _plain(before.start_byte, s.end_byte, spans)):
            continue
        op = spans.get((store.start_byte, store.end_byte-1, "BinaryOperator"), {})
        var = spans.get((store.end_byte-1-len(m[2]), store.end_byte-1, "DeclRefExpr"), {})
        if (op.get("opcode") != "=" or var.get("referencedDecl", {}).get("kind") != "VarDecl"
                or not op["type"]["qualType"].endswith("*") or not var["type"]["qualType"].endswith("*")
                or any(n.get("castKind") != "LValueToRValue" for n in op["inner"][1:] if n.get("castKind"))):
            continue
        yield store.start_byte, store.end_byte, b"__builtin_memcpy(&%s, &%s, sizeof(%s));" % (m[1], m[2], m[2])


def _stores(body, spans):
    outer = _one(body, "try_statement")
    region = _block(outer, "body") if outer else None
    nested = _one(region, "try_statement") if region else None
    block = _block(nested, "body") if nested else None
    if (not block or len(nested.named_children) != 2 or nested.parent.type != "compound_statement"
            or not re.search(rb"catch\s*\(\.\.\.\)\s*\{[^{}]*\bthrow\s*;\s*\}$", nested.text)
            or re.search(rb"\b(?:return|break|continue|goto|static|thread_local)\b", nested.text)):
        return
    loop = _one(block, "while_statement")
    swap = _distinct_stores(loop, spans) if loop else None
    if not swap:
        return
    # Only re-express a copy when the reload lives outside the inner try.
    copies = [op for op in _copy_store(region, spans) if op[0] > nested.end_byte]
    if len(copies) != 1:
        return
    inner = _replace(block, [swap])
    wrapper = b"[&]() __attribute__((always_inline)) " + inner + b"();"
    catch = _replace(nested, [(block.start_byte+1, block.end_byte-1,
                              b"\n" + b" " * (nested.start_point[1]+4) + wrapper.replace(b"\n", b"\n    ")
                              + b"\n" + b" " * nested.start_point[1])])
    yield nested.start_byte, nested.end_byte, _inline(nested, catch)
    yield copies[0]


def _distribute_load(block, previous, node, head, slot, spans):
    """Sink an invariant link read into two arms that use different pointer types."""
    if len(block.named_children) < 3:
        return
    load, branch, *rest = block.named_children
    decl = re.fullmatch(rb"[\w:]+\s*\*\s*(\w+)\s*=\s*(" + node + rb"->\w+);", load.text)
    test = _condition(branch)
    first = _block(branch)
    alt = branch.child_by_field_name("alternative")
    if not decl or not first or not test or not alt or len(alt.named_children) != 1:
        return
    link, value = decl.groups()
    other = alt.named_children[0]
    pred, second = _condition(other), _block(other)
    if (not pred or pred.text != link or not second or other.child_by_field_name("alternative")
            or not re.fullmatch(previous + rb"\s*==\s*" + head, test.text)
            or not _plain(load.start_byte, other.end_byte, spans)
            or any(re.search(rb"\b" + link + rb"\b", s.text) for s in rest)):
        return
    cast = re.search(rb"(reinterpret_cast<[\w:]+\s*\*>)\(" + link + rb"\)", second.text)
    if not cast or len(re.findall(rb"\b" + link + rb"\b", second.text)) != 1:
        return
    # Inline a previously saved slot value only up to its first possible
    # mutation. Reversing pointer equalities here has no evaluation effects.
    writes = [s for s in descendants(first, "expression_statement") if re.fullmatch(
        rb"\w+\[\w+\]\s*=\s*" + head + rb";", s.text)]
    if (len(writes) != 1 or re.search(rb"\b" + head + rb"\b", first.text[:writes[0].start_byte-first.start_byte])
            or any(not re.fullmatch(rb"\w+\s*=\s*\w+\s*!=\s*\w+;", s.text)
                   for s in descendants(first, "expression_statement") if s.start_byte < writes[0].start_byte)):
        return
    write = writes[0]
    changes = [
        (load.start_byte, branch.start_byte, b""),
        (test.start_byte, test.end_byte, slot + b" == " + previous),
        (first.start_byte+1, first.start_byte+1, b"\n" + b" " * (branch.start_point[1]+4) + load.text),
        (write.end_byte-1-len(head), write.end_byte-1, slot),
        (pred.start_byte, pred.end_byte, b"auto *" + link + b" = " + cast[1] + b"(" + value + b")"),
        (second.start_byte+cast.start(), second.start_byte+cast.end(), link),
    ]
    for cond in descendants(first, "condition_clause"):
        m = re.fullmatch(rb"\((\w+)\s*==\s*(&\w+(?:\.\w+)*)\)", cond.text)
        if m:
            changes.append((cond.start_byte, cond.end_byte, b"(" + m[2] + b" == " + m[1] + b")"))
    return _replace(block, changes)


def _walk(body, spans):
    """Separate a side-effect-free search for a predecessor from the update."""
    loop = _one(body, "while_statement")
    if not loop or loop.parent.type != "compound_statement":
        return
    region = loop.parent
    outer = region.parent
    if (outer.type != "if_statement" or outer.parent != body or outer.child_by_field_name("alternative")
            or len(region.named_children) != 3 or region.named_children[1] != loop):
        return
    pos = body.named_children.index(outer)
    if pos < 5:
        return
    table, divisor, index, alias, initial = body.named_children[pos-5:pos]
    var = re.fullmatch(rb"([\w:]+)\s*\*\s*(\w+)\s*=\s*(\w+);", initial.text)
    if not var:
        return
    typ, prev, head = var.groups()
    addr = re.fullmatch(typ + rb"\s*\*\s*const\s+" + head + rb"\s*=\s*((\w+)\[(\w+)\]);", alias.text)
    decl, _, found = region.named_children
    link = re.fullmatch(typ + rb"\s*\*\s*(\w+)\s*=\s*(" + prev + rb"->(\w+));", decl.text)
    success, block, test = _block(found), _block(loop, "body"), _condition(loop)
    if (not addr or not link or not success or not block or len(block.named_children) != 3 or not test
            or found.type != "if_statement" or found.child_by_field_name("alternative")
            or any(not _condition(g) or _condition(g).text != prev for g in (outer, found))
            or not _plain(table.start_byte, found.start_byte, spans)
            or re.search(rb"\b" + prev + rb"\b", body.text[outer.end_byte-body.start_byte:])
            or re.search(rb"\b(?:return|static|thread_local|break|continue|goto)\b", success.text)):
        return
    slot, array, sub = addr.groups()
    node, _, field = link.groups()
    if not re.fullmatch(typ + rb"\s*\*\*\s*" + array + rb"\s*=\s*[\w.]+;", table.text):
        return
    div = re.fullmatch(rb"const unsigned long\s+(\w+)\s*=\s*[\w.]+;", divisor.text)
    if not div:
        return
    idx = re.fullmatch(rb"const unsigned long\s+" + sub + rb"\s*=\s*(\w+)\s*%\s*" + div[1] + rb";", index.text)
    if not idx or b"so2src_hash" in body.text:
        return
    key = idx[1]
    ref = spans.get((index.start_byte+idx.start(1), index.start_byte+idx.end(1), "DeclRefExpr"), {})
    if ref.get("referencedDecl", {}).get("kind") != "ParmVarDecl" or ref["type"]["qualType"] != "unsigned int":
        return
    move, step, miss = block.named_children
    check, failure = _condition(miss), _block(miss)
    access = rb"reinterpret_cast<[\w:]+\s*\*>\(" + node + rb"\)->\w+"
    cmp = re.fullmatch(rb"(" + access + rb")\s*!=\s*" + key, test.text)
    if (not cmp or not re.fullmatch(prev + rb"\s*=\s*" + node + rb";", move.text)
            or not re.fullmatch(node + rb"\s*=\s*" + node + rb"->" + field + rb";", step.text)
            or not check or not failure or miss.child_by_field_name("alternative")
            or not re.fullmatch(rb"!" + node + rb"\s*\|\|\s*" + access + rb"\s*%\s*" + div[1]
                                + rb"\s*!=\s*" + sub, check.text)
            or not re.fullmatch(rb"\{\s*" + prev + rb"\s*=\s*nullptr;\s*break;\s*\}", failure.text)):
        return
    update = _distribute_load(success, prev, node, head, slot, spans)
    if not update:
        return
    pointer = typ + b" *"
    # The search lambda retains the old private variables. On a hit, the
    # predecessor still owns the same next pointer; nothing wrote through it.
    lines = [pointer + prev + b" = [&]() __attribute__((always_inline)) -> " + pointer + b" {",
             b"    " + initial.text, b"    if (!" + prev + b") return nullptr;", b"    " + decl.text,
             b"    while (" + key + b" != " + cmp[1] + b") {",
             b"        " + move.text, b"        " + step.text,
             b"        if (" + check.text + b") return nullptr;", b"    }", b"    return " + prev + b";", b"}();",
             b"if (" + prev + b") {", b"    " + decl.text,
             b"    [&](" + pointer + prev + b", " + pointer + node + b") __attribute__((always_inline)) {"]
    indent = initial.start_point[1]
    start = _indent(b"\n".join(lines), indent).lstrip()
    update = update[1:-1]
    end = b"}(" + prev + b", " + node + b");\n" + b" " * indent + b"}"
    yield table.start_byte, table.start_byte, b"const unsigned long so2src_hash = " + key + b";\n" + b" " * indent
    yield index.start_byte+idx.start(1), index.start_byte+idx.end(1), b"so2src_hash"
    yield initial.start_byte, outer.end_byte, start + update + end


def edits(body, hint, spans):
    if re.search(rb"#|\b(?:goto|__(?!attribute__)\w+__)\b", body.text):
        return
    if hint == "stores":
        yield from _stores(body, spans)
    elif hint == "walk":
        yield from _walk(body, spans)
