"""Try restoring lost local calls and out-of-line return paths in C++."""

from collections import Counter, defaultdict
import re
from typing import NamedTuple

from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, FlowControl

import clang_frontend
from source_batches import descendants, parse


class Pattern(NamedTuple):
    local: set
    jumps: list
    call_count: int
    calls_after_return: int


def _patterns(path):
    """Compare named callers only. Repeated conditional jumps can share an exit."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name(".symtab")
        if not table or elf["e_machine"] != "EM_X86_64":
            return {}
        sections = list(elf.iter_sections())
        functions = [s for s in table.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                     and s["st_size"] and isinstance(s["st_shndx"], int) and s.name]
        names = Counter(s.name for s in functions)
        addresses = Counter(s["st_value"] for s in functions)
        local = {s["st_value"]: s.name for s in functions if s["st_info"]["bind"] == "STB_LOCAL"
                 and addresses[s["st_value"]] == names[s.name] == 1}
        result, data = {}, {}
        for s in functions:
            idx, start, size = s["st_shndx"], s["st_value"], s["st_size"]
            if names[s.name] != 1 or idx >= len(sections) or not sections[idx]["sh_flags"] & 4:
                continue
            if idx not in data:
                data[idx] = sections[idx].data()
            off = start - sections[idx]["sh_addr"]
            if not 0 <= off < off + size <= len(data[idx]):
                continue
            calls, jumps = set(), defaultdict(list)
            count = after = 0
            returned = False
            for ins in Decoder(64, data[idx][off:off + size], ip=start):
                if ins.flow_control == FlowControl.RETURN:
                    returned = True
                if ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
                    count += 1
                    after += returned
                target = ins.near_branch_target
                if (ins.flow_control in (FlowControl.CALL, FlowControl.UNCONDITIONAL_BRANCH)
                        and target in local and target != start):
                    calls.add(local[target])
                if (ins.is_jcc_near or ins.is_jcc_short) and ins.next_ip < target < start + size:
                    jumps[target].append((ins.mnemonic, ins.is_jcc_near))
            result[s.name] = Pattern(calls, [tuple(g) for g in jumps.values() if len(g) >= 2], count, after)
    return result


def _cold_exit(fn):
    """Only hint a unique short-circuit guard that immediately returns a call."""
    matches = []
    for node in descendants(fn, "if_statement"):
        test = node.child_by_field_name("condition")
        branch = node.child_by_field_name("consequence")
        if (not test or test.has_error or not branch or branch.type != "return_statement"
                or node.child_by_field_name("alternative") or len(branch.named_children) != 1
                or branch.named_children[0].type != "call_expression"
                or len(test.named_children) != 1 or b"__builtin_expect" in test.text):
            continue
        op = test.named_children[0].child_by_field_name("operator")
        if op and op.text == b"||":
            matches.append(test)
    if len(matches) == 1:
        return matches[0]


def _guarded_tail(fn, logical_not):
    """Try splitting a shared continuation when compilation merged call sites.

    Only duplicate a standalone block, retain each arm's lexical scope and
    execute the continuation once. A jump out of an arm still skips the tail.
    """
    body = fn.child_by_field_name("body")
    branches = [n for n in body.named_children if n.type == "if_statement"]
    if len(branches) < 3 or b"#" in fn.text:
        return
    early, late = branches[0], branches[-1]
    for stmt in (early, late):
        branch = stmt.child_by_field_name("consequence")
        condition = stmt.child_by_field_name("condition")
        if (stmt.child_by_field_name("alternative") or not branch or branch.type != "return_statement"
                or not condition or len(condition.named_children) != 1 or b"__builtin_expect" in condition.text):
            return
    if early.child_by_field_name("consequence").named_children or not late.child_by_field_name("consequence").named_children:
        return
    splits = []
    for outer in branches[1:-1]:
        cond = outer.child_by_field_name("condition")
        block = outer.child_by_field_name("consequence")
        if (not cond or len(cond.named_children) != 1 or not block or block.type != "compound_statement"
                or cond.named_children[0].type != "unary_expression"
                or not cond.named_children[0].child_by_field_name("argument")
                or (cond.named_children[0].start_byte, cond.named_children[0].end_byte) not in logical_not):
            continue
        for stmt in block.named_children:
            tail = stmt.next_named_sibling
            if stmt.type != "if_statement" or not tail or tail.type != "compound_statement":
                continue
            yes, alt = stmt.child_by_field_name("consequence"), stmt.child_by_field_name("alternative")
            if (not alt or len(alt.named_children) != 1 or not yes or yes.type != "compound_statement"
                    or alt.named_children[0].type != "compound_statement"):
                continue
            test = stmt.child_by_field_name("condition")
            if (not test or len(test.named_children) != 1 or test.named_children[0].type in
                    ("declaration", "init_statement") or b";" in test.text):
                continue
            # Duplicating a static object, closure or label changes its identity.
            if (re.search(rb"\b(?:static|thread_local|goto|__\w+__)\b", tail.text)
                    or any(next(descendants(tail, t), None) for t in (
                        "lambda_expression", "labeled_statement", "class_specifier", "struct_specifier",
                        "string_literal", "raw_string_literal"))
                    or not next(descendants(tail, "call_expression"), None)):
                continue
            splits.append((cond, yes, alt.named_children[0], tail))
    if len(splits) != 1:
        return
    negated, yes, no, tail = splits[0]
    for stmt in (early, late):
        test = stmt.child_by_field_name("condition")
        if test.named_children[0].type == "declaration":
            return
    for stmt in (early, late):
        test = stmt.child_by_field_name("condition")
        yield test.start_byte, test.end_byte, b"(__builtin_expect(static_cast<bool>" + test.text + b", false))"
    unary = negated.named_children[0]
    field = unary.child_by_field_name("argument")
    yield negated.start_byte, negated.end_byte, b"(!__builtin_expect(static_cast<bool>(" + field.text + b"), false))"
    for arm in (yes, no):
        yield arm.start_byte, arm.end_byte, b"{\n" + arm.text + b"\n" + tail.text + b"\n}"
    yield tail.start_byte, tail.end_byte, b""


def _expression(stmt):
    test = stmt.child_by_field_name("condition")
    if (not test or len(test.named_children) != 1 or b"__builtin_expect" in test.text
            or b";" in test.text or test.named_children[0].type in ("declaration", "init_statement")):
        return
    return test.named_children[0]


def _expect(expr, likely=False):
    flag = b"true" if likely else b"false"
    return expr.start_byte, expr.end_byte, b"__builtin_expect(static_cast<bool>(" + expr.text + b"), " + flag + b")"


def _terminal_call(fn):
    """Move a shared final call into two paths, after each arm's destructors.

    The cold arm and the early success exit already distinguish these paths.
    An if-initializer or a declaration in the condition would extend a lifetime
    or introduce names at the call site. Never duplicate persistent state.
    """
    body = fn.child_by_field_name("body")
    if not body or len(body.named_children) < 2 or b"#" in body.text:
        return
    stmt, tail = body.named_children[-2:]
    if (stmt.type != "if_statement" or tail.type != "expression_statement"
            or len(tail.named_children) != 1 or tail.named_children[0].type != "call_expression"
            or re.search(rb"\b(?:static|thread_local|goto|__\w+__)\b", tail.text)
            or any(next(descendants(tail, k), None) for k in (
                "lambda_expression", "labeled_statement", "class_specifier", "struct_specifier",
                "compound_statement", "new_expression"))):
        return
    test = stmt.child_by_field_name("condition")
    yes, alt = stmt.child_by_field_name("consequence"), stmt.child_by_field_name("alternative")
    if (not test or len(test.named_children) != 1 or b";" in test.text
            or test.named_children[0].type not in ("binary_expression", "call_expression")
            or not yes or yes.type != "compound_statement" or not alt or len(alt.named_children) != 1
            or alt.named_children[0].type != "compound_statement"):
        return
    no = alt.named_children[0]
    exits = [n for n in no.named_children if n.type == "if_statement"
             and not n.child_by_field_name("alternative")
             and (branch := n.child_by_field_name("consequence")) and branch.type == "return_statement"
             and not branch.named_children]
    if (len(exits) != 1 or next(descendants(yes, "return_statement"), None)
            or not all(next(descendants(arm, "call_expression"), None) for arm in (yes, no))):
        return
    if expr := _expression(stmt):
        yield _expect(expr)
    for arm in (yes, no):
        code = arm.text
        if arm == no and (expr := _expression(exits[0])):
            a, b, hint = _expect(expr, True)
            code = code[:a-arm.start_byte] + hint + code[b-arm.start_byte:]
        yield arm.start_byte, arm.end_byte, b"{\n" + code + b"\n    " + tail.text + b"\n    }"
    yield tail.start_byte, tail.end_byte, b""


def _early_paths(fn, negations, conjunctions):
    """Hint short-circuit returns and paired guards if calls moved ahead of RET."""
    body = fn.child_by_field_name("body")
    if not body or b"#" in body.text:
        return
    statements = [s for s in body.named_children if s.type == "if_statement"]
    for stmt in statements:
        expr = _expression(stmt)
        branch = stmt.child_by_field_name("consequence")
        if not expr or not branch or stmt.child_by_field_name("alternative"):
            continue
        if branch.type == "compound_statement" and len(branch.named_children) == 1:
            branch = branch.named_children[0]
        if (branch.type == "return_statement" and (expr.start_byte, expr.end_byte) in conjunctions
                and (left := expr.child_by_field_name("left")) and (right := expr.child_by_field_name("right"))
                and (right.type == "call_expression" or next(descendants(right, "call_expression"), None))):
            yield _expect(left)
    # A repeated call in both alternatives may already be written as two
    # sites (e.g. an inline lambda). Retain both and change only the hints.
    if len(statements) < 4:
        return
    first, enter, outer, leave = statements[0], *statements[-3:]
    tests = [_expression(s) for s in (first, enter, outer, leave)]
    arms = [s.child_by_field_name("consequence") for s in (first, enter, outer, leave)]
    if (not all(tests) or not all(arms) or any(s.child_by_field_name("alternative")
                                              for s in (first, enter, outer, leave))
            or arms[0].type != "return_statement" or arms[0].named_children
            or arms[1].type != "expression_statement" or arms[2].type != "compound_statement"
            or arms[3].type != "return_statement" or not arms[3].named_children
            or tests[1].text != tests[3].text or tests[1].type not in ("field_expression", "identifier")
            or (tests[2].start_byte, tests[2].end_byte) not in negations
            or not (arg := tests[2].child_by_field_name("argument"))):
        return
    for stmt in arms[2].named_children:
        if stmt.type != "if_statement" or not (alt := stmt.child_by_field_name("alternative")):
            continue
        yes = stmt.child_by_field_name("consequence")
        if not yes:
            continue
        def calls(side):
            return {n.text for n in descendants(side, "call_expression")}
        if calls(yes) & calls(alt):
            for expr in (tests[0], tests[1], arg, tests[3]):
                yield _expect(expr)
            return


def _operators(roots, prefix, length):
    stack = list(roots)
    while stack:
        node = stack.pop()
        stack.extend(node.get("inner", ()))
        if node.get("kind") == "UnaryOperator" and node.get("opcode") == "!":
            yield "!", clang_frontend.extent(node, prefix, length)
        if node.get("kind") == "BinaryOperator" and node.get("opcode") == "&&":
            yield "&&", clang_frontend.extent(node, prefix, length)


def trials(original, folder, parts, project, profile):
    if profile["kind"] not in ("host", "blink") or not any(t["language"] == "c++" for t in project):
        return
    before, after = _patterns(original), _patterns(folder / "candidate.so")
    missing, cold, merged, shifted = set(), set(), set(), set()
    for name in before.keys() & after.keys():
        old, new = before[name], after[name]
        missing.update((old.local - new.local) & after.keys())
        if old.call_count > new.call_count and old.calls_after_return > new.calls_after_return:
            merged.add(name)
        if old.calls_after_return and not new.calls_after_return:
            shifted.add(name)
        for group in old.jumps:
            if all(near for _, near in group) and tuple((op, False) for op, _ in group) in new.jumps:
                cold.add(name)
    if not (missing or cold or merged or shifted):
        return
    edits = []
    for i, (part, tu) in enumerate(zip(parts, project, strict=True)):
        if tu["language"] != "c++":
            continue
        raw = part.encode()
        source = (folder / tu["source"]).read_bytes()
        if not source.endswith(raw):
            continue
        roots = clang_frontend.tree(folder, tu, profile)
        names = {end: n for n, _, end, _ in clang_frontend.definitions(roots, len(source) - len(raw), raw)}
        operators = defaultdict(set)
        if merged or shifted:
            for op, span in _operators(roots, len(source) - len(raw), len(raw)):
                if span:
                    operators[op].add(span)
        for node in parse(part, "c++").named_children:
            fn = node.child_by_field_name("body") if node.type == "linkage_specification" else node
            if not fn or fn.type != "function_definition" or fn.has_error:
                continue
            name = names.get(fn.end_byte)
            if name in missing and b"inline" not in fn.text.split(b"{", 1)[0]:
                edits.append((i, fn.start_byte, fn.start_byte, b"__attribute__((noinline)) ", "call"))
            split = list(_guarded_tail(fn, operators["!"])) if name in merged else []
            if not split and name in merged:
                split = list(_terminal_call(fn))
            if split:
                edits.extend((i, lo, hi, value, "split") for lo, hi, value in split)
            elif name in shifted and (hints := list(_early_paths(fn, operators["!"], operators["&&"]))):
                edits.extend((i, lo, hi, value, "guard") for lo, hi, value in hints)
            elif name in cold and (test := _cold_exit(fn)):
                value = b"(__builtin_expect(static_cast<bool>" + test.text + b", false))"
                edits.append((i, test.start_byte, test.end_byte, value, "exit"))
    kinds = {e[-1] for e in edits}
    labels = {"call": "恢复被内联的本地直接调用", "exit": "按条件跳转距离调整提前返回分支",
              "split": "按返回路径的调用差异分开共享语句块", "guard": "按返回后的调用对齐短路条件和成对守卫"}
    for selection in ([kinds] if len(kinds) > 1 else []) + [{k} for k in sorted(kinds)]:
        out = [part.encode() for part in parts]
        for i, lo, hi, value, kind in sorted(edits, reverse=True):
            if kind in selection:
                out[i] = out[i][:lo] + value + out[i][hi:]
        yield "、".join(labels[k] for k in sorted(selection)), [s.decode() for s in out]
