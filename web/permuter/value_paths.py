"""Small C++ data-flow trials gated by instruction differences in the same function."""

from collections import Counter
import re

from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, Mnemonic, OpKind, RegisterExt

import clang_frontend
from init_evidence import IMMEDIATES
from permuter import copy_paths, loop_paths, pointer_paths
from permuter.cxx_abi import nodes
from source_batches import parse


def functions(path):
    """Named executable ranges with an unambiguous size and owner."""
    with path.open("rb") as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name(".symtab")
        if not table or elf["e_machine"] != "EM_X86_64":
            return {}
        syms = [s for s in table.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                and s.name and isinstance(s["st_shndx"], int)]
        counts = Counter(s.name for s in syms)
        sections = list(elf.iter_sections())
        data, result = {}, {}
        for sym in syms:
            idx, size = sym["st_shndx"], sym["st_size"]
            if not 0 < size <= 8192 or counts[sym.name] != 1 or idx >= len(sections):
                continue
            sec = sections[idx]
            start = sym["st_value"] - sec["sh_addr"]
            if not sec["sh_flags"] & 4 or not 0 <= start <= sec["sh_size"] - size:
                continue
            if idx not in data:
                data[idx] = sec.data()
            code = list(Decoder(64, data[idx][start:start + size]))
            if not any(ins.is_invalid for ins in code):
                result[sym.name] = code
        return result


def _threshold(before, after):
    # Equivalent unsigned conditions can select different CMP/Jcc encodings
    # depending on which arm terminates the function.
    if len(before) != len(after):
        return
    for a, b, c, d in zip(before, before[1:], after, after[1:]):
        if (a.mnemonic == c.mnemonic == Mnemonic.CMP and b.mnemonic == Mnemonic.JAE and d.mnemonic == Mnemonic.JA
                and a.op0_kind == c.op0_kind == OpKind.REGISTER and a.op0_register == c.op0_register
                and a.op1_kind in IMMEDIATES and c.op1_kind in IMMEDIATES
                and 0 < a.immediate(1) == c.immediate(1) + 1 and b.near_branch_target == d.near_branch_target):
            return a.immediate(1)


def _shift_copies(code):
    return {a.immediate(1) for a, b in zip(code, code[1:])
            if a.mnemonic == Mnemonic.SHR and a.op0_kind == OpKind.REGISTER and a.op1_kind in IMMEDIATES
            and RegisterExt.size(a.op0_register) == 8 and b.mnemonic == Mnemonic.MOV
            and b.op0_kind == b.op1_kind == OpKind.REGISTER and RegisterExt.size(b.op1_register) == 4
            and a.op0_register == RegisterExt.full_register(b.op1_register)}


def _early_product(a, b):
    # Two adjacent pairs, multiplication and load through a GOT entry.
    if len(a) != len(b):
        return False
    def order(x, y, load, read):
        return (x.mnemonic == load.mnemonic == read.mnemonic == Mnemonic.MOV and y.mnemonic == Mnemonic.IMUL
                and x.op1_kind == y.op1_kind == OpKind.REGISTER and load.is_ip_rel_memory_operand
                and read.op1_kind == OpKind.MEMORY and read.memory_base == load.op0_register)
    return any(order(*a[i:i+4]) and order(*b[i+2:i+4], *b[i:i+2]) for i in range(len(a) - 3))


def _reverse_guard(body, threshold, by_span, raw, exits):
    statements = body.named_children
    if (len(statements) < 2 or statements[0].type != "if_statement" or statements[0].child_by_field_name("alternative")
            or re.search(rb"(?:#|\b(?:goto|__LINE__)\b)", body.text)):
        return
    stmt = statements[0]
    test = stmt.child_by_field_name("condition")
    yes = stmt.child_by_field_name("consequence")
    if (not test or len(test.named_children) != 1 or not yes or yes.type != "compound_statement"
            or not yes.named_children or yes.named_children[-1].text != b"return;"):
        return
    expr = test.named_children[0]
    operator = by_span.get((expr.start_byte, expr.end_byte, "BinaryOperator"), {})
    args = operator.get("inner", [])
    if (operator.get("opcode") != "<" or len(args) != 2 or args[1].get("kind") != "IntegerLiteral"
            or args[1].get("value") != str(threshold) or not args[1]["type"]["qualType"].startswith("unsigned ")):
        return
    end = body.end_byte-1
    remaining = raw[stmt.end_byte:end]
    # The failure arm can contain a newly localized noreturn call. Apply
    # those insertions before reindenting it and moving the success arm.
    included = [(a, b, s) for a, b, s in exits if stmt.end_byte < a == b <= end]
    for a, _, text in sorted(included, reverse=True):
        off = a - stmt.end_byte
        remaining = remaining[:off] + text + remaining[off:]
    remaining = remaining.strip()
    if remaining:
        for insertion in included:
            exits.remove(insertion)
        other = b"\n".join(b"    " + line if line else line for line in (b"    " + remaining).splitlines())
        yield stmt.start_byte, body.end_byte-1, b"if (!" + test.text + b") {\n" + other + b"\n    } else " + yes.text + b"\n"


def _widen(body, shifts, by_span, raw):
    # Keep the explicit narrowing. Materialize a widening already present in
    # Clang's implicit conversions before the next call that uses the index.
    if b"so2src_wide" in raw:
        return
    for decl in body.named_children:
        if decl.type != "declaration" or not re.fullmatch(rb"const\s+auto\s+\w+\s*=\s*static_cast\s*"
                                                            rb"<unsigned int>\s*\([^;]*\)\s*;", decl.text):
            continue
        var = by_span.get((decl.start_byte, decl.end_byte-1, "VarDecl"))
        if not var or var["type"]["qualType"] != "const unsigned int":
            continue
        exprs = [n for n in nodes([var]) if n.get("kind") == "BinaryOperator" and n.get("opcode") == ">>"]
        if len(exprs) != 1 or exprs[0]["inner"][1].get("value") not in {str(x) for x in shifts}:
            continue
        name = var["name"].encode()
        uses = [(a, b) for (a, b, kind), n in by_span.items() if kind == "ImplicitCastExpr"
                and decl.end_byte < a < b < body.end_byte and raw[a:b] == name
                and n.get("castKind") == "IntegralCast" and n["type"]["qualType"] == "unsigned long"
                and any(t.get("referencedDecl", {}).get("id") == var["id"] for t in nodes([n]))]
        if len(uses) == 1:
            yield decl.end_byte, decl.end_byte, b"\n    const unsigned long so2src_wide = " + name + b";"
            yield *uses[0], b"so2src_wide"
            return


def _product(body, by_span, raw):
    # Only pure parameter arithmetic. Neither a load nor a call may cross the
    # preceding declaration. In particular, never move a volatile operation.
    if b"so2src_product" in raw:
        return
    stmts = body.named_children
    for prev, current in zip(stmts, stmts[1:]):
        if (prev.type != "declaration" or current.type != "declaration"
                or not re.fullmatch(rb"const\s+unsigned long\s+\w+\s*=\s*[\w:]+\s*;", prev.text)):
            continue
        products = [(a, b, n) for (a, b, k), n in by_span.items() if current.start_byte <= a < b <= current.end_byte
                    and k == "BinaryOperator" and n.get("opcode") == "*" and n["type"]["qualType"] == "unsigned long"]
        if len(products) != 1:
            continue
        a, b, mul = products[0]
        items = list(nodes([mul]))
        refs = [x["referencedDecl"] for x in items if x.get("kind") == "DeclRefExpr"]
        if (len(refs) != 2 or any(r.get("kind") != "ParmVarDecl" or r["type"]["qualType"]
                                  not in ("unsigned long", "unsigned int") for r in refs)
                or any(x["kind"] not in ("ImplicitCastExpr", "CXXStaticCastExpr", "DeclRefExpr", "BinaryOperator")
                       for x in items) or sum(x["kind"] == "BinaryOperator" for x in items) != 1):
            continue
        yield prev.start_byte, prev.start_byte, b"const unsigned long so2src_product = " + raw[a:b] + b";\n    "
        yield a, b, b"so2src_product"
        return


def trial(original, folder, project, parts, profile):
    if profile["kind"] not in ("host", "blink") or not any(t["language"] == "c++" for t in project):
        return
    old, new = functions(original), functions(folder / "candidate.so")
    cleanup = copy_paths.cleanup_targets(original, folder / "candidate.so", old, new)
    hints = {}
    for name in old.keys() & new.keys():
        a, b = old[name], new[name]
        edits = (_threshold(a, b), _shift_copies(a) - _shift_copies(b), _early_product(a, b),
                 copy_paths._paired(a, b), pointer_paths.hints(a, b))
        if any(edits) or name in cleanup or loop_paths._first_element(a) is not None:
            hints[name] = edits
    if not hints:
        return
    result = list(parts)
    for i, (tu, part) in enumerate(zip(project, parts, strict=True)):
        if tu["language"] != "c++":
            continue
        raw = part.encode()
        source = (folder / tu["source"]).read_bytes()
        if not source.endswith(raw):
            continue
        roots = clang_frontend.tree(folder, tu, profile)
        prefix = len(source) - len(raw)
        names = {b: n for n, _, b, _ in clang_frontend.definitions(roots, prefix, raw)}
        by_span = {(*span, n["kind"]): n for n in reversed(list(nodes(roots))) if n.get("kind")
                   and (span := clang_frontend.extent(n, prefix, len(raw)))}
        edits = []
        tree = parse(part, "c++")
        for target in sorted({cleanup[n] for n in names.values() if n in cleanup}):
            edits.extend(copy_paths.local_exit(target, roots, raw, tree, prefix))
        for fn in tree.named_children:
            name = names.get(fn.end_byte)
            if fn.type != "function_definition" or fn.has_error or name not in hints:
                continue
            body = fn.child_by_field_name("body")
            if not body or b"#" in body.text:
                continue
            limit, shifts, product, pair, pointer = hints[name]
            if pair:
                edits.extend(copy_paths.exchange(body, by_span, roots))
                continue
            if pointer and (paths := list(pointer_paths.edits(body, pointer, by_span))):
                edits.extend(paths)
                continue
            if limit and (reverse := list(_reverse_guard(body, limit, by_span, raw, edits))):
                edits.extend(reverse)
                continue
            if shifts:
                edits.extend(_widen(body, shifts, by_span, raw))
            if product:
                edits.extend(_product(body, by_span, raw))
            if not (shifts or product):
                edits.extend(loop_paths.edits(body, old[name], new[name], by_span))
        # A cleanup edge can be nested in another trial. Never apply an
        # insertion using stale offsets inside a larger replacement.
        edits.sort()
        if any(b > c for (_, b, _), (c, _, _) in zip(edits, edits[1:])):
            continue
        for a, b, text in reversed(edits):
            raw = raw[:a] + text + raw[b:]
        result[i] = raw.decode()
    if result != parts:
        return result
