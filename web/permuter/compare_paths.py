"""Recover signed comparison joins and the order of trivial by-value copies."""

from collections import defaultdict
import re

from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, Mnemonic, Register

from source_batches import parse


def _joins(path):
    with path.open("rb") as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name(".symtab")
        found, raw = {}, {}
        for sym in table.iter_symbols() if table else ():
            idx = sym["st_shndx"]
            if (not isinstance(idx, int) or sym["st_info"]["type"] != "STT_FUNC"
                    or not 0 < sym["st_size"] <= 8192):
                continue
            sec = elf.get_section(idx)
            if not sec["sh_flags"] & 4:
                continue
            if idx not in raw:
                raw[idx] = sec.data()
            off = sym["st_value"] - sec["sh_addr"]
            code = list(Decoder(64, raw[idx][off:off + sym["st_size"]]))
            # A sign-extended comparison result is still tested at full width.
            wide = any(a.mnemonic == Mnemonic.CDQE and b.mnemonic == Mnemonic.TEST
                       and b.op0_register == b.op1_register == Register.RAX and c.is_jcc_short_or_near
                       for a, b, c in zip(code, code[1:], code[2:]))
            found[sym.name] = (wide, sym["st_size"]) if sym.name not in found else None
        return found


def targets(original, candidate):
    old, new = _joins(original), _joins(candidate)
    return {n for n, x in old.items() if x and x[0] and new.get(n) and not new[n][0] and new[n][1] < x[1]}


def _binary(n, op):
    token = n.child_by_field_name("operator") if n and n.type == "binary_expression" else None
    return token and token.text == op


def _exit(block):
    if not block or block.type != "compound_statement" or not block.named_children:
        return
    stmt = block.named_children[-1]
    if stmt.type != "if_statement" or stmt.child_by_field_name("alternative"):
        return
    end = stmt.child_by_field_name("consequence")
    cond = stmt.child_by_field_name("condition")
    if (end and end.type == "return_statement" and not end.named_children
            and cond and len(cond.named_children) == 1):
        return stmt, cond.named_children[0]


def _join(stmt, types, operators, raw):
    a, alt = stmt.child_by_field_name("consequence"), stmt.child_by_field_name("alternative")
    if not alt or len(alt.named_children) != 1:
        return
    b = alt.named_children[0]
    first, second = _exit(a), _exit(b)
    if not first or not second or len(a.named_children) != 1:
        return
    e1, short = first
    e2, both = second
    if (not _binary(both, b"&&") or (both.start_byte, both.end_byte) not in operators
            or any(n.type != "declaration" for n in b.named_children[:-1])):
        return
    guard = both.child_by_field_name("left")
    tail = both.child_by_field_name("right")
    values = []
    for cond in (short, tail):
        if (not _binary(cond, b"<") or cond.child_by_field_name("right").text != b"0"
                or (cond.start_byte, cond.end_byte) not in operators):
            return
        expr = cond.child_by_field_name("left")
        if types[expr.start_byte, expr.end_byte] != {"long"}:
            return
        values.append(expr.text)
    if b"so2src_order" in raw or b"#" in stmt.text:
        return
    return [
        (stmt.start_byte, stmt.start_byte, b"long so2src_order;\n    "),
        (e1.start_byte, e1.end_byte, b"so2src_order = " + values[0] + b";"),
        (e2.start_byte, e2.end_byte, b"so2src_order = (" + guard.text + b") ? (" + values[1] + b") : 0L;"),
        (stmt.end_byte, stmt.end_byte, b"\n    if (so2src_order < 0)\n        return;"),
    ]


def _copies(body, record, params):
    """Try materializing incoming arguments in copy order, before comparing their first fields."""
    decls = body.named_children[:2]
    writes = body.named_children[2:4]
    if len(writes) != 2 or not record:
        return
    field = record.encode()
    locals_ = {}
    for decl in decls:
        if decl.type != "declaration" or not re.fullmatch(rb"alignas\(\d+\)\s+\w+\s+\w+\s*;", decl.text):
            return
        locals_[decl.child_by_field_name("declarator").text] = decl.text[:-1]
    assigned = []
    for write in writes:
        m = re.fullmatch(rb"(\w+)\s*=\s*(\w+)\s*;", write.text)
        if not m or m[1] not in locals_ or m[2] not in params:
            return
        assigned.append(m.groups())
    (a, arg), (b, src) = assigned
    if [b, a] != list(locals_) or src == arg or any(b"&" + x + b"." + field not in body.text for x in (a, b)):
        return
    # Both operands are distinct trivial standard-layout objects. Copy the
    # suffix, including unspecified object representation, without interpreting it.
    dst_field, src_field = b + b"." + field, src + b"." + field
    lines = [
        locals_[a] + b" = " + arg + b";",
        locals_[b] + b";",
        dst_field + b" = " + src_field + b";",
        b"__builtin_memcpy(reinterpret_cast<unsigned char *>(&" + b + b") + sizeof(" + dst_field + b"),",
        b"                 reinterpret_cast<const unsigned char *>(&" + src + b") + sizeof(" + src_field + b"),",
        b"                 sizeof(" + b + b") - sizeof(" + dst_field + b"));",
    ]
    return decls[0].start_byte, writes[-1].end_byte, b"\n    ".join(lines)


def edits(raw, nodes, spans, wanted):
    if not wanted:
        return
    records, types, operators = {}, defaultdict(set), set()
    for n in nodes:
        if n.get("kind") != "CXXRecordDecl" or not n.get("completeDefinition") or not n.get("name"):
            continue
        name = n["name"]
        data = n.get("definitionData", {})
        fields = [f for f in n.get("inner", ()) if f.get("kind") == "FieldDecl"]
        ok = (name not in records and not n.get("bases") and n.get("tagUsed") == "struct"
              and data.get("isPOD") and data.get("isStandardLayout") and data.get("isTriviallyCopyable")
              and not any(f.get("isBitfield") or "volatile" in f["type"]["qualType"] for f in fields))
        records[name] = fields[0].get("name") if ok and len(fields) > 1 else None
    functions = {}
    for span, n in spans:
        kind = n.get("kind")
        if kind == "BinaryOperator":
            operators.add(span)
        if n.get("type", {}).get("qualType"):
            types[span].add(n["type"]["qualType"])
        name = n.get("mangledName")
        if kind in ("CXXConstructorDecl", "FunctionDecl", "CXXMethodDecl") and name and (
                name in wanted or kind == "CXXConstructorDecl" and name.replace("C1E", "C2E") in wanted):
            functions[span] = n
    for fn in parse(raw.decode(), "c++").named_children:
        decl = functions.get((fn.start_byte, fn.end_byte))
        if not decl or fn.type != "function_definition" or fn.has_error:
            continue
        body = fn.child_by_field_name("body")
        if not body or b"#" in body.text:
            continue
        choices = [edit for stmt in body.named_children if stmt.type == "if_statement"
                   and (edit := _join(stmt, types, operators, raw))]
        if len(choices) != 1:
            continue
        yield from choices[0]
        params = [p for p in decl.get("inner", ()) if p.get("kind") == "ParmVarDecl"]
        args = {p["name"].encode() for p in params if p.get("name")}
        kinds = {p["type"].get("desugaredQualType") for p in params}
        if len(params) == len(args) == 2 and len(kinds) == 1 and None not in kinds:
            kind = kinds.pop()
            local_types = [child["type"].get("desugaredQualType") for child in
                           next((b for b in decl["inner"] if b.get("kind") == "CompoundStmt"), {}).get("inner", ())[:2]
                           for child in child.get("inner", ()) if child.get("kind") == "VarDecl"]
            if local_types == [kind, kind]:
                if edit := _copies(body, records.get(kind.split("::")[-1]), args):
                    yield edit
