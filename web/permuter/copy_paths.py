"""Infer adjacent element copies and cleanup edges from two compiled bodies."""

import re

from elftools.elf.elffile import ELFFile
from iced_x86 import Mnemonic, OpKind, Register, RegisterExt

import clang_frontend
from init_evidence import Addresses, IMMEDIATES
from permuter.cxx_abi import nodes
from source_batches import descendants


def _paired(old, new):
    """An XMM half swap and two equivalent scalar moves at the same displacements."""
    for a, b, c in zip(old, old[1:], old[2:]):
        if not (a.mnemonic == c.mnemonic == Mnemonic.MOVDQU and b.mnemonic == Mnemonic.PSHUFD
                and a.op1_kind == c.op0_kind == OpKind.MEMORY and b.immediate8 == 0x4e
                and a.op0_register == b.op0_register == b.op1_register == c.op1_register
                and a.memory_base == c.memory_base != Register.NONE and not a.is_ip_rel_memory_operand
                and a.memory_index == c.memory_index == Register.NONE):
            continue
        src, dest = a.memory_displacement, c.memory_displacement
        if abs(src - dest) < 16:
            continue
        # Track straight-line scalar copies through plain registers. Other
        # independent stores can interleave, but no source or result may be
        # overwritten before both halves are accounted for.
        loads, stores, base = {}, {}, None
        for n in new:
            if (n.mnemonic != Mnemonic.MOV or n.memory_index != Register.NONE
                    or n.memory_base == Register.NONE or n.is_ip_rel_memory_operand
                    or {n.op0_kind, n.op1_kind} != {OpKind.MEMORY, OpKind.REGISTER}):
                loads, stores, base = {}, {}, None
                continue
            if n.memory_base != base:
                loads, stores, base = {}, {}, n.memory_base
            read = n.op1_kind == OpKind.MEMORY
            reg = n.op0_register if read else n.op1_register
            off = n.memory_displacement
            if RegisterExt.size(reg) != 8 or (read and reg == base):
                loads.clear()
                stores.clear()
            elif read:
                loads[reg] = off
            elif src - 8 < off < src + 16:
                loads.clear()
                stores.clear()
            elif off in (dest, dest + 8):
                stores[off] = loads.get(reg)
                if stores.get(dest) == src + 8 and stores.get(dest + 8) == src:
                    return True
            elif dest - 8 < off < dest + 16:
                stores.clear()
    return False


def _tail(code):
    """Return an imported call followed by an optional stack adjustment and cleanup."""
    for i, ins in enumerate(code):
        if ins.mnemonic != Mnemonic.CALL or not ins.is_ip_rel_memory_operand or len(code) - i < 4:
            continue
        n = code[i+1]
        adjust = (n.mnemonic == Mnemonic.SUB and n.op0_register == Register.RSP
                  and n.op1_kind in IMMEDIATES and n.immediate(1) == 8)
        tail = code[i+1+adjust:]
        if 3 <= len(tail) <= 12 and tail[0].mnemonic == Mnemonic.MOV and tail[0].op1_register == Register.RAX \
                and any(x.mnemonic == Mnemonic.CALL for x in tail):
            yield ins.ip_rel_memory_address, adjust, tuple(x.code for x in tail)


def cleanup_targets(original, candidate, old, new):
    """Match the same imported symbol and cleanup sequence, ignoring relocated addresses."""
    def targets(path, sites):
        with path.open("rb") as f:
            elf = ELFFile(f)
            addrs = Addresses(elf)
            table = elf.get_section_by_name(".symtab")
            result = {}
            for sym in table.iter_symbols():
                if sym.name not in sites or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                off, seq = sites[sym.name]
                addr = (sym["st_value"] + off) % (1 << 64)
                if target := addrs.describe(addr).get("got"):
                    result[sym.name] = (target, seq)
            return result
    sites = {}
    for name in old.keys() & new.keys():
        extra = [(off, seq) for off, gap, seq in _tail(new[name]) if gap]
        if len(extra) == 1:
            sites[name] = extra[0]
    if not sites:
        return {}
    after = targets(candidate, sites)
    prior = {n: (off, seq) for n in after for off, gap, seq in _tail(old[n]) if not gap and seq == after[n][1]}
    before = targets(original, prior)
    return {n: target for n, (target, seq) in before.items() if after[n] == (target, seq)}


def local_exit(target, roots, raw, tree, prefix):
    """Spell an imported noreturn contract at every direct call site.

    A declaration can affect exception lowering even if execution never
    resumes after a normal return. Preserve the exceptional exit and reject
    overloaded, indirect, macro-expanded or address-taken uses.
    """
    defs = [n for n in nodes(roots) if n.get("kind") == "FunctionDecl" and n.get("mangledName") == target]
    if len(defs) != 1:
        return
    decl = defs[0]
    span = clang_frontend.extent(decl, prefix, len(raw))
    if (not span or raw[span[1]:span[1]+1] != b";" or decl.get("previousDecl")
            or not decl.get("type", {}).get("qualType", "").endswith(" __attribute__((noreturn))")):
        return
    name = decl["name"].encode()
    a, b = span
    match = re.fullmatch(rb"(__attribute__\(\(noreturn\)\)\s+)void\s+" + re.escape(name) + rb"\([^;{}]*\)", raw[a:b])
    if not match:
        return
    refs = [n for n in nodes(roots) if n.get("referencedDecl", {}).get("id") == decl["id"]]
    spans = {clang_frontend.extent(n, prefix, len(raw)) for n in refs}
    if not refs or None in spans or len(spans) != len(refs):
        return
    edits = [(a, a + match.end(1), b"")]
    for stmt in descendants(tree, "expression_statement"):
        if stmt.parent.type != "compound_statement" or stmt.has_error or len(stmt.named_children) != 1:
            continue
        expr = stmt.named_children[0]
        callee = expr.child_by_field_name("function")
        if (expr.type != "call_expression" or not callee or (callee.start_byte, callee.end_byte) not in spans
                or not re.fullmatch(rb"(?:::)?(?:\w+::)*" + re.escape(name), callee.text)):
            continue
        spans.remove((callee.start_byte, callee.end_byte))
        if not stmt.next_named_sibling or stmt.next_named_sibling.text != b"__builtin_unreachable();":
            edits.append((stmt.end_byte, stmt.end_byte, b"\n" + b" " * stmt.start_point[1] + b"__builtin_unreachable();"))
    if not spans:
        yield from edits


def exchange(body, by_span, roots):
    """Copy a reversed pair of pointers between distinct fixed arrays of one record."""
    if len(body.named_children) < 2 or b"so2src_pair" in body.text:
        return
    x, y = body.named_children[-2:]
    match = re.compile(rb"(\w+)->(\w+)\[(\d+)\]\s*=\s*\1->(\w+)\[(\d+)\];")
    first, last = match.fullmatch(x.text), match.fullmatch(y.text)
    if not first or not last:
        return
    owner, dst, i, src, j = first.groups()
    if (len(i) > 8 or len(j) > 8 or i != str(int(i)).encode() or j != str(int(j)).encode()
            or last.groups() != (owner, dst, str(int(i)+1).encode(), src, str(int(j)-1).encode()) or dst == src):
        return
    fields, types, params = {}, set(), set()
    for stmt in (x, y):
        op = by_span.get((stmt.start_byte, stmt.end_byte-1, "BinaryOperator"), {})
        if op.get("opcode") != "=":
            return
        items = list(nodes([op]))
        members = [n for n in items if n.get("kind") == "MemberExpr"]
        refs = [n.get("referencedDecl", {}) for n in items if n.get("kind") == "DeclRefExpr"]
        if (len(members) != 2 or len(refs) != 2 or any(n.get("kind") != "ParmVarDecl" for n in refs)
                or any(n.get("kind") not in {"BinaryOperator", "ImplicitCastExpr", "IntegerLiteral",
                                             "ArraySubscriptExpr", "MemberExpr", "DeclRefExpr"} for n in items)):
            return
        params.update(r["id"] for r in refs)
        for n in members:
            member = n["name"].encode()
            m = re.fullmatch(r"([^[]+\*)\[(\d+)\]", n["type"]["qualType"])
            if (not m or "volatile" in m[1] or member not in (dst, src) or not n.get("isArrow")
                    or int(m[2]) <= (int(j) if member == src else int(i)+1)):
                return
            fields[member] = n["referencedMemberDecl"]
            types.add(m[1])
    if len(types) != 1 or len(params) != 1 or len(fields) != 2:
        return
    if not any(n.get("kind") == "CXXRecordDecl" and n.get("tagUsed") != "union"
               and set(fields.values()) <= {d["id"] for d in n.get("inner", ()) if d.get("kind") == "FieldDecl"}
               for n in nodes(roots)):
        return
    a = owner + b"->" + src + b"[" + last[5] + b"]"
    b = owner + b"->" + dst + b"[" + i + b"]"
    lines = [b"using so2src_pair_t = unsigned long __attribute__((vector_size(16)));",
             b"static_assert(sizeof(" + a + b") * 2 == sizeof(so2src_pair_t), \"pair width\");",
             b"so2src_pair_t so2src_pair;",
             b"__builtin_memcpy(&so2src_pair, &" + a + b", sizeof(so2src_pair));",
             b"const auto so2src_swapped = __builtin_shufflevector(so2src_pair, so2src_pair, 1, 0);",
             b"__builtin_memcpy(&" + b + b", &so2src_swapped, sizeof(so2src_swapped));"]
    yield x.start_byte, y.end_byte, (b"\n" + b" " * x.start_point[1]).join(lines)
