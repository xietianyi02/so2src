"""Recover C++ dynamic initialization when a draft folded or kept an extra store."""

from collections import Counter, deque
from pathlib import Path

from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, FlowControl, Mnemonic, OpKind, RegisterExt
from init_evidence import IMMEDIATES, collect
from permuter.ast_edits import canonical, children, direct_callee, only, span, unwrap
from permuter.ast_edits import nodes as ast_nodes
from permuter.scalars import INTEGERS
from source_batches import parse
from source_safety import walk


def _selection(window):
    """Match two masked values selected by a CMOV immediately before a global store."""
    if len(window) != 7 or window[-2].mnemonic not in (Mnemonic.CMOVE, Mnemonic.CMOVNE):
        return
    a, b, c, d, test, select, store = window
    if (
        [x.mnemonic for x in (a, b, c, d)] != [Mnemonic.AND, Mnemonic.OR] * 2
        or any(x.op0_kind != OpKind.REGISTER or x.op1_kind not in IMMEDIATES for x in (a, b, c, d))
        or test.mnemonic != Mnemonic.TEST
        or test.op0_kind != OpKind.REGISTER
        or test.op0_register != test.op1_register
        or select.op1_kind != OpKind.REGISTER
        or store.mnemonic != Mnemonic.MOV
        or not store.is_ip_rel_memory_operand
        or store.op1_register != select.op0_register
    ):
        return
    if any(
        RegisterExt.full_register(reg) != RegisterExt.full_register(expected)
        for reg, expected in [
            (a.op0_register, select.op1_register),
            (b.op0_register, select.op1_register),
            (c.op0_register, select.op0_register),
            (d.op0_register, select.op0_register),
        ]
    ):
        return
    return select.mnemonic, (a.immediate(1), b.immediate(1)), (c.immediate(1), d.immediate(1))


def _reversed(left, right):
    return left[0] != right[0] and left[1] != left[2] and left[1:] == right[2:0:-1]


def _image(path):
    """Index only unambiguous, local scalars and the actual ends of initializers."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name(".symtab")
        if not table:
            return {}, {}, set()
        names = Counter(s.name for s in table.iter_symbols() if s["st_shndx"] != "SHN_UNDEF")
        if not any(name.startswith("_GLOBAL__sub_I_") for name in names):
            return {}, {}, names.keys()
        sections = list(elf.iter_sections())
        contents = {}

        def read(idx, offset, size):
            if idx not in contents:
                contents[idx] = sections[idx].data()
            return contents[idx][offset : offset + size]

        objects, units, ends, stores, selects = {}, [], {}, set(), {}
        for sym in table.iter_symbols():
            idx, size = sym["st_shndx"], sym["st_size"]
            if not isinstance(idx, int) or idx >= len(sections) or not size or names[sym.name] != 1:
                continue
            info = sym["st_info"]
            addr = sym["st_value"]
            sec = sections[idx]
            off = addr - sec["sh_addr"]
            if off < 0 or off + size > sec["sh_size"]:
                continue
            if info["type"] == "STT_OBJECT" and info["bind"] == "STB_LOCAL" and size in (1, 2, 4, 8):
                if sec.name == ".bss":
                    objects[sym.name] = (size, None)
                elif sec.name == ".rodata":
                    objects[sym.name] = (size, int.from_bytes(read(idx, off, size), "little"))
            elif info["type"] == "STT_FUNC" and sym.name.startswith("_GLOBAL__sub_I_"):
                units.append({"name": sym.name, "address": addr, "size": size})
                window = deque(maxlen=7)
                for ins in Decoder(64, read(idx, off, size), ip=addr):
                    window.append(ins)
                    if choice := _selection(window):
                        selects[ins.ip] = choice
                    if (
                        ins.mnemonic == Mnemonic.MOV
                        and ins.is_ip_rel_memory_operand
                        and ins.op1_kind in IMMEDIATES
                    ):
                        stores.add(ins.ip)
                    if ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
                        ends[ins.ip] = ins.next_ip
    functions = {}
    ledger = collect(path, units)["initializers"] if units else {}
    for u in units:
        events = ledger[hex(u["address"])]["events"]
        writes, choices = {}, {}
        for event in events:
            dst = event.get("write")
            if not dst or dst.get("section") != ".bss" or not dst.get("symbol"):
                continue
            name = dst["symbol"]
            width = event["width"]
            if (
                name not in writes
                and not dst["displacement"]
                and event["pc"] in selects
                and objects.get(name) == (width, None)
            ):
                choices[name] = selects[event["pc"]]
            else:
                choices.pop(name, None)
            if (
                name not in writes
                and not dst["displacement"]
                and event["pc"] in stores
                and objects.get(name) == (width, None)
            ):
                writes[name] = (width, event["value"])
            else:
                writes[name] = None
        calls = []
        end = u["address"] + u["size"]
        for event in reversed(events):
            if ends.get(event["pc"]) != end or len(calls) == 2:
                break
            target = event.get("call")
            if not isinstance(target, dict) or not (target.get("got") or target.get("plt")):
                break
            # Do not infer a no-return call when the two invocations have
            # different immediate arguments or reference different literals.
            args = tuple(
                v if isinstance(v, int) else v.get("string") if isinstance(v, dict) else None
                for v in event["args"]
            )
            calls.append((target.get("got") or target.get("plt"), args))
            end = event["pc"]
        functions[u["name"]] = u["address"], writes, calls, choices
    return functions, objects, names.keys()


def _variables(folder, tu, body, profile, *, records=None):
    from layout_align import clang_tree

    source = folder / tu["source"]
    if not source.is_file():
        return {}
    raw = source.read_bytes()
    if not raw.endswith(body):
        return {}
    shift = len(raw) - len(body)
    nodes = clang_tree(folder, tu, profile)
    variables, aggregates, callees = {}, {}, {}
    while nodes:
        node = nodes.pop()
        nodes.extend(node.get("inner", ()))
        if node.get("kind") == "FunctionDecl" and node.get("mangledName"):
            callees[node["id"]] = node["mangledName"]
        if node.get("kind") == "CXXRecordDecl" and node.get("completeDefinition") and node.get("name"):
            traits = node.get("definitionData", {})
            # The source might contain several different records with this
            # spelling. Do not substitute a type from a different scope.
            name = node["name"]
            if records is not None:
                records[name] = None if name in records else node
            aggregates[name] = name not in aggregates and all(
                traits.get(key) for key in ("isAggregate", "isTrivial", "isTriviallyCopyable")
            )
        if node.get("kind") != "VarDecl" or node.get("storageClass") != "static":
            continue
        loc = node.get("loc", {})
        if "includedFrom" in loc or "offset" not in loc or "mangledName" not in node or "tokLen" not in loc:
            continue
        pos = loc["offset"] - shift
        if 0 <= pos < len(body) and body[pos : pos + loc["tokLen"]] == node["name"].encode():
            variables[pos] = dict(node, sourceShift=shift)
    for var in variables.values():
        full_type = canonical(var).removeprefix("const ")
        var["callees"] = callees
        short = full_type.rsplit("::", 1)[-1]
        if aggregates.get(short) and any(n.get("kind") == "InitListExpr" for n in var.get("inner", ())):
            var["aggregateName"] = short
    return variables


def _conditional_edit(body, var):
    """Reverse the arms only for a single built-in conditional with exact spans."""
    nodes, found = [var], {}
    while nodes:
        node = nodes.pop()
        nodes.extend(node.get("inner", ()))
        if node.get("kind") == "ConditionalOperator":
            found[node["id"]] = node
    if len(found) != 1:
        return
    condition, yes, no = next(iter(found.values()))["inner"]
    ref = next(iter(condition.get("inner", ())), {}).get("referencedDecl", {})
    if (
        condition.get("castKind") != "LValueToRValue"
        or ref.get("kind") != "VarDecl"
        or ref["type"].get("desugaredQualType", ref["type"]["qualType"]).removeprefix("const ") != "bool"
        or any(n["kind"] != "ParenExpr" and not (
            n["kind"] == "BinaryOperator" and n.get("opcode") == "|"
        ) for n in (yes, no))
    ):
        return
    spans = []
    for node in (condition, yes, no):
        first, last = node["range"]["begin"], node["range"]["end"]
        first, last = first.get("spellingLoc", first), last.get("spellingLoc", last)
        if "includedFrom" in first or "includedFrom" in last or "offset" not in first or "offset" not in last:
            return
        lo = first["offset"] - var["sourceShift"]
        hi = last["offset"] + last["tokLen"] - var["sourceShift"]
        if not 0 <= lo < hi <= len(body):
            return
        spans.append((lo, hi))
    (a, b), (c, d), (e, f) = spans
    if not (
        b < c
        and d < e
        and body[a:b] == ref["name"].encode()
        and body[b:c].strip() == b"?"
        and body[d:e].strip() == b":"
    ):
        return
    return a, f, b"!" + body[a:b] + b" ? " + body[e:f] + b" : " + body[c:d]


def _edits(tree, variables, dynamic, discarded, noreturn, raw):
    aborts = []
    for decl in walk(tree):
        if decl.type != "init_declarator" or decl.parent.type != "declaration":
            continue
        ident, value = decl.child_by_field_name("declarator"), decl.child_by_field_name("value")
        if not ident or not value or ident.start_byte not in variables:
            continue
        var = variables[ident.start_byte]
        name, kind = var["mangledName"], canonical(var).removeprefix("const ")
        if (
            name in dynamic
            and not var.get("constexpr")
            and value.type == "initializer_list"
            and value.prev_sibling
            and value.prev_sibling.type == "="
            and var.get("aggregateName")
        ):
            typ = decl.parent.child_by_field_name("type")
            if typ and typ.type == "type_identifier" and typ.text.decode() == var["aggregateName"]:
                yield value.start_byte, value.end_byte, b"[] { return " + typ.text + value.text + b"; }()"
        if (
            name in dynamic
            and kind in INTEGERS - {"bool", "_Bool", "char"}
            and not var.get("constexpr")
            and value.type not in ("initializer_list", "call_expression")
        ):
            # In C++14 the lambda is non-constexpr. Keep the draft's expression
            # and let the compiler emit the store in declaration order.
            yield value.start_byte, value.end_byte, b"[] { return " + value.text + b"; }()"
        if value.type != "call_expression":
            continue
        fn = value.child_by_field_name("function")
        if not fn or fn.type != "lambda_expression":
            continue
        body = fn.child_by_field_name("body")
        if not body:
            continue
        returns = [node for node in walk(body) if node.type == "return_statement"]
        boolean_returns = set()
        for node in ast_nodes([var]):
            if node.get("kind") == "ReturnStmt":
                expr = only(children(node))
                if (expr and unwrap(expr).get("kind") == "CXXBoolLiteralExpr"
                        and (bounds := span(node, var["sourceShift"], raw))):
                    boolean_returns.add(bounds[0])
            if noreturn and node.get("kind") == "CompoundStmt":
                previous = None
                for stmt in children(node):
                    ref = direct_callee(stmt)
                    callee = ref and var["callees"].get(ref["referencedDecl"]["id"])
                    if (previous == noreturn and callee == "abort" and len(children(stmt)) == 1
                            and (bounds := span(stmt, var["sourceShift"], raw))):
                        aborts.append(bounds)
                    previous = callee
        if (
            name in discarded
            and kind == "bool"
            and not var.get("constexpr")
            and not var.get("isReferenced")
            and not var.get("isUsed")
            and len(returns) == 1
            and returns[0].parent == body
            and len(decl.parent.children_by_field_name("declarator")) == 1
        ):
            ret = returns[0]
            typ = decl.parent.child_by_field_name("type")
            if typ and ret.start_byte in boolean_returns:
                # Keep all side effects, but an empty return object needs no store.
                yield typ.start_byte, typ.end_byte, b"auto"
                yield ret.start_byte, ret.end_byte, b"struct Empty {}; return Empty{};"
    if len(set(aborts)) == 1:
        # The exact same imported call ends the original function, whereas the
        # draft immediately calls abort. Other uses of the import may return.
        yield *aborts[0], b"__builtin_unreachable()"


def trial(folder, parts, project, paths, profile):
    if not any(tu["language"] == "c++" for tu in project):
        return
    (original, _, names), (candidate, objects, _) = map(_image, paths)
    result = list(parts)
    for i, tu in enumerate(project):
        if tu["language"] != "c++":
            continue
        functions = [
            n
            for n, (address, _, _, _) in original.items()
            if n in candidate
            and ".cold." not in n
            and (address in tu.get("addresses", ()) or len(project) == 1)
        ]
        if len(functions) != 1:
            continue
        name = functions[0]
        _, before, _, lhs = original[name]
        _, after, _, rhs = candidate[name]
        reverse = {n for n in lhs.keys() & rhs.keys() if _reversed(lhs[n], rhs[n])}
        dynamic = {n for n, write in before.items() if write and n not in after and objects.get(n) == write}
        discarded = {n for n, write in after.items() if n not in names and write in ((1, 0), (1, 1))}
        tails = []
        for fn in original.keys() & candidate.keys():
            if fn == name or fn.startswith(name + ".cold."):
                old_tail, new_tail = original[fn][2], candidate[fn][2]
                if (
                    old_tail
                    and len(new_tail) == 2
                    and new_tail[0][0] == "abort"
                    and new_tail[1] == old_tail[0]
                ):
                    tails.append(old_tail[0][0])
        noreturn = tails[0] if len(tails) == 1 else None
        if not (dynamic or discarded or noreturn or reverse):
            continue
        raw = parts[i].encode()
        variables = _variables(Path(folder), tu, raw, profile)
        edits = set(_edits(parse(parts[i], "c++"), variables, dynamic, discarded, noreturn, raw))
        # Several variable definitions can share one macro spelling range.
        for var in variables.values():
            if var["mangledName"] in reverse and (edit := _conditional_edit(raw, var)):
                edits.add(edit)
        for lo, hi, replacement in sorted(edits, reverse=True):
            raw = raw[:lo] + replacement + raw[hi:]
        result[i] = raw.decode()
    return result if result != parts else None
