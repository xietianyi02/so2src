"""Use unwind records to recover C++ emission order, including alignment NOPs."""

from collections import Counter, defaultdict
import re
import struct

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, Mnemonic

import clang_frontend
import link_gc
from permuter import cxx_abi, literal_order
from source_batches import descendants, parse


def _emission_order(elf, units):
    # An FDE records the compiler's order within one CIE. A linker can place
    # the actual functions in a different order. Only pair unique whole ranges.
    frames = elf.get_section_by_name(".eh_frame")
    if not frames or not 0 < frames["sh_size"] < 1 << 24:
        return {}
    ranges = {(u["address"], u["size"]): u["name"] for u in units}
    if len(ranges) != len(units):
        return {}
    try:
        entries = elf.get_dwarf_info(follow_links=False).EH_CFI_entries()
    except (DWARFError, ELFError, ValueError, KeyError, struct.error):
        return {}
    names = [ranges.get((fde["initial_location"], fde["address_range"])) for fde in entries if isinstance(fde, FDE)]
    counts = Counter(names)
    return {n: i for i, n in enumerate(names) if n and counts[n] == 1}


def _compiler_gaps(elf, units):
    text = elf.get_section_by_name(".text")
    if not text:
        return False
    raw = text.data()
    rows = sorted(units, key=lambda u: u["address"])
    for a, b in zip(rows, rows[1:]):
        at = a["address"] + a["size"] - text["sh_addr"]
        end = b["address"] - text["sh_addr"]
        if 0 <= at < end <= len(raw) and end - at <= 64:
            padding = list(Decoder(64, raw[at:end]))
            if padding and all(x.mnemonic == Mnemonic.NOP for x in padding):
                return True
    return False


def _symbol(node, order):
    name = node.get("mangledName")
    if not name:
        return
    if name in order:
        return name
    if node["kind"] == "CXXConstructorDecl":
        name = name.replace("C1E", "C2E")
    elif node["kind"] == "CXXDestructorDecl":
        base = name.replace("D1E", "D2E")
        name = base if base in order else name.replace("D1E", "D0E")
    return name if name in order else None


def _member_edits(raw, declarations, weak):
    """Only functions known weak in the original can become inline COMDATs."""
    changes, absorbed = {}, set()
    for symbol, rows in declarations.items():
        if symbol not in weak:
            continue
        for (a, b), node in rows:
            if node["kind"] in ("CXXMethodDecl", "FunctionDecl") and (m := cxx_abi.WEAK.match(raw[a:b])):
                changes[a, a + m.end()] = b"__attribute__((noinline)) inline"
        # A virtual base destructor declared inline and defined out of class
        # with 'used' may create an unwanted deleting variant. Restore an
        # empty in-class definition only if just the base variant is wanted.
        if not symbol.endswith("D2Ev") or symbol[:-4] + "D0Ev" in weak:
            continue
        decl, body = [], []
        for (a, b), node in rows:
            if node["kind"] != "CXXDestructorDecl":
                continue
            if re.fullmatch(rb"inline\s+virtual\s+~\w+\(\)", raw[a:b]) and raw[b:b+1] == b";":
                decl.append(b)
            if re.fullmatch(rb"__attribute__\(\(used\)\)\s+inline\s+[\w:]+::~\w+\(\)\s*\{\s*\}", raw[a:b]):
                body.append((a, b))
        if len(decl) == len(body) == 1:
            changes[decl[0], decl[0]+1] = b" {}"
            absorbed.add(symbol)
    return changes, absorbed


def _late_calls(units, order, bindings):
    """Within a CIE, find weak callees emitted after the last strong definition."""
    ends = defaultdict(lambda: -1)
    for u in units:
        n, cie = u["name"], u.get("cie")
        if cie is not None and n in order and bindings.get(n) == "STB_GLOBAL":
            ends[cie] = max(ends[cie], order[n])
    return {u["name"]: u["cie"] for u in units if u.get("cie") in ends
            and bindings.get(u["name"]) == "STB_WEAK" and order.get(u["name"], -1) > ends[u["cie"]]}


def _deferred_edits(nodes, top, bodies, units, order, bindings, raw):
    """Restore an inlining boundary without introducing a new out-of-line symbol.

    A member called directly from the strong section can otherwise create
    its LLVM declaration too early. Only wrap whole discarded calls.
    """
    late = _late_calls(units, order, bindings)
    cie = {u["name"]: u.get("cie") for u in units}
    ids = {n["id"]: late[n["mangledName"]] for _, n in nodes
           if n.get("kind") == "CXXMethodDecl" and n.get("mangledName") in late}
    calls = {span: ids[ref] for span, n in nodes if n["kind"] == "CXXMemberCallExpr" and n.get("inner")
             and (ref := n["inner"][0].get("referencedMemberDecl")) in ids}
    changes = {}
    for item in top:
        if item.end_byte not in bodies or item.has_error:
            continue
        name = bodies[item.end_byte][0]
        if bindings.get(name) != "STB_GLOBAL":
            continue
        for s in descendants(item, "expression_statement"):
            if (s.parent.type != "compound_statement" or len(s.named_children) != 1
                    or s.named_children[0].type != "call_expression" or re.search(rb"#|\b__\w+__\b", s.text)):
                continue
            expr = s.named_children[0]
            if calls.get((expr.start_byte, expr.end_byte), -1) == cie.get(name):
                changes[s.start_byte, s.end_byte] = b"[&]() __attribute__((always_inline)) { " + s.text + b" }();"
    # Clang emits its terminate helper in the first cleanup that needs it.
    # A genuinely unused static lookalike in the draft must not be forced
    # into the shared .text section alongside the compiler-generated one.
    helper = "__clang_call_terminate"
    if helper not in order:
        return changes
    referenced = {n["referencedDecl"]["id"] for _, n in nodes if n.get("referencedDecl", {}).get("id")}
    for (a, b), n in nodes:
        if (n["kind"] == "FunctionDecl" and n.get("storageClass") == "static" and n.get("name") == helper
                and n.get("mangledName") not in order and n["id"] not in referenced):
            if m := re.match(rb"__attribute__\(\(used,\s*(?=visibility\()", raw[a:b]):
                changes[a, a+m.end()] = b"__attribute__(("
        if n["kind"] != "CXXDestructorDecl" or not n.get("mangledName", "").startswith("_ZZ"):
            continue
        # An immediately inlined release still runs inside this destructor.
        # Keep the same noexcept boundary and the same operator delete.
        if m := re.fullmatch(rb"__attribute__\(\(always_inline\)\)\s*~\w+\(\)\s*\{\s*"
                             rb"(::operator\s+delete\(\w+\);)\s*\}", raw[a:b]):
            changes[a+m.start(1), a+m.end(1)] = b"[&]() __attribute__((always_inline)) { " + m[1] + b" }();"
    return changes


def _rewrite(folder, tu, profile, part, order, old, deferred=()):
    raw = part.encode()
    file = (folder / tu["source"]).read_bytes()
    if not file.endswith(raw):
        return
    prefix = len(file) - len(raw)
    roots = clang_frontend.tree(folder, tu, profile)
    nodes = [(span, n) for n in cxx_abi.nodes(roots) if (span := clang_frontend.extent(n, prefix, len(raw)))]
    decls, bodies = defaultdict(list), {}
    for span, n in nodes:
        if n["kind"] not in ("CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl", "FunctionDecl"):
            continue
        symbol = _symbol(n, order)
        if symbol:
            decls[symbol].append((span, n))
            if any(c.get("kind") == "CompoundStmt" for c in n.get("inner", ())):
                bodies[span[1]] = (symbol, span[0], n)
    weak = {n for n, binding in old["functionBindings"].items() if binding == "STB_WEAK"}
    changes, absorbed = _member_edits(raw, decls, weak)
    top = parse(part, "c++").named_children
    if deferred:
        changes.update(_deferred_edits(nodes, top, bodies, deferred, order, old["functionBindings"], raw))
    chunks, initial, classes, constructors = {}, [], set(), set()
    left = right = None
    for item in top:
        if item.end_byte not in bodies or item.type not in ("function_definition", "linkage_specification"):
            continue
        symbol, a, n = bodies[item.end_byte]
        start, end = item.start_byte, item.end_byte
        if (symbol in chunks or raw[start:a].strip() not in (b"", b'extern "C"')
                or b"#" in item.text or right is not None and raw[right:start].strip()):
            return
        left = start if left is None else left
        right = end
        if symbol in absorbed:
            continue
        data = raw[start:end]
        for (lo, hi), text in sorted(changes.items(), reverse=True):
            if start <= lo < hi <= end:
                data = data[:lo-start] + text + data[hi-start:]
        attrs = {c.get("kind") for c in n.get("inner", ())}
        if "ConstructorAttr" in attrs:
            initial.append(symbol)
        if n["kind"] == "CXXConstructorDecl":
            classes.add(n["name"])
            constructors.add(symbol)
        if n.get("storageClass") == "static" or symbol.startswith("_ZN") and symbol not in weak:
            # Try letting referenced helpers be emitted on first use.
            data = re.sub(rb"^(__attribute__\(\(noinline\)\)\s+)__attribute__\(\(used\)\)\s+", rb"\1", data)
        chunks[symbol] = data
    if len(chunks) < 2 or left is None or not weak.intersection(chunks):
        return
    ranked = sorted(chunks, key=order.get)
    if deferred and set(initial) == set(ranked[:len(initial)]):
        # Keep the dependency order established by the PLT trial. Declaration
        # before definition can change LLVM's nonlazybind on an inline method.
        first = next((order[n] for n in ranked if n not in initial and n not in weak), len(order))
        early = [n for n in ranked if n in constructors and order[n] < first]
        ranked = [*initial, *early, *(n for n in chunks if n not in initial and n not in early)]
    # Constructor-attributed registration functions can be emitted before
    # inline constructors that are referenced by namespace-scope objects.
    if initial and set(initial) == set(ranked[:len(initial)]) and classes:
        users = [lo for (lo, _), n in nodes if lo < left and n["kind"] == "VarDecl"
                 and n.get("type", {}).get("qualType", "").split("::")[-1] in classes]
        if users:
            anchor = next((t.start_byte for t in top if t.start_byte <= min(users) < t.end_byte), None)
            if anchor is not None:
                changes[anchor, anchor] = b"\n\n".join(chunks[n] for n in ranked[:len(initial)]) + b"\n\n"
                ranked = ranked[len(initial):]
    ordered = b"\n\n".join(chunks[n] for n in ranked)
    edits = {(a, b): v for (a, b), v in changes.items() if b <= left or a >= right}
    edits[left, right] = ordered
    for (a, b), data in sorted(edits.items(), reverse=True):
        raw = raw[:a] + data + raw[b:]
    return raw.decode()


def trials(original, candidate, project, parts, profile, config, old, units, prelink=None):
    if (len(project) != 1 or project[0]["language"] != "c++" or profile["kind"] not in ("host", "blink")
            or profile.get("flagsKnown") or not (candidate.parent / project[0]["object"]).is_file()):
        return
    ranked = literal_order.proposal(original, candidate.parent, project[0], parts[0], config, old)
    if "-ffunction-sections" in config["flags"]:
        with original.open("rb") as f:
            elf = ELFFile(f)
            order = _emission_order(elf, units) if _compiler_gaps(elf, units) else {}
            debug = elf.get_section_by_name(".debug_line") is not None
        if order:
            settings = ranked or config
            placement = (prelink or settings)["layout"]
            if profile["kind"] == "blink" and placement.get("inputOrder"):
                data = _rewrite(candidate.parent, project[0], profile, parts[0], order, old, units)
                if data:
                    layout = dict(settings["layout"])
                    layout["linkScript"] = link_gc.grouped_script(layout["linkScript"])
                    layout["inputOrder"] = [".text", *(n for n in placement["inputOrder"] if n != ".text")]
                    if placement.get("inputAlignments"):
                        layout["inputAlignments"] = placement["inputAlignments"]
                    flags = [f for f in settings["flags"] if f != "-ffunction-sections"]
                    # Clang 10 omits the unwind entry of a nounwind cleanup
                    # helper without line info. Do not embed the attempt path.
                    if debug and "__clang_call_terminate" in order and not any(f.startswith("-debug-info-kind=") for f in flags):
                        flags.extend(["-debug-info-kind=line-tables-only", "-dwarf-version=4", "-fdebug-compilation-dir=."])
                    yield ("保留调用顺序，按异常展开记录恢复连续函数和内联边界", [data],
                           dict(settings, layout=layout, flags=flags))
            data = _rewrite(candidate.parent, project[0], profile, parts[0], order, old)
            if data:
                layout = dict(settings["layout"])
                layout["linkScript"] = link_gc.grouped_script(layout["linkScript"])
                layout.pop("inputOrder", None)
                layout.pop("inputAlignments", None)
                layout.pop("localDestructors", None)
                flags = [f for f in settings["flags"] if f != "-ffunction-sections"]
                ld = [f for f in settings["ldflags"] if f != "--version-script=local.map"]
                yield ("按展开记录恢复连续函数、内联定义和常量顺序", [data],
                       dict(settings, layout=layout, flags=flags, ldflags=ld))
    if ranked:
        yield "按已确认的字面量对齐只读数据", parts, ranked
