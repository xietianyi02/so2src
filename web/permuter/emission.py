"""Use unwind records to recover C++ emission order, including alignment NOPs."""

import itertools
import struct
from collections import Counter, defaultdict

import clang_frontend
import link_gc
from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, Mnemonic
from source_batches import parse

from permuter import cxx_abi, literal_order
from permuter.ast_edits import attr_deletion, attribute, children, span, terminated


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
    for a, b in itertools.pairwise(rows):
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


def _member_edits(raw, declarations, weak, prefix):
    """Only functions known weak in the original can become inline COMDATs."""
    changes, absorbed = {}, set()
    for symbol, rows in declarations.items():
        if symbol not in weak:
            continue
        for _, node in rows:
            if node["kind"] in ("CXXMethodDecl", "FunctionDecl"):
                changes.update(cxx_abi.inline_edits(node, prefix, raw))
        if not symbol.endswith("D2Ev") or symbol[:-4] + "D0Ev" in weak:
            continue
        decl, bodies = [], []
        for (_, end), node in rows:
            if node["kind"] != "CXXDestructorDecl" or not node.get("inline"):
                continue
            block = attribute(node, "CompoundStmt")
            if block is None and node.get("virtual") and (stop := terminated(end, raw)):
                decl.append((stop-1, stop))
            elif block and not children(block) and attribute(node, "UsedAttr"):
                bodies.append(node)
        if len(decl) == len(bodies) == 1:
            changes[decl[0]] = b" {}"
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


def _deferred_edits(nodes, bodies, units, order, bindings, raw, prefix):
    """Limit the inlining experiment to a discarded method call within the same CIE."""
    late = _late_calls(units, order, bindings)
    cie = {u["name"]: u.get("cie") for u in units}
    ids = {n["id"]: late[n["mangledName"]] for _, n in nodes
           if n.get("kind") == "CXXMethodDecl" and n.get("mangledName") in late}
    changes = {}
    for name, _, fn in bodies.values():
        if bindings.get(name) != "STB_GLOBAL" or cie.get(name) is None:
            continue
        for block in cxx_abi.nodes([fn]):
            if block.get("kind") != "CompoundStmt":
                continue
            for call in children(block):
                if call.get("kind") != "CXXMemberCallExpr" or not children(call):
                    continue
                ref = children(call)[0].get("referencedMemberDecl")
                bounds = span(call, prefix, raw)
                if not bounds or ids.get(ref) != cie[name]:
                    continue
                if any(n.get("kind") in ("PredefinedExpr", "LambdaExpr") or not span(n, prefix, raw)
                       for n in cxx_abi.nodes([call])):
                    continue
                a, b = bounds
                if terminated(b, raw):
                    changes[a, b] = b"[&]() __attribute__((always_inline)) { " + raw[a:b] + b"; }()"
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
    changes, absorbed = _member_edits(raw, decls, weak, prefix)
    top = parse(part, "c++").named_children
    if deferred:
        changes.update(_deferred_edits(nodes, bodies, deferred, order, old["functionBindings"], raw, prefix))
    chunks, initial, classes, constructors = {}, [], set(), set()
    left = right = None
    for item in top:
        if item.end_byte not in bodies or item.type not in ("function_definition", "linkage_specification"):
            continue
        symbol, a, n = bodies[item.end_byte]
        start, end = item.start_byte, item.end_byte
        if (symbol in chunks or (item.type != "linkage_specification" and raw[start:a].strip())
                or b"#" in item.text or right is not None and raw[right:start].strip()):
            return
        left = start if left is None else left
        right = end
        if symbol in absorbed:
            continue
        if n.get("storageClass") == "static" or symbol.startswith("_ZN") and symbol not in weak:
            used = attribute(n, "UsedAttr")
            if used and attribute(n, "NoInlineAttr") and (edit := attr_deletion(used, prefix, raw)):
                changes[edit[:2]] = edit[2]
        data = raw[start:end]
        for (lo, hi), text in sorted(changes.items(), reverse=True):
            if start <= lo <= hi <= end and lo < end:
                data = data[:lo-start] + text + data[hi-start:]
        attrs = {c.get("kind") for c in n.get("inner", ())}
        if "ConstructorAttr" in attrs:
            initial.append(symbol)
        if n["kind"] == "CXXConstructorDecl":
            classes.add(n["name"])
            constructors.add(symbol)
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


def _delegation(image, symbol, target):
    """Confirm a complete-to-base thunk in the ET_REL, including its exact transfer operand."""
    from function_diff import decode
    from iced_x86 import FlowControl
    from obj_verify import PC32, PLT32

    if len(image.functions[symbol]) != 1 or len(image.functions[target]) != 1:
        return
    (sec, start, size), = image.functions[symbol]
    sites = {p: r for p, r in image.relocations[sec].items() if start <= p < start+size}
    if not sites or any(not r or r.name != target or r.kind not in (PC32, PLT32) for r in sites.values()):
        return
    rows = decode(image.data(sec)[start:start+size], start)
    if not rows:
        return
    transfers = set()
    for r in rows.values():
        if r.insn.flow_control in (FlowControl.NEXT, FlowControl.RETURN):
            continue
        if r.insn.flow_control not in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.CALL) or not r.field:
            return
        site = r.insn.ip + r.field[0]
        if site not in sites or sites[site].addend + r.insn.next_ip - site:
            return
        transfers.add(site)
    if transfers == sites.keys():
        return [dict(offset=p-start, type=sites[p].kind, addend=sites[p].addend, target=target) for p in sorted(sites)]


def weak_lifetimes(folder, project, source, profile, old, new, config):
    """Let Clang own weak inline special members and their ABI variant emission.

    A declaration covers both variants. A body or a proof never does. Restrict
    this experiment to unwanted delegating definitions with a measured weak
    base entry. Leave the TU contiguous and all callers unchanged.
    """
    from forensics.dwarf import lifetime_symbols
    from obj_verify import Image
    from permuter.ast_edits import apply

    if profile["kind"] not in ("host", "blink"):
        return
    expected, emitted = old["functionBindings"], new["functionBindings"]
    extra = {n for n in emitted.keys() - expected.keys() if emitted[n] == "STB_WEAK"}
    if not extra:
        return
    evidence, updated = [], dict(source)
    kinds = {"CXXConstructorDecl": "constructor", "CXXDestructorDecl": "destructor"}
    for tu in project:
        file = tu["source"]
        path = folder / tu["object"]
        if tu["language"] != "c++" or not path.is_file() or (folder / file).read_bytes() != source[file]:
            continue
        raw = source[file]
        roots = clang_frontend.tree(folder, tu, profile)
        edits = {}
        with path.open("rb") as stream:
            image = Image(ELFFile(stream))
            for node in cxx_abi.nodes(roots):
                name, role = node.get("mangledName"), kinds.get(node.get("kind"))
                if (not role or name not in extra or not attribute(node, "WeakAttr")
                        or any(attribute(node, tag) for tag in ("UsedAttr", "AliasAttr", "AlwaysInlineAttr"))):
                    continue
                alternatives = lifetime_symbols(name, role, declaration=True) - {name}
                if len(alternatives) != 1:
                    continue
                base, = alternatives
                if expected.get(base) != "STB_WEAK" or emitted.get(base) != "STB_WEAK":
                    continue
                if not (transfer := _delegation(image, name, base)):
                    continue
                if change := cxx_abi.inline_edits(node, 0, raw):
                    edits.update(change)
                    evidence.append(dict(file=file, symbol=name, base=base, transfer=transfer, role=role))
        if edits:
            proposed = apply(raw, [(*k, v) for k, v in edits.items()])
            if not proposed:
                return
            updated[file] = proposed
    if not evidence:
        return
    flags = list(config["flags"])
    alias = "-mconstructor-aliases"
    if alias not in flags:
        if profile["kind"] == "host":
            flags.append("-Xclang")
        flags.append(alias)
    return updated, dict(config, flags=flags), evidence
