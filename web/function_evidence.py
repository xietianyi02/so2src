"""Correlate call PCs with DWARF lines, inline instances and Itanium LSDA ranges."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from copy import copy, deepcopy
from io import BytesIO
from pathlib import Path

from elftools.common.exceptions import ELFError, DWARFError
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from iced_x86 import Decoder, FlowControl, InstructionInfoFactory, Mnemonic, OpKind

from dwarf_header_gen import attribute, spelling
from forensics import dwarf as debug, streaming
from forensics.locations import InlineArguments
from init_evidence import Addresses, address_batches
from project_layout import ranges


def _integer(stream, encoding=1):
    if encoding in (1, 9):
        value = 0
        for shift in range(0, 64, 7):
            byte = stream.read(1)
            if not byte:
                break
            value |= (byte[0] & 127) << shift
            if byte[0] < 128:
                if encoding == 9 and byte[0] & 64:
                    value -= 1 << (shift + 7)
                if (encoding == 9 and -(1 << 63) <= value < 1 << 63) or (encoding == 1 and value < 1 << 64):
                    return value
        raise ValueError("invalid LEB128")
    width = {2: 2, 3: 4, 4: 8}.get(encoding)
    if not width:
        raise ValueError("unsupported call-site encoding")
    raw = stream.read(width)
    if len(raw) != width:
        raise ValueError("truncated call-site record")
    return int.from_bytes(raw, "little")


def parse_lsda(data, base, size):
    """Common Linux x86-64 format. Refuse unknown encodings and out-of-FDE pads."""
    src = BytesIO(data)
    if src.read(1) != b"\xff":
        raise ValueError("unsupported explicit LPStart")
    types = src.read(1)
    limit = len(data)
    if types != b"\xff":
        limit = _integer(src) + src.tell()
    encoding = int.from_bytes(src.read(1), "little")
    end = _integer(src) + src.tell()
    if not end <= limit <= len(data):
        raise ValueError("truncated LSDA")
    sites = []
    while src.tell() < end:
        lo, length, pad = (_integer(src, encoding) for _ in range(3))
        action = _integer(src)
        if lo + length > size or pad >= size or src.tell() > end:
            raise ValueError("invalid call-site extent")
        row = dict(start=hex(base + lo), end=hex(base + lo + length),
                   landingPad=hex(base + pad) if pad else None, action=action)
        if action:
            pointer = end + action - 1
            seen, filters = set(), []
            cursor = src.tell()
            while True:
                if pointer in seen or not end <= pointer < limit or len(seen) >= 64:
                    raise ValueError("invalid action chain")
                seen.add(pointer)
                src.seek(pointer)
                filters.append(_integer(src, 9))
                field = src.tell()
                delta = _integer(src, 9)
                if src.tell() > limit:
                    raise ValueError("truncated action")
                if not delta:
                    break
                pointer = field + delta
            row["filters"] = filters
            src.seek(cursor)
        sites.append(row)
    return sites


def _transfer(ins, index, tail, slots):
    direct = ins.flow_control in (FlowControl.CALL, FlowControl.UNCONDITIONAL_BRANCH)
    kind = "tail" if tail else "call"
    row = dict(pc=hex(ins.ip), kind=kind, indirect=not direct)
    if direct:
        dest = ins.near_branch_target
        info = index.describe(dest)
        row.update(encoding="plt" if info.get("plt") else "direct", targetPc=hex(dest),
                   target=info.get("plt") or info.get("symbol") or hex(dest))
        if info.get("plt") and len(slots[info["plt"]]) == 1:
            row["relocation"] = slots[info["plt"]][0]
    elif ins.is_ip_rel_memory_operand and (name := index.describe(ins.ip_rel_memory_address).get("got")):
        row.update(encoding="got", target=name, relocation=hex(ins.ip_rel_memory_address))
    else:
        row.update(encoding="indirect", target="<indirect>",
                   operand="register" if ins.op0_kind == OpKind.REGISTER else "memory")
    return row


def _cleanup(start, instructions, calls):
    # Do not walk through an unresolved branch or past a terminal call.
    pending, visited, result = [start], set(), []
    trace, linear = [], True
    terminal = None
    while pending and len(visited) < 128:
        pc = pending.pop()
        if pc in visited or pc not in instructions:
            linear = False
            continue
        visited.add(pc)
        ins = instructions[pc]
        if pc in calls:
            result.append(calls[pc])
            if calls[pc] in ("_Unwind_Resume", "__clang_call_terminate", "abort", "__cxa_throw"):
                terminal = hex(pc)
                continue
            trace.append(dict(pc=hex(pc), target=calls[pc]))
        if ins.flow_control not in (FlowControl.NEXT, FlowControl.CALL, FlowControl.UNCONDITIONAL_BRANCH,
                                    FlowControl.INDIRECT_CALL, FlowControl.RETURN):
            linear = False
        if ins.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH):
            pending.append(ins.near_branch_target)
        if ins.flow_control in (FlowControl.NEXT, FlowControl.CONDITIONAL_BRANCH,
                                FlowControl.CALL, FlowControl.INDIRECT_CALL):
            pending.append(ins.next_ip)
    return dict(calls=result, truncated=bool(pending), linear=linear and not pending,
                trace=trace if linear and not pending else [], terminal=terminal if linear else None)


def scope_tree(pads):
    """Only share parents when the actual cleanup PCs form a common suffix."""
    nodes, index, groups = [], {}, []
    for pad, evidence in pads.items():
        parent = None
        for call in reversed(evidence["trace"]):
            key = (evidence["terminal"], parent, call["pc"])
            if key not in index:
                index[key] = len(nodes)
                nodes.append(dict(call, parent=parent))
            parent = index[key]
        groups.append(dict(landingPad=pad, callSiteIndices=evidence["callSiteIndices"],
                           cleanup=parent, ambiguous=not evidence["linear"]))
    return dict(nodes=nodes, groups=groups)


def _protected(entry, spans):
    def inside(pc):
        return any(a <= pc < b for a, b in spans)
    sites = [i for i, row in enumerate(entry.get("callSites", ()))
             if any(lo < int(row["end"], 16) and int(row["start"], 16) < hi for lo, hi in spans)]
    scope = entry.get("scopeTree", {})
    protected = set(sites)
    groups = [i for i, row in enumerate(scope.get("groups", ()))
              if inside(int(row["landingPad"], 16)) or not protected.isdisjoint(row["callSiteIndices"])]
    nodes = [i for i, row in enumerate(scope.get("nodes", ())) if inside(int(row["pc"], 16))]
    return dict(lsda=entry.get("lsda"), callSites=sites, scopeGroups=groups, scopeNodes=nodes,
                landingPads=[scope["groups"][i]["landingPad"] for i in groups])


def _line_unit(dwarf, cu, files, pcs, starts, sizes, visit=None):
    records = defaultdict(dict)
    definitions, instances, unresolved = {}, {}, []
    program = dwarf.line_program_for_CU(cu)
    if program is not None:
        # DWARFInfo retains LineProgram objects. Decode into a private
        # copy so decoded rows die with this CU. DW_LNE_define_file
        # extends the header, which must remain visible to SourceFiles.
        program = copy(program)
        program.header = deepcopy(program.header)
        files.tables[cu.cu_offset] = program
    top = cu.get_top_DIE()
    arguments = InlineArguments(cu)

    filenames = {}

    def filename(idx):
        if idx not in filenames:
            path = files.file(top, idx)
            filenames[idx] = Path(path).name if path else None
        return filenames[idx]

    previous = None
    for entry in program.get_entries() if program else ():
        state = entry.state
        if state is None:
            continue
        if previous:
            for pc in pcs[bisect_left(pcs, previous.address):bisect_left(pcs, state.address)]:
                records[pc].update(file=filename(previous.file), line=previous.line, column=previous.column)
        previous = None if state.end_sequence else state
    if program is not None:
        # Only file metadata is needed for subsequent inline references.
        metadata = copy(dwarf.line_program_for_CU(cu))
        metadata.header = program.header
        files.tables[cu.cu_offset] = metadata
        del program
    for die in cu.iter_DIEs():
        if die.tag != "DW_TAG_inlined_subroutine":
            if visit is not None:
                visit(die, None)
            continue
        history = list(debug.chain(die))
        origin = history[-1]
        if visit is not None:
            visit(die, origin)
        key = debug.uid(origin)
        if key not in definitions:
            definitions[key] = dict(**files.declaration(die, project_path=True), name=spelling(origin),
                qualified=debug.qualified(origin), linkage=debug.linkage(die),
                artificial=bool(attribute(origin, "artificial")),
                external=bool(debug.inherited(die, "external")), fileMD5=files.line_digest(die),
                role=debug.role(origin), templateArguments=debug.template_arguments(die))
            # A CU-local abstract subprogram alone proves neither an authored
            # function nor a compiler-generated initializer. The ELF pass
            # still needs to identify its concrete caller and side effects.
            if (origin.tag == "DW_TAG_subprogram" and origin.get_parent().tag == "DW_TAG_compile_unit"
                    and attribute(origin, "inline") and debug.target(origin) is None
                    and not any(p.tag in ("DW_TAG_formal_parameter", "DW_TAG_unspecified_parameters")
                                for p in origin.iter_children())):
                definitions[key]["abstractLocalProcedure"] = True
        spans = [(lo, hi) for lo, hi in ranges(die, dwarf) if lo < hi]
        owners = {}
        site = attribute(die, "call_file")
        instance = debug.uid(die)
        for lo, hi in spans:
            for pc in pcs[bisect_left(pcs, lo):bisect_left(pcs, hi)]:
                records[pc].setdefault("inline", []).append(dict(
                    name=definitions[key]["name"], file=filename(site), line=attribute(die, "call_line"),
                    start=hex(lo), end=hex(hi), definition=key, instance=instance))
            # No call opcode is required. For example, a fully inlined
            # destructor may only contain a store on the exception path.
            pos = max(0, bisect_right(starts, lo) - 1)
            cursor = lo
            for base in starts[pos:bisect_left(starts, hi)]:
                a, b = max(lo, base), min(hi, base + sizes[base])
                if a >= b:
                    continue
                if cursor < a:
                    unresolved.append(dict(instance=instance, reason="unowned-range", span=[cursor, a]))
                cursor = max(cursor, b)
                owners.setdefault(base, []).append((a, b))
            if cursor < hi:
                unresolved.append(dict(instance=instance, reason="unowned-range", span=[cursor, hi]))
        if not spans or len(history) == 1:
            unresolved.append(dict(instance=instance, reason="missing-range" if not spans else "unknown-origin"))
        callers = {}
        for base, clipped in owners.items():
            addr = hex(base)
            callers[addr] = dict(ranges=clipped)
        parent = die.get_parent()
        path = []
        while parent and parent.tag != "DW_TAG_compile_unit":
            if parent.tag in ("DW_TAG_inlined_subroutine", "DW_TAG_subprogram"):
                path.append(debug.uid(parent))
            parent = parent.get_parent()
        instances[instance] = dict(definition=key, originChain=[debug.ref(d) for d in history],
            callFile=files.file(die, site), callLine=attribute(die, "call_line"),
            callChain=path[::-1], ranges=spans, callers=callers)
        if values := arguments.constants(die, spans):
            instances[instance]["constantArguments"] = values
        if definitions[key].get("origin") == "project" and (values := arguments.registers(die, spans)):
            instances[instance]["registerArguments"] = values
        owner = die.get_parent()
        if owner.tag == "DW_TAG_subprogram" and definitions[key].get("abstractLocalProcedure"):
            instances[instance]["directOwner"] = {
                "id": debug.uid(owner), "entry": attribute(owner, "low_pc"),
                "symbol": debug.linkage(owner) or spelling(owner),
            }
    return records, definitions, instances, unresolved


def _merge_lines(rows, records, result, definitions, instances, unresolved):
    changes, names, sites, missing = rows
    for address, patch in changes.items():
        row = records[int(address)]
        if "inline" in patch:
            row.setdefault("inline", []).extend(patch.pop("inline"))
        row.update(patch)
    for name, declaration in names.items():
        definitions.setdefault(name, declaration)
    for key, site in sites.items():
        for addr, caller in site["callers"].items():
            if addr not in result:
                result[addr] = dict(calls=[], tails=[])
            entry = result[addr]
            entry.setdefault("inlineInstances", []).append(key)
            caller.update(_protected(entry, caller["ranges"]))
        instances[key] = site
    unresolved.extend(missing)


def _lines(dwarf, records, units, result, definitions, instances, profile, unresolved, progress, passes=None):
    pcs = sorted(records)
    sizes = {u["address"]: u["size"] for u in units}
    starts = sorted(sizes)
    def read():
        if passes is not None:
            yield from passes.scan(dwarf, pcs, starts, sizes, progress)
            return
        files = debug.SourceFiles(dwarf, profile)
        for cu in streaming.compilation_units(dwarf, progress, "解析行号与内联实例"):
            yield _line_unit(dwarf, cu, files, pcs, starts, sizes)
    for rows in read():
        _merge_lines(rows, records, result, definitions, instances, unresolved)


def _flow(insns, index):
    """Keep branch alternatives and relocation origins; do not guess indirect destinations."""
    edges, references = [], []
    for pc, ins in insns.items():
        flow = ins.flow_control
        if flow in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH):
            edge = dict(pc=hex(pc), taken=hex(ins.near_branch_target))
            if flow == FlowControl.CONDITIONAL_BRANCH:
                edge["fallthrough"] = hex(ins.next_ip)
            edges.append(edge)
        elif flow == FlowControl.INDIRECT_BRANCH:
            edges.append(dict(pc=hex(pc), indirect=True))
        if ins.is_ip_rel_memory_operand:
            target = ins.ip_rel_memory_address
            ref = index.describe(target)
            row = dict(pc=hex(pc), target=hex(target),
                       **{k: ref[k] for k in ("section", "symbol", "displacement", "got", "plt") if k in ref})
            rel = index.image.relocations[None].get(target)
            if rel:
                row["relocation"] = dict(kind=rel.kind, name=rel.name, addend=rel.addend)
            references.append(row)
    return edges, references


def collect(path, units, *, profile=None, control_flow=False, progress=streaming.quiet, passes=None):
    result, records, notes = {}, {}, []
    definitions, instances, unresolved, frames = {}, {}, [], {}
    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        dwarf = elf.get_dwarf_info(follow_links=False)
        index = passes.addresses if passes is not None else Addresses(elf)
        slots = defaultdict(list)
        for va, rel in index.image.relocations[None].items():
            if rel and rel.kind in (6, 7):
                slots[rel.name].append(hex(va))
        table = elf.get_section_by_name(".gcc_except_table")
        pointers = {}
        errors = (ELFError, DWARFError, KeyError, ValueError, IndexError, TypeError, AssertionError)
        if dwarf.has_EH_CFI():
            try:
                for f in dwarf.EH_CFI_entries():
                    if not isinstance(f, FDE):
                        continue
                    base = f["initial_location"]
                    frames[hex(base)] = dict(offset=f.offset, cie=f.cie.offset, size=f["address_range"],
                                              order=len(frames), lsda=f.lsda_pointer)
                    if table and f.lsda_pointer:
                        pointers[base] = f.lsda_pointer, f["address_range"]
            except errors as exc:
                notes.append("CFI: " + str(exc)[:160])
        addresses = sorted({ptr for ptr, _ in pointers.values()})
        ends = dict(zip(addresses, addresses[1:]))
        lsda_data = table.data() if addresses else b""
        context = (slots, control_flow, pointers, ends, lsda_data,
                   table["sh_addr"] if table else 0, table["sh_size"] if table else 0)
        inputs = (dict(address=u["address"], size=u["size"], name=u["name"]) for u in units)
        if passes is None:
            batches = address_batches(path, index, inputs, len(units), _calls, context,
                                      progress, "分析函数调用与异常边")
        else:
            batches = passes.calls(index, inputs, len(units), _calls, context, progress)
        for entries, transfers, issues in batches:
            result.update(entries)
            records.update(transfers)
            notes.extend(issues)
        if elf.has_dwarf_info(strict=True):
            try:
                _lines(dwarf, records, units, result, definitions, instances, profile, unresolved, progress, passes)
            except errors as exc:
                notes.append("DWARF: " + str(exc)[:160])
    return dict(functions=result, frames=frames, notes=notes, inlineDefinitions=definitions,
                inlineInstances=instances, unresolved=unresolved)

def _calls(index, batch, context, *, project_data=False):
    slots, control_flow, pointers, ends, lsda_data, table_address, table_size = context
    result, records, notes = {}, {}, []
    if project_data:
        from forensics.graph_elf import data_accesses
        factory = InstructionInfoFactory()
        accesses = []
    errors = (ELFError, DWARFError, KeyError, ValueError, IndexError, TypeError, AssertionError)
    for u in batch:
        base = u["address"]
        sec, off = index.image.locate(base)
        startup = u["name"].startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init"))
        if sec is None or (startup and not project_data):
            if project_data:
                accesses.append((base, []))
            continue
        raw = index.image.data(sec)[off:off + u["size"]]
        insns = {i.ip: i for i in Decoder(64, raw, ip=base)}
        if project_data:
            accesses.append((base, list(data_accesses(insns.values(), factory))))
            if startup:
                continue
        calls, rows, tails = {}, [], []
        for pc, ins in insns.items():
            tail = (ins.flow_control == FlowControl.UNCONDITIONAL_BRANCH
                    and not base <= ins.near_branch_target < base + u["size"])
            if not tail and ins.mnemonic != Mnemonic.CALL and ins.flow_control != FlowControl.INDIRECT_BRANCH:
                continue
            # Unresolved indirect jumps might also be switch dispatch.
            tail = tail or ins.flow_control == FlowControl.INDIRECT_BRANCH
            row = _transfer(ins, index, tail, slots)
            if not project_data:
                records[pc] = row
            if tail:
                tails.append(row)
            else:
                calls[pc] = row["target"]
                rows.append(row)
        entry = dict(calls=rows, tails=tails)
        if control_flow:
            branches, references = _flow(insns, index)
            if branches:
                entry["branches"] = branches
            if references:
                entry["references"] = references
        if base in pointers:
            pointer, size = pointers[base]
            pos = pointer - table_address
            try:
                if not 0 <= pos < table_size:
                    raise ValueError("LSDA pointer outside .gcc_except_table")
                end = ends[pointer] - table_address if pointer in ends else len(lsda_data)
                sites = parse_lsda(lsda_data[pos:end], base, size)
                pads = {}
                for i, site in enumerate(sites):
                    if site["landingPad"]:
                        pads.setdefault(site["landingPad"], []).append(i)
                entry.update(lsda=hex(pointer), callSites=sites, landingPads={
                    p: dict(_cleanup(int(p, 16), insns, calls), callSiteIndices=indices)
                    for p, indices in pads.items()})
                entry["scopeTree"] = scope_tree(entry["landingPads"])
            except errors as exc:
                notes.append(f"LSDA {base:#x}: {str(exc)[:160]}")
        if rows or tails or "lsda" in entry or "branches" in entry or "references" in entry:
            result[hex(base)] = entry
    return result, accesses if project_data else records, notes
