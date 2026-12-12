"""Correlate call PCs with DWARF lines, inline instances and Itanium LSDA ranges."""

from bisect import bisect_left
from io import BytesIO
from pathlib import Path

from elftools.common.exceptions import ELFError, DWARFError
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from iced_x86 import Decoder, FlowControl, Mnemonic

from dwarf_header_gen import attribute, spelling
from init_evidence import Addresses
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


def _target(ins, index):
    if ins.is_ip_rel_memory_operand:
        dest = ins.ip_rel_memory_address
    elif ins.flow_control == FlowControl.CALL:
        dest = ins.near_branch_target
    else:
        return "<indirect>"
    ref = index.describe(dest)
    return ref.get("plt") or ref.get("got") or ref.get("symbol") or hex(dest)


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


def _lines(dwarf, records, pcs):
    for cu in dwarf.iter_CUs():
        program = dwarf.line_program_for_CU(cu)
        if not program:
            continue
        files = program["file_entry"]
        def filename(idx):
            if idx is None:
                return None
            idx -= int(cu["version"] < 5)
            if 0 <= idx < len(files):
                return Path(files[idx].name.decode(errors="replace")).name
            return None

        previous = None
        for entry in program.get_entries():
            state = entry.state
            if state is None:
                continue
            if previous:
                for pc in pcs[bisect_left(pcs, previous.address):bisect_left(pcs, state.address)]:
                    records[pc].update(file=filename(previous.file), line=previous.line, column=previous.column)
            previous = None if state.end_sequence else state
        for die in cu.iter_DIEs():
            if die.tag != "DW_TAG_inlined_subroutine":
                continue
            origin = die.get_DIE_from_attribute("DW_AT_abstract_origin") if attribute(die, "abstract_origin") is not None else die
            for lo, hi in ranges(die, dwarf):
                for pc in pcs[bisect_left(pcs, lo):bisect_left(pcs, hi)]:
                    records[pc].setdefault("inline", []).append(dict(
                        name=spelling(origin), file=filename(attribute(die, "call_file")),
                        line=attribute(die, "call_line"), start=hex(lo), end=hex(hi)))


def collect(path, units):
    result, records, notes = {}, {}, []
    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        dwarf = elf.get_dwarf_info(follow_links=False)
        index = Addresses(elf)
        table = elf.get_section_by_name(".gcc_except_table")
        pointers = {}
        errors = (ELFError, DWARFError, KeyError, ValueError, IndexError, TypeError, AssertionError)
        if table and dwarf.has_EH_CFI():
            try:
                pointers = {f["initial_location"]: (f.lsda_pointer, f["address_range"])
                            for f in dwarf.EH_CFI_entries() if isinstance(f, FDE) and f.lsda_pointer}
            except errors as exc:
                notes.append("CFI: " + str(exc)[:160])
        addresses = sorted({ptr for ptr, _ in pointers.values()})
        ends = dict(zip(addresses, addresses[1:]))
        lsda_data = table.data() if addresses else b""
        for u in units:
            base = u["address"]
            sec, off = index.image.locate(base)
            if sec is None or u["name"].startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init")):
                continue
            raw = index.image.data(sec)[off:off + u["size"]]
            insns = {i.ip: i for i in Decoder(64, raw, ip=base)}
            calls = {pc: _target(i, index) for pc, i in insns.items() if i.mnemonic == Mnemonic.CALL}
            rows = []
            for pc, name in calls.items():
                records[pc] = dict(pc=hex(pc), target=name)
                rows.append(records[pc])
            entry = dict(calls=rows)
            if base in pointers:
                pointer, size = pointers[base]
                pos = pointer - table["sh_addr"]
                try:
                    if not 0 <= pos < table["sh_size"]:
                        raise ValueError("LSDA pointer outside .gcc_except_table")
                    end = ends[pointer] - table["sh_addr"] if pointer in ends else len(lsda_data)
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
            if rows or "lsda" in entry:
                result[hex(base)] = entry
        if records and elf.has_dwarf_info(strict=True):
            try:
                _lines(dwarf, records, sorted(records))
            except errors as exc:
                notes.append("DWARF: " + str(exc)[:160])
    return dict(functions=result, notes=notes)
