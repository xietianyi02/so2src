"""Static evidence and independent comparison of final Linux shared objects."""

from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256, file_digest
from pathlib import Path
import json

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_INS_NOP
from elftools.elf.elffile import ELFFile
from iced_x86 import CpuidFeature, Decoder, FlowControl, Mnemonic, Register
from function_diff import diagnose
from function_discovery import discover
from forensics import streaming
import project_layout


def compiler_features(raw, unit, got_imports, hints):
    """Count evidence in function code, excluding PLT stubs and padding."""
    start = unit["address"]
    end = start + len(raw)
    instructions = Decoder(64, raw, ip=start)
    prefix = []
    external = 0
    direct = set()
    has_canary = has_v3 = False
    for ins in instructions:
        if len(prefix) < 2 and ins.mnemonic != Mnemonic.ENDBR64:
            prefix.append(ins)
        if ins.ip == start and ins.mnemonic == Mnemonic.ENDBR64:
            hints["endbrEntries"] += 1
        if ins.flow_control in (FlowControl.INDIRECT_CALL, FlowControl.INDIRECT_BRANCH):
            external += 1
            if ins.is_ip_rel_memory_operand and ins.ip_rel_memory_address in got_imports:
                hints["gotCalls"] += 1
        elif ins.flow_control in (FlowControl.CALL, FlowControl.UNCONDITIONAL_BRANCH):
            if not start <= ins.near_branch_target < end:
                external += 1
                direct.add(ins.near_branch_target)
        tls_guard = (ins.memory_segment == Register.FS and ins.memory_base == Register.NONE
                     and ins.memory_index == Register.NONE and ins.memory_displacement == 0x28)
        if tls_guard or (ins.is_ip_rel_memory_operand and got_imports.get(ins.ip_rel_memory_address) == "__stack_chk_guard"):
            has_canary = True
        if not has_v3:
            has_v3 = any(f in V3_FEATURES for f in ins.cpuid_features())
    if len(prefix) == 2:
        push, mov = prefix
        if (push.mnemonic == Mnemonic.PUSH and push.op0_register == Register.RBP
                and mov.mnemonic == Mnemonic.MOV and mov.op0_register == Register.RBP
                and mov.op1_register == Register.RSP):
            hints["framePointers"] += 1
    hints["stackCanaries"] += has_canary
    hints["v3Functions"] += has_v3
    unit["outgoingCalls"] = external
    unit["directTargets"] = sorted(direct)


V3_FEATURES = {CpuidFeature.AVX, CpuidFeature.AVX2, CpuidFeature.BMI1, CpuidFeature.BMI2,
               CpuidFeature.FMA, CpuidFeature.F16C, CpuidFeature.LZCNT, CpuidFeature.MOVBE}


def digest(path):
    with Path(path).open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def inspect(path, *, work=None, cache_dir=None, progress=streaming.quiet, defer_headers=False):
    """Index every sized function in .text. The verifier independently covers every executable mapping."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if (elf["e_machine"], elf.elfclass, elf.little_endian) != ("EM_X86_64", 64, True):
            raise ValueError(f'{elf["e_machine"]} / ELF{elf.elfclass} 缺少匹配的解码器和重建工具链')
        if elf["e_type"] not in ("ET_EXEC", "ET_DYN"):
            raise ValueError(f'{elf["e_type"]} 缺少对应的链接与独立验收方案')
        dynamic = elf.get_section_by_name(".dynamic")
        interp = any(p["p_type"] == "PT_INTERP" for p in elf.iter_segments())
        pie = dynamic is not None and any(t["d_val"] & 0x08000000 for t in dynamic.iter_tags("DT_FLAGS_1"))
        if elf["e_type"] == "ET_EXEC":
            mode = "executable" if interp or dynamic is not None else "static"
        elif interp or pie:
            mode = "pie" if interp else "static-pie"
        else:
            mode = "shared"
        name = (
            next((t.soname for t in dynamic.iter_tags("DT_SONAME")), "")
            if dynamic
            else ""
        )
        deps = [t.needed for t in dynamic.iter_tags("DT_NEEDED")] if dynamic else []
        text = elf.get_section_by_name(".text")
        if text is None:
            raise ValueError("缺少可定位的 .text 节，无法建立源码任务")
        cxx = set()
        if any(n.startswith(("libstdc++.so", "libc++.so")) for n in deps):
            cxx.add("DT_NEEDED")
        progress("索引 ELF 符号")
        functions = {}
        unsized = {}
        # Prefer exported names over internal aliases at the same address.
        tables = [section for name in (".dynsym", ".symtab") if (section := elf.get_section_by_name(name)) is not None]
        total = sum(section.num_symbols() for section in tables)
        scanned = 0
        for section in tables:
            for sym in section.iter_symbols():
                scanned += 1
                if scanned % 128 == 0 or scanned == total:
                    progress("索引 ELF 符号", scanned, total, "个符号")
                if sym.name.startswith("_Z") or sym.name == "__gxx_personality_v0":
                    cxx.add(section.name)
                addr, size = sym["st_value"], sym["st_size"]
                if (
                    not size
                    and sym.name
                    and sym["st_info"]["type"] == "STT_FUNC"
                    and sym["st_shndx"] != "SHN_UNDEF"
                ):
                    unsized.setdefault(addr, (sym.name, section.name != ".dynsym"))
                if (
                    sym["st_info"]["type"] != "STT_FUNC"
                    or not size
                    or addr < text["sh_addr"]
                    or addr + size > text["sh_addr"] + text["sh_size"]
                ):
                    continue
                if addr not in functions and sym.name:
                    functions[addr] = dict(name=sym.name, address=addr, size=size,
                                           local=sym["st_info"]["bind"] == "STB_LOCAL",
                                           hidden=(sym["st_other"]["visibility"] in ("STV_HIDDEN", "STV_INTERNAL")))
        dwarf = elf.get_dwarf_info(follow_links=False) if elf.has_dwarf_info() else None
        producers = set()
        fingerprint = digest(path)
        ownership = []
        if dwarf:
            for cu, intervals, symbols in streaming.address_index(dwarf, work, fingerprint, progress, cache_dir=cache_dir):
                key = ("DWARF", cu.cu_offset)
                ownership.extend((a, b, key) for a, b in intervals)
                attributes = cu.get_top_DIE().attributes
                lang = attributes.get("DW_AT_language")
                # DW_LANG_C_plus_plus and its 03, 11, 14, 17 and 20 revisions.
                if lang and lang.value in (0x04, 0x11, 0x19, 0x1a, 0x21, 0x2a, 0x2b):
                    cxx.add("DW_AT_language")
                attr = attributes.get("DW_AT_producer")
                if attr and isinstance(attr.value, bytes):
                    producers.add(attr.value.decode(errors="replace"))
                for addr, stop, symbol in symbols:
                    if text["sh_addr"] <= addr < stop <= text["sh_addr"] + text["sh_size"]:
                        functions.setdefault(addr, dict(name=symbol, address=addr, size=stop-addr,
                                                        origin="DWARF", hidden=addr not in unsized))
        progress("解析异常展开表")
        if dwarf and dwarf.has_EH_CFI():
            for entry in streaming.tracked(dwarf.EH_CFI_entries(), progress, "解析异常展开表", "条记录"):
                header = getattr(entry, "header", {})
                addr, size = header.get("initial_location"), header.get(
                    "address_range", 0
                )
                if (
                    addr is not None
                    and size
                    and text["sh_addr"] <= addr
                    and addr + size <= text["sh_addr"] + text["sh_size"]
                ):
                    name_hint, hidden = unsized.get(addr, (f"sub_{addr:x}", True))
                    functions.setdefault(
                        addr,
                        dict(
                            name=name_hint,
                            address=addr,
                            size=size,
                            origin=".eh_frame",
                            hidden=hidden,
                        ),
                    )
                    functions[addr]["cie"] = entry.cie.offset
        # Trace sized roots for calls to hidden functions. Zero-sized CRT helpers
        # are already produced by the toolchain and indexed by runtime_units().
        progress("定位控制流入口")
        has_init = elf.get_section_by_name(".init") is not None
        cfg_roots = {a: v for a, v in unsized.items() if not has_init or not v[1]}
        crt = [(u["address"], u["address"] + u["size"]) for u in runtime_units(path)
               if u["name"] in ("frame_dummy", "__do_global_dtors_aux", "register_tm_clones", "deregister_tm_clones")]
        discover(elf, text, functions, cfg_roots, crt, progress=progress)
        comments = elf.get_section_by_name(".comment")
        switches = elf.get_section_by_name(".GCC.command.line")
        versions = elf.get_section_by_name(".gnu.version_r")
        version_requirements = {}
        if versions:
            for dep, entries in versions.iter_versions():
                version_requirements[dep.name] = [entry.name for entry in entries]
        units = sorted(functions.values(), key=lambda u: u["address"])
        counts = Counter(u["name"] for u in units)
        for u in units:
            if counts[u["name"]] > 1:
                u["key"] = f'{u["name"]}@{u["address"]:x}'
        got_imports = {}
        dynamic_relocs = elf.get_section_by_name(".rela.dyn")
        if dynamic_relocs:
            symbols = elf.get_section(dynamic_relocs["sh_link"])
            for rel in dynamic_relocs.iter_relocations():
                if rel["r_info_type"] == 6 and symbols.get_symbol(rel["r_info_sym"])["st_shndx"] == "SHN_UNDEF":
                    got_imports[rel["r_offset"]] = symbols.get_symbol(rel["r_info_sym"]).name
        hints = dict(endbrEntries=0, gotCalls=0, framePointers=0, stackCanaries=0, v3Functions=0)
        from forensics.functions import instructions
        instructions(stream, text, units, got_imports, hints, progress, parallel=work is not None)
        progress("归属编译单元")
        plan = project_layout.infer(elf, dwarf, units, "c++" if cxx else "c", ownership,
                                    defer_headers=defer_headers, progress=progress)
        del ownership
        if plan:
            plan[0]["dataSections"] = sorted({s.name for s in elf.iter_sections() if s["sh_flags"] & 6 == 2})
        from layout_align import dynamic_options
        from toolchains.fingerprint import observe
        return dict(
            linkMode=mode,
            observedLinkOptions=dynamic_options(elf),
            elfFingerprint=observe(elf),
            translationUnits=plan,
            soname=name,
            usesCRT=elf.get_section_by_name(".init") is not None,
            hasUnwindSection=elf.get_section_by_name(".eh_frame") is not None,
            producers=sorted(producers),
            commandLines=(
                [
                    line.decode(errors="replace")
                    for line in switches.data().split(b"\0")
                    if line
                ]
                if switches
                else []
            ),
            versionRequirements=version_requirements,
            endbrFunctions=hints["endbrEntries"],
            compilerHints=hints,
            language="c++" if cxx else "c",
            cxxEvidence=sorted(cxx),
            comments=(
                [s.decode(errors="replace") for s in comments.data().split(b"\0") if s]
                if comments
                else []
            ),
            dependencies=deps,
            eligible=len(units),
            units=units,
            textBytes=text["sh_size"],
            sha256=fingerprint,
        )


def execution_regions(segment, sections):
    base = segment["p_vaddr"]
    end = base + segment["p_filesz"]
    covered = []
    for sec in sections:
        start = sec["sh_addr"]
        stop = start + sec["sh_size"]
        if not sec["sh_flags"] & 2 or start == stop or stop <= base or start >= end:
            continue
        if (
            not segment.section_in_segment(sec) or sec["sh_type"] == "SHT_NOBITS"
            or not base <= start < stop <= end
            or sec["sh_offset"] - segment["p_offset"] != start - base
        ):
            return None
        covered.append((start, stop, "instruction" if sec["sh_flags"] & 4 else "data"))
    covered.sort()
    regions = []
    cursor = base
    for start, stop, kind in covered:
        if cursor > start:
            return None
        if cursor < start:
            regions.append((cursor, start, "padding" if cursor > base else "unsectioned"))
        regions.append((start, stop, kind))
        cursor = stop
    if not any(kind == "instruction" for _, _, kind in covered):
        return []
    if cursor < end:
        regions.append((cursor, end, "unsectioned"))
    return regions


def _read_layout(path):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections()) if elf["e_shoff"] else []
        rx, regions = {}, {}
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_flags"] & 1:
                start = seg["p_vaddr"]
                if start in rx:
                    raise ValueError("可执行映射地址重复")
                raw = seg.data()
                if len(raw) != seg["p_filesz"]:
                    raise ValueError("可执行映射被截断")
                rx[start] = (raw, seg["p_memsz"], seg["p_flags"])
                regions[start] = execution_regions(seg, sections)
        allocated = []
        for sec in sections:
            if sec["sh_flags"] & 2:
                content = (
                    None
                    if sec["sh_type"] == "SHT_NOBITS"
                    else sha256(sec.data()).hexdigest()
                )
                allocated.append(
                    (
                        sec.name,
                        sec["sh_type"],
                        sec["sh_flags"],
                        sec["sh_addr"],
                        sec["sh_size"],
                        content,
                    )
                )
        return rx, sorted(allocated), regions


def layout(path):
    rx, allocated, _ = _read_layout(path)
    return rx, allocated


def data_ranges(path):
    """Identify allocated data sections and explicitly sized data objects in code."""
    from elftools.elf.sections import SymbolTableSection

    with path.open("rb") as f:
        elf = ELFFile(f)
        sections = list(elf.iter_sections()) if elf["e_shoff"] else []
        data = [
            (s["sh_addr"], s["sh_addr"] + s["sh_size"])
            for s in sections
            if s["sh_flags"] & 2 and not s["sh_flags"] & 4 and s["sh_size"]
        ]
        # GNU gold can map the ELF header and the complete PHDR table in RX.
        # Require a contiguous, section-backed layout. Header bytes still compare exactly.
        end = 64 + elf["e_phnum"] * 56
        alloc = [s for s in sections if s["sh_flags"] & 2 and s["sh_size"]]
        if (elf["e_ehsize"] == elf["e_phoff"] == 64 and elf["e_phentsize"] == 56
                and not elf["e_entry"] and alloc and min(s["sh_addr"] for s in alloc) == end
                and min((s["sh_offset"] for s in alloc if s["sh_type"] != "SHT_NOBITS"), default=None) == end
                and any(seg["p_type"] == "PT_LOAD" and seg["p_flags"] == 5
                        and seg["p_offset"] == seg["p_vaddr"] == 0
                        and any(s["sh_flags"] & 4 and seg.section_in_segment(s) for s in alloc)
                        for seg in elf.iter_segments())):
            data.append((0, end))
        for table in sections:
            if isinstance(table, SymbolTableSection):
                for sym in table.iter_symbols():
                    idx = sym["st_shndx"]
                    if not isinstance(idx, int) or not 0 < idx < len(sections):
                        continue
                    sec = sections[idx]
                    lo, hi = sym["st_value"], sym["st_value"] + sym["st_size"]
                    if (
                        sym["st_info"]["type"] == "STT_OBJECT"
                        and sec["sh_flags"] & 6 == 6
                        and sec["sh_addr"] <= lo < hi <= sec["sh_addr"] + sec["sh_size"]
                    ):
                        data.append((lo, hi))
        return sorted(set(data))


def decoded_rows(data, address, ranges):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.skipdata = True
    end = address + len(data)
    pos = address
    for lo, hi in [*ranges, (end, end)]:
        if hi <= pos or lo > end:
            continue
        stop = min(lo, end)
        if pos < stop:
            for pc, size, op, args in decoder.disasm_lite(
                data[pos - address : stop - address], pos
            ):
                yield pc, data[
                    pc - address : pc - address + size
                ], f"{op} {args}".strip(), op != ".byte"
        pos = max(pos, stop)
        while pos < min(hi, end):
            size = min(32, hi - pos, end - pos)
            yield pos, data[pos - address : pos - address + size], "ELF data", None
            pos += size


def mapped_rows(rx, ranges, plans):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    for base, (data, _, _) in sorted(rx.items()):
        regions = plans[base]
        if regions is None:
            yield base, data, "invalid allocated section range", False, "invalid"
            continue
        for start, stop, kind in regions or [(base, base + len(data), "instruction")]:
            raw = data[start - base : stop - base]
            if kind == "padding":
                valid = raw.count(0) == len(raw) or raw.count(0xcc) == len(raw)
                if not valid:
                    consumed = 0
                    for ins in decoder.disasm(raw, start):
                        if ins.id != X86_INS_NOP:
                            break
                        consumed += ins.size
                    valid = consumed == len(raw)
                yield start, raw, "ELF padding", valid, kind
            else:
                for pc, enc, op, valid in decoded_rows(raw, start, ranges):
                    yield pc, enc, op, valid, "data" if valid is None else "instruction"


def _image_identity(path):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        return (elf["e_type"], elf["e_machine"], elf.elfclass, elf.little_endian, elf["e_entry"],
                tuple(p.data() for p in elf.iter_segments() if p["p_type"] == "PT_INTERP"))


def compare(original, candidate, detail=None):
    identity_equal = _image_identity(original) == _image_identity(candidate)
    left, ls, lplans = _read_layout(original)
    right, rs, rplans = _read_layout(candidate)
    geometry_equal = lplans == rplans and all(plan is not None for plan in lplans.values())
    # Range geometry, actual bytes, and independent decoder boundaries are three separate checks.
    spans = []
    for base in sorted(left.keys() | right.keys()):
        a, am, af = left.get(base, (b"", 0, None))
        b, bm, bf = right.get(base, (b"", 0, None))
        same = base in left and base in right and (am, af) == (bm, bf) and a == b
        pos = next(
            (i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b))
        )
        if a == b and not same:
            pos = 0
        spans.append(
            dict(
                address=hex(base),
                originalSize=len(a),
                candidateSize=len(b),
                equal=same,
                decoded=0,
                firstDifference=None if same else hex(base + pos),
                original=a[pos : pos + 16].hex(" "),
                candidate=b[pos : pos + 16].hex(" "),
            )
        )
    l = iter(mapped_rows(left, data_ranges(original), lplans))
    r = iter(mapped_rows(right, data_ranges(candidate), rplans))
    x, y = next(l, None), next(r, None)
    matches = old_count = new_count = total = unknown = matched_bytes = 0
    preview = []
    bases = sorted(left)
    spans_by_base = {int(v["address"], 16): v for v in spans}
    writer = detail.open("w") if detail else None
    try:
        while x is not None or y is not None:
            pc = min(row[0] for row in (x, y) if row is not None)
            old = x if x and x[0] == pc else None
            new = y if y and y[0] == pc else None
            kind = (old or new)[4]
            same = bool(old and new and old[4] == new[4] and old[3] is not False
                        and new[3] is not False and old[1] == new[1])
            old_count += bool(old and old[4] == "instruction" and old[3])
            new_count += bool(new and new[4] == "instruction" and new[3])
            unknown += bool(old and old[3] is False) + bool(new and new[3] is False)
            if same:
                matched_bytes += len(old[1])
                if kind == "instruction":
                    matches += 1
                    spans_by_base[bases[bisect_right(bases, pc) - 1]]["decoded"] += len(old[1])
            total += 1
            row = dict(
                address=hex(pc),
                original=old[1].hex(" ") if old else "",
                candidate=new[1].hex(" ") if new else "",
                instruction=old[2] if old else "",
                candidateInstruction=new[2] if new else "",
                equal=same,
                kind=kind,
            )
            if len(preview) < 16:
                preview.append(row)
            if writer:
                writer.write(json.dumps(row, separators=(",", ":")) + "\n")
            if old:
                x = next(l, None)
            if new:
                y = next(r, None)
    finally:
        if writer:
            writer.close()
    original_bytes = sum(len(v[0]) for v in left.values())
    exact = (
        bool(old_count) and geometry_equal and identity_equal
        and all(s["equal"] for s in spans)
        and not unknown
        and matched_bytes == original_bytes
    )
    return dict(
        instructionExact=exact,
        imageIdentityEqual=identity_equal,
        executableMappingsEqual=bool(original_bytes) and all(s["equal"] for s in spans),
        sectionBoundariesEqual=geometry_equal,
        boundariesConfirmed=exact,
        allocatedSectionsEqual=ls == rs,
        exact=exact,
        ranges=spans,
        instructions=matches,
        originalInstructions=old_count,
        candidateInstructions=new_count,
        unmatchedOriginal=old_count - matches,
        undecoded=unknown,
        rowCount=total,
        matchedBytes=matched_bytes,
        preview=preview,
        originalBytes=original_bytes,
        candidateBytes=sum(len(v[0]) for v in right.values()),
        originalSha=digest(original),
        candidateSha=digest(candidate),
    )


def compare_units(original, candidate, units, object_symbols=None):
    def data_overlap(path):
        bounds = []
        for start, stop in data_ranges(path):
            if bounds and start <= bounds[-1]:
                bounds[-1] = max(bounds[-1], stop)
            else:
                bounds.extend((start, stop))

        def overlaps(addr, size):
            i = bisect_right(bounds, addr)
            return i % 2 == 1 or (i < len(bounds) and bounds[i] < addr + size)

        return overlaps

    original_data, candidate_data = data_overlap(original), data_overlap(candidate)
    entries = defaultdict(set)
    for unit in units:
        entries[unit["name"]].add(unit["address"])
    with original.open("rb") as left_file, candidate.open("rb") as right_file:
        left, right = ELFFile(left_file), ELFFile(right_file)
        targets = defaultdict(set)
        for name in (".dynsym", ".symtab"):
            table = right.get_section_by_name(name)
            if table is not None:
                for sym in table.iter_symbols():
                    if (
                        sym.name in entries
                        and sym["st_info"]["type"] == "STT_FUNC"
                        and isinstance(sym["st_shndx"], int)
                        and sym["st_size"]
                    ):
                        targets[sym.name].add((sym["st_value"], sym["st_size"]))

        for unit in runtime_units(candidate):
            targets[unit["name"]].add((unit["address"], unit["size"]))

        unwind = {}
        if any(
            u.get("origin") == ".eh_frame" and u["name"] not in targets for u in units
        ):
            for candidate_unit in inspect(candidate)["units"]:
                if candidate_unit.get("origin") == ".eh_frame":
                    unwind[candidate_unit["address"]] = candidate_unit

        def region(elf, stream, addr, size):
            off = next(elf.address_offsets(addr, size), None)
            if off is None:
                return None
            stream.seek(off)
            raw = stream.read(size)
            return raw if len(raw) == size else None

        rows = []
        for u in units:
            addr, size = u["address"], u["size"]
            old = region(left, left_file, addr, size)
            options = targets.get(u["name"], set())
            target = None
            pairing = "missing"
            if object_symbols and "key" in u and u["key"] in object_symbols:
                target, pairing = object_symbols[u["key"]], "translation-unit-object"
            elif len(options) > 1 or len(entries[u["name"]]) > 1:
                pairing = "ambiguous-name"
                if (addr, size) in options and old is not None and old == region(right, right_file, addr, size):
                    target, pairing = (addr, size), "name-address-and-bytes"
            elif options:
                target = next(iter(options))
                pairing = "name"
            elif object_symbols and u["name"] in object_symbols:
                target, pairing = object_symbols[u["name"]], "object-section-and-unwind"
            elif addr in unwind and unwind[addr]["name"] == u["name"]:
                # An address-derived name alone cannot identify a changed stripped function.
                pairing = "unconfirmed-unwind"
                span = (addr, unwind[addr]["size"])
                if old is not None and old == region(right, right_file, *span):
                    target, pairing = span, "unwind-address-and-bytes"
            new = region(right, right_file, *target) if target else None
            if old is not None and new is not None and (original_data(addr, size) or candidate_data(*target)):
                diagnosis = dict(classification="contains-data", addressDelta=target[0] - addr)
            else:
                diagnosis = diagnose(old, addr, new, target[0] if target else None)
            rows.append(
                dict(
                    name=u["name"],
                    address=hex(addr),
                    key=u.get("key", u["name"]),
                    candidateAddress=hex(target[0]) if target else None,
                    origin=u.get("origin", "源码"),
                    originalBytes=size,
                    candidateBytes=len(new) if new is not None else 0,
                    encodingEqual=old is not None and old == new,
                    pairing=pairing,
                    **diagnosis,
                )
            )
        return rows


def compare_with_functions(original, candidate, source_units, ledger=None, object_path=None):
    from layout_align import binding_differences

    report = compare(original, candidate, ledger)
    report["bindingDifferences"] = binding_differences(original, candidate)
    objects, symbols = {}, {}
    if object_path and (object_path.is_file() or (object_path.name == "candidate.o" and (object_path.parent / "project.json").exists())):
        import obj_verify
        objects, symbols = obj_verify.verify(original, object_path, source_units, candidate, inspect(candidate)["units"])
    rows = compare_units(original, candidate, source_units + runtime_units(original), symbols)
    source = rows[:len(source_units)]
    for u in source:
        key = u["key"]
        if key in objects and u["classification"] != "contains-data":
            u["object"] = objects[key]
            u["object_exact"] = u["object"]["object_exact"]
    measured = [u for u in source if "matchedAtOffset" in u]
    report.update(units=rows, functionSummary=dict(
        total=len(source), counts=dict(Counter(u["classification"] for u in source)),
        measured=len(measured), matchedAtOffset=sum(u["matchedAtOffset"] for u in measured),
        originalInstructions=sum(u["originalInstructions"] for u in measured),
    ))
    return report


def runtime_units(path):
    """Bound zero-sized CRT routines at the next symbol or section end; include PLT."""
    with path.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        if not syms:
            return []
        result = []
        sections = {ix: sec for ix, sec in enumerate(elf.iter_sections()) if sec["sh_flags"] & 4}
        grouped = defaultdict(list)
        for sym in syms.iter_symbols():
            ix = sym["st_shndx"]
            if ix in sections and sym["st_info"]["type"] == "STT_FUNC":
                grouped[ix].append((sym["st_value"], sym["st_size"], sym.name))
        for ix, sec in sections.items():
            symbols = sorted(grouped[ix])
            starts = [row[0] for row in symbols]
            for addr, size, name in symbols:
                if size:
                    continue
                pos = bisect_right(starts, addr)
                end = starts[pos] if pos < len(starts) else sec["sh_addr"] + sec["sh_size"]
                result.append(
                    dict(name=name, address=addr, size=end - addr, origin="CRT")
                )
            if sec.name == ".plt":
                result.append(
                    dict(
                        name=".plt",
                        address=sec["sh_addr"],
                        size=sec["sh_size"],
                        origin="LLD",
                    )
                )
        return result


def dynamic_contract(path):
    with path.open("rb") as f:
        elf = ELFFile(f)
        dyn = elf.get_section_by_name(".dynamic")
        syms = elf.get_section_by_name(".dynsym")
        versions = elf.get_section_by_name(".gnu.version")
        need = elf.get_section_by_name(".gnu.version_r")
        ids = {}
        if need:
            for lib, auxiliaries in need.iter_versions():
                for aux in auxiliaries:
                    ids[aux["vna_other"]] = lib.name + "@" + aux.name
        definitions = elf.get_section_by_name(".gnu.version_d")
        version_names, version_parents = {}, {}
        for ver, aux in definitions.iter_versions() if definitions else ():
            name, *parents = [a.name for a in aux]
            version_names[ver["vd_ndx"]] = name
            version_parents[name] = parents
        imports = []
        exports = []
        if syms:
            for i, s in enumerate(syms.iter_symbols()):
                if not s.name:
                    continue
                k = versions.get_symbol(i)["ndx"] if versions else None
                vs = ids.get(k & 0x7FFF if isinstance(k, int) else k, "")
                if s["st_shndx"] != "SHN_UNDEF" and isinstance(k,int) and k & 0x7fff in version_names:
                    vs = ("@" if k & 0x8000 else "@@") + version_names[k & 0x7fff]
                row = "|".join(
                    (s.name, s["st_info"]["bind"], s["st_other"]["visibility"], vs)
                )
                (imports if s["st_shndx"] == "SHN_UNDEF" else exports).append(row)
        return dict(
            needed=[t.needed for t in dyn.iter_tags("DT_NEEDED")] if dyn else [],
            soname=[t.soname for t in dyn.iter_tags("DT_SONAME")] if dyn else [],
            imports=sorted(imports),
            exports=sorted(exports),
            versionDefinitions=version_parents,
        )


def load_data_checks(original, candidate):
    """Compare loaded constants, runtime metadata and relocations by their actual targets."""

    def evidence(path):
        from elftools.elf.relocation import RelocationSection

        sections = {}
        relocs = []
        build_ids = []
        with path.open("rb") as f:
            elf = ELFFile(f)
            for section in elf.iter_sections():
                if not section["sh_flags"] & 2 or section["sh_flags"] & 4:
                    continue
                if isinstance(section, RelocationSection):
                    names = elf.get_section(section["sh_link"])
                    for rel in section.iter_relocations():
                        relocs.append(
                            (
                                section.name,
                                rel["r_offset"],
                                rel["r_info_type"],
                                names.get_symbol(rel["r_info_sym"]).name,
                                rel.entry.get("r_addend"),
                            )
                        )
                elif section.name not in {
                    ".dynsym",
                    ".dynstr",
                    ".dynamic",
                    ".hash",
                    ".gnu.hash",
                    ".gnu.version",
                    ".gnu.version_r",
                    ".gnu.version_d",
                }:
                    payload = (
                        None
                        if section["sh_type"] == "SHT_NOBITS"
                        else sha256(section.data()).hexdigest()
                    )
                    if (
                        section.name == ".note.gnu.build-id"
                        and section["sh_type"] == "SHT_NOTE"
                    ):
                        notes = list(section.iter_notes())
                        if notes and all(
                            n["n_name"] == "GNU" and n["n_type"] == "NT_GNU_BUILD_ID"
                            for n in notes
                        ):
                            # Preserve note geometry in the runtime comparison. Its identifier is build metadata.
                            build_ids.extend(n["n_desc"] for n in notes)
                            payload = tuple(n["n_descsz"] for n in notes)
                    sections[section.name] = (
                        section["sh_addr"],
                        section["sh_size"],
                        section["sh_flags"] & 7,
                        payload,
                    )
            return sections, sorted(relocs), build_ids

    a, ra, original_ids = evidence(original)
    b, rb, candidate_ids = evidence(candidate)
    fields = {n: a.get(n) == b.get(n) for n in sorted(a.keys() | b.keys())}
    return dict(
        sections=fields,
        buildIdEqual=original_ids == candidate_ids,
        originalBuildIds=original_ids,
        candidateBuildIds=candidate_ids,
        relocationsEqual=ra == rb,
        originalRelocations=len(ra),
        candidateRelocations=len(rb),
        compatible=all(fields.values()) and ra == rb,
    )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="按函数入口和整库虚拟地址比较两个已链接 ELF")
    parser.add_argument("original", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--object", type=Path, help="生成候选共享库的 ET_REL 文件")
    args = parser.parse_args()
    if args.object and not args.object.is_file():
        parser.error("指定的目标文件不存在")
    report = compare_with_functions(args.original, args.candidate, inspect(args.original)["units"],
                                    object_path=args.object)
    keys = ("originalSha", "candidateSha", "instructionExact", "instructions",
            "originalInstructions", "candidateInstructions", "functionSummary", "units")
    print(json.dumps({k: report[k] for k in keys}, ensure_ascii=False, indent=2))
