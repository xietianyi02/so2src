"""Static evidence and independent comparison of final Linux shared objects."""

from hashlib import sha256, file_digest
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

FUNCTION_BUDGET = 8
C_NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]*\Z")


def digest(path):
    with Path(path).open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def inspect(path):
    """Find bounded, address-ordered units. Keep unknown coverage for the verifier."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if (elf["e_machine"], elf.elfclass, elf.little_endian, elf["e_type"]) != (
            "EM_X86_64",
            64,
            True,
            "ET_DYN",
        ) or any(p["p_type"] == "PT_INTERP" for p in elf.iter_segments()):
            raise ValueError("当前重建工具链支持 Linux x86-64 ET_DYN 共享库")
        dynamic = elf.get_section_by_name(".dynamic")
        name = (
            next((t.soname for t in dynamic.iter_tags("DT_SONAME")), "")
            if dynamic
            else ""
        )
        deps = [t.needed for t in dynamic.iter_tags("DT_NEEDED")] if dynamic else []
        text = elf.get_section_by_name(".text")
        if text is None:
            raise ValueError("缺少可定位的 .text 节，无法建立源码任务")
        functions = {}
        # Prefer exported names over internal aliases at the same address.
        for section in (
            elf.get_section_by_name(".dynsym"),
            elf.get_section_by_name(".symtab"),
        ):
            if section is None:
                continue
            for sym in section.iter_symbols():
                addr, size = sym["st_value"], sym["st_size"]
                if (
                    sym["st_info"]["type"] != "STT_FUNC"
                    or not size
                    or addr < text["sh_addr"]
                    or addr + size > text["sh_addr"] + text["sh_size"]
                ):
                    continue
                if addr not in functions and C_NAME.fullmatch(sym.name):
                    functions[addr] = dict(name=sym.name, address=addr, size=size)
        units = sorted(functions.values(), key=lambda u: u["address"])
        # Give small named functions a chance in a large library; preserve final order.
        selected = sorted(
            sorted(units, key=lambda u: u["size"])[:FUNCTION_BUDGET],
            key=lambda u: u["address"],
        )
        for unit in selected:
            stream.seek(text["sh_offset"] + unit["address"] - text["sh_addr"])
            raw = stream.read(min(192, unit["size"]))
            unit["asm"] = "\n".join(
                f"{i.address:#x}  {i.mnemonic} {i.op_str}"
                for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(raw, unit["address"])
            )
        return dict(
            soname=name,
            dependencies=deps,
            eligible=len(units),
            units=selected,
            textBytes=text["sh_size"],
            sha256=digest(path),
        )


def layout(path):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        rx = {}
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_flags"] & 1:
                start = seg["p_vaddr"]
                if start in rx:
                    raise ValueError("可执行映射地址重复")
                raw = seg.data()
                if len(raw) != seg["p_filesz"]:
                    raise ValueError("可执行映射被截断")
                rx[start] = (raw, seg["p_memsz"], seg["p_flags"])
        allocated = []
        for sec in elf.iter_sections():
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
        return rx, sorted(allocated)


def compare(original, candidate):
    left, left_sections = layout(original)
    right, right_sections = layout(candidate)
    spans, preview, instructions, equality = [], [], 0, bool(left)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    for address in sorted(left.keys() | right.keys()):
        a, ma, fa = left.get(address, (b"", 0, None))
        b, mb, fb = right.get(address, (b"", 0, None))
        first = (
            len(a)
            if a == b
            else next(
                (n for n, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b))
            )
        )
        position = first
        geometry = (
            address in left and address in right and ma == mb == len(a) and fa == fb
        )
        count, decoded = 0, 0
        for offset, size, mnemonic, operands in decoder.disasm_lite(a, address):
            pos = offset - address
            old = a[pos : pos + size]
            new = b[pos : pos + size]
            equal_line = old == new
            if len(preview) < 24 or (not equal_line and len(preview) == 24):
                preview.append(
                    dict(
                        address=hex(offset),
                        original=old.hex(" "),
                        candidate=new.hex(" "),
                        instruction=f"{mnemonic} {operands}".strip(),
                        equal=equal_line,
                    )
                )
            if not equal_line:
                break
            count += 1
            decoded += size
        equal = geometry and a == b and decoded == len(a)
        if not geometry and a == b:
            position = 0
        elif decoded < len(a) and a == b:
            position = decoded
        equality &= equal
        instructions += count
        delta = None if equal else hex(address + position)
        spans.append(
            dict(
                address=hex(address),
                originalSize=len(a),
                candidateSize=len(b),
                equal=equal,
                decoded=decoded,
                firstDifference=delta,
                original=a[position : position + 16].hex(" "),
                candidate=b[position : position + 16].hex(" "),
            )
        )
    same_layout = left_sections == right_sections
    return dict(
        instructionExact=bool(equality),
        allocatedSectionsEqual=same_layout,
        exact=bool(equality and same_layout),
        ranges=spans,
        instructions=instructions,
        preview=preview,
        originalBytes=sum(len(s[0]) for s in left.values()),
        candidateBytes=sum(len(s[0]) for s in right.values()),
        originalSha=digest(original),
        candidateSha=digest(candidate),
    )


def compare_units(original, candidate, units):
    names = {unit["name"] for unit in units}
    with original.open("rb") as left_file, candidate.open("rb") as right_file:
        left, right = ELFFile(left_file), ELFFile(right_file)
        targets = {}
        for name in (".dynsym", ".symtab"):
            table = right.get_section_by_name(name)
            if table is not None:
                for sym in table.iter_symbols():
                    if (
                        sym.name in names
                        and sym["st_info"]["type"] == "STT_FUNC"
                        and sym["st_size"]
                    ):
                        targets[sym.name] = (sym["st_value"], sym["st_size"])

        def region(elf, stream, addr, size):
            off = next(elf.address_offsets(addr, size), None)
            if off is None:
                return None
            stream.seek(off)
            return stream.read(size)

        rows = []
        for u in units:
            addr, size = u["address"], u["size"]
            target = targets.get(u["name"])
            old = region(left, left_file, addr, size)
            new = region(right, right_file, *target) if target else None
            rows.append(
                dict(
                    name=u["name"],
                    address=hex(addr),
                    candidateAddress=hex(target[0]) if target else None,
                    originalBytes=size,
                    candidateBytes=len(new) if new is not None else 0,
                    encodingEqual=old is not None and old == new,
                )
            )
        return rows
