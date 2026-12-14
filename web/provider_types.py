"""Look up incomplete external C++ bases through ELF RTTI exports and provider DWARF."""

from collections import defaultdict
import re
import shutil
import subprocess

from elftools.elf.elffile import ELFFile
from elftools.common.exceptions import ELFError

from forensics import streaming
from dwarf_header_gen import RECORDS, attribute, scope, spelling


def qualified(die):
    parts = []
    while die and die.tag != "DW_TAG_compile_unit":
        if die.tag in RECORDS or die.tag == "DW_TAG_namespace":
            parts.append(spelling(die))
        die = die.get_parent()
    return "::".join(reversed(parts))


def type_name(die):
    if not die:
        return "void"
    if spelling(die):
        parent = die.get_parent()
        return "::".join(filter(None, [qualified(parent), spelling(die)]))
    inner = die.get_DIE_from_attribute("DW_AT_type") if "DW_AT_type" in die.attributes else None
    return type_name(inner) + {
        "DW_TAG_pointer_type": " *",
        "DW_TAG_reference_type": " &",
        "DW_TAG_const_type": " const",
        "DW_TAG_volatile_type": " volatile",
    }.get(die.tag, "")


def record(die):
    def target(d):
        return d.get_DIE_from_attribute("DW_AT_type") if "DW_AT_type" in d.attributes else None

    row = dict(name=qualified(die), size=attribute(die, "byte_size"), bases=[], fields=[], methods=[])
    for child in die.iter_children():
        if child.tag == "DW_TAG_inheritance":
            row["bases"].append(
                dict(type=type_name(target(child)), offset=attribute(child, "data_member_location"))
            )
        elif child.tag == "DW_TAG_member":
            row["fields"].append(
                dict(
                    name=spelling(child),
                    type=type_name(target(child)),
                    offset=attribute(child, "data_member_location"),
                )
            )
        elif child.tag == "DW_TAG_subprogram":
            row["methods"].append(
                dict(
                    name=spelling(child),
                    linkage=attribute(child, "linkage_name", b"").decode(errors="replace"),
                    returns=type_name(target(child)),
                    virtual=attribute(child, "virtuality", 0),
                    slotExpression=attribute(child, "vtable_elem_location"),
                    parameters=[
                        type_name(target(c))
                        for c in child.iter_children()
                        if c.tag == "DW_TAG_formal_parameter"
                    ],
                )
            )
    return row


def collect(original, roots):
    with original.open("rb") as f:
        elf = ELFFile(f)
        if not elf.has_dwarf_info(strict=True):
            return []
        symbols = elf.get_section_by_name(".dynsym")
        undefined = (
            {s.name for s in symbols.iter_symbols() if s["st_shndx"] == "SHN_UNDEF"} if symbols else set()
        )
        if not any(n.startswith("_ZTI") for n in undefined):
            return []
        required = {}
        for cu in streaming.compilation_units(elf.get_dwarf_info(follow_links=False)):
            for die in cu.iter_DIEs():
                if die.tag != "DW_TAG_inheritance":
                    continue
                parent = die.get_DIE_from_attribute("DW_AT_type")
                if not attribute(parent, "declaration") or scope(parent) is None:
                    continue
                names = [*scope(parent), spelling(parent)]
                if not all(re.fullmatch(r"[A-Za-z_]\w*", n, re.ASCII) for n in names):
                    continue
                encoded = "".join(str(len(n)) + n for n in names)
                symbol = "_ZTI" + ("N" + encoded + "E" if len(names) > 1 else encoded)
                if symbol in undefined:
                    required[symbol] = (names, record(die.get_parent()))
    if not required:
        return []
    providers = defaultdict(set)
    for root in set(roots):
        for path in root.glob("*.so*"):
            if not path.is_file() or path == original:
                continue
            try:
                with path.open("rb") as f:
                    elf = ELFFile(f)
                    strings = elf.get_section_by_name(".dynstr")
                    if not strings:
                        continue
                    data = strings.data()
                    needles = {n for n in required if b"\0" + n.encode() + b"\0" in data}
                    if needles:
                        table = elf.get_section_by_name(".dynsym")
                        for sym in table.iter_symbols() if table else ():
                            if sym.name in needles and sym["st_shndx"] != "SHN_UNDEF":
                                providers[sym.name].add(path.resolve())
            except ELFError:
                continue
    tool = shutil.which("llvm-dwarfdump") or shutil.which("dwarfdump")
    evidence = []
    for symbol, (names, derived) in required.items():
        matches = providers[symbol]
        item = dict(rtti=symbol, derived=derived, providers=sorted(p.name for p in matches))
        evidence.append(item)
        if len(matches) != 1 or not tool:
            continue
        (path,) = matches
        dump = subprocess.run(
            [tool, "--name=" + names[-1], path], capture_output=True, text=True, timeout=120
        )
        if dump.returncode:
            continue
        offsets = [
            int(m[1], 16)
            for m in re.finditer(
                r"(?m)^0x([\da-fA-F]+): DW_TAG_(?:structure|class)_type\n((?:[ \t]+DW_AT_[^\n]+\n)*)",
                dump.stdout,
            )
            if "DW_AT_byte_size" in m[2]
        ]
        with path.open("rb") as f:
            dwarf = ELFFile(f).get_dwarf_info(follow_links=False)
            for offset in offsets:
                die = dwarf.get_DIE_from_refaddr(offset)
                if qualified(die) != "::".join(names):
                    continue
                found, pending = {}, [die]
                while pending:
                    base = pending.pop()
                    if qualified(base) in found:
                        continue
                    found[qualified(base)] = record(base)
                    pending.extend(
                        c.get_DIE_from_attribute("DW_AT_type")
                        for c in base.iter_children()
                        if c.tag == "DW_TAG_inheritance"
                    )
                item["definitions"] = list(found.values())
                break
    return evidence
