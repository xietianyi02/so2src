"""Conservative precondition for the graph link milestone, independent of search scores."""

from collections import Counter

import elf_verify
from elftools.elf.elffile import ELFFile
from init_evidence import Addresses
from stage_runtime import read_json


def startup_paths(elf):
    """Resolve ordered startup targets independent of their load addresses."""
    index = Addresses(elf)
    paths = []
    width = elf.elfclass // 8
    for i, section in enumerate(index.image.sections):
        kind = section["sh_type"]
        if kind == "SHT_DYNAMIC":
            for tag in section.iter_tags():
                if tag.entry.d_tag in ("DT_INIT", "DT_FINI"):
                    paths.append((tag.entry.d_tag, sorted(index.symbols[tag.entry.d_ptr])))
        if kind not in ("SHT_INIT_ARRAY", "SHT_FINI_ARRAY", "SHT_PREINIT_ARRAY"):
            continue
        data = index.image.data(i)
        if len(data) % width:
            return None
        for offset in range(0, len(data), width):
            rel = index.image.relocations[None].get(section["sh_addr"] + offset)
            if not rel:
                addr = int.from_bytes(data[offset : offset + width], "little" if elf.little_endian else "big")
            elif rel.kind == 8:  # R_X86_64_RELATIVE
                addr = rel.addend
            elif rel.kind == 1:  # R_X86_64_64
                addr = rel.value + rel.addend
            else:
                return None
            paths.append((kind, sorted(index.symbols[addr])))
    return paths if all(names for _, names in paths) else None


def inventory(path):
    """Count definitions (including local duplicates), imports and initializer slots."""
    definitions, imports = Counter(), Counter()
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
        for symbol in table.iter_symbols() if table else ():
            kind = symbol["st_info"]["type"]
            if not symbol.name:
                continue
            if symbol["st_shndx"] == "SHN_UNDEF":
                imports[symbol.name] += 1
            elif kind in ("STT_FUNC", "STT_OBJECT", "STT_TLS"):
                definitions[kind, symbol.name] += 1
        return definitions, imports, startup_paths(elf)


def check(work, out, selected, info):
    reasons = []
    original = work / "original.so"
    candidate = out / "candidate.so"
    graph = read_json(work / "dependency-graph.json")
    if graph.get("pendingFunctions"):
        reasons.append("pending-functions")
    if not selected or Counter(selected) != Counter(u.get("key", u["name"]) for u in info["units"]):
        reasons.append("incomplete-source")
    if reasons:
        return reasons
    # A successful shared-object link alone may still have unresolved references.
    left, imports, startup = inventory(original)
    right, actual, emitted = inventory(candidate)
    if left - right:
        reasons.append("missing-definitions")
    if right - left:
        reasons.append("extra-definitions")
    if actual - imports:
        reasons.append("undeclared-imports")
    if startup is None or emitted != startup:
        reasons.append("initialization-coverage")
    if Counter(u["name"] for u in elf_verify.inspect(candidate)["units"]) != Counter(
        u["name"] for u in info["units"]
    ):
        reasons.append("function-coverage")
    return reasons
