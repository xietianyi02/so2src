"""Read a self-contained XZ MiniDebugInfo symbol catalogue.

These supplemental identities are evidence for generation only. The
original function keys, spans, export bindings and verification inputs
are determined independently. Never follow an external debug link.
"""

from io import BytesIO
import lzma

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, Mnemonic


def build_id(elf):
    note = elf.get_section_by_name(".note.gnu.build-id")
    if note and note["sh_type"] == "SHT_NOTE":
        values = {n["n_desc"] for n in note.iter_notes()
                  if n["n_type"] == "NT_GNU_BUILD_ID" and n["n_name"] == "GNU"}
        if len(values) == 1:
            return next(iter(values))


def symbols(outer):
    packed = outer.get_section_by_name(".gnu_debugdata")
    if (not packed or packed["sh_type"] != "SHT_PROGBITS" or packed["sh_flags"] & 0x800
            or packed["sh_size"] > (32 << 20)):
        return {}
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=128 << 20)
    raw = decoder.decompress(packed.data(), max_length=64 << 20)
    if not decoder.eof or decoder.unused_data:
        return {}
    elf = ELFFile(BytesIO(raw))
    if (elf.elfclass != outer.elfclass or elf.little_endian != outer.little_endian
            or elf["e_machine"] != outer["e_machine"] or elf["e_type"] != outer["e_type"]
            or elf.num_sections() > 65536 or any(s["sh_flags"] & 0x800 for s in elf.iter_sections())):
        return {}
    if (expected := build_id(outer)) and build_id(elf) != expected:
        return {}
    table = elf.get_section_by_name(".symtab")
    if (not table or table["sh_type"] != "SHT_SYMTAB" or table["sh_entsize"] < 16
            or table.num_symbols() > 500000):
        return {}
    bounds = {(s.name, s["sh_addr"], s["sh_size"]) for s in outer.iter_sections() if s["sh_flags"] & 4}
    code = {i: (s["sh_addr"], s["sh_addr"] + s["sh_size"]) for i, s in enumerate(elf.iter_sections())
            if (s.name, s["sh_addr"], s["sh_size"]) in bounds and s["sh_flags"] & 4}
    result = {}
    for symbol in table.iter_symbols():
        index = symbol["st_shndx"]
        start, size = symbol["st_value"], symbol["st_size"]
        if (symbol["st_info"]["type"] != "STT_FUNC" or not size or index not in code
                or not code[index][0] <= start < start+size <= code[index][1]):
            continue
        if 0 < len(symbol.name) <= 4096 and symbol.name.isprintable():
            result.setdefault((start, size), set()).add((symbol.name, symbol["st_info"]["bind"]))
    return result


def enrich(original, info):
    sections = info.get("elfFingerprint", {}).get("sections", ())
    if ".gnu_debugdata" not in sections and ".jcr" not in sections:
        return
    try:
        with original.open("rb") as stream:
            elf = ELFFile(stream)
            if ".jcr" in sections and (section := elf.get_section_by_name(".text")):
                text = section.data()
                count = 0
                for unit in info["units"]:
                    offset = unit["address"] - section["sh_addr"]
                    if 0 <= offset < offset + unit["size"] <= len(text):
                        count += sum(1 for ins in Decoder(64, text[offset:offset+unit["size"]])
                                     if ins.mnemonic == Mnemonic.RET and ins.has_rep_prefix)
                info["compilerHints"]["prefixedReturns"] = count
            catalogue = symbols(elf)
    except (EOFError, ELFError, IndexError, KeyError, TypeError, ValueError, OSError, lzma.LZMAError):
        return
    for unit in info["units"]:
        matches = catalogue.get((unit["address"], unit["size"]), ())
        if len(matches) == 1:
            name, binding = next(iter(matches))
            unit["miniSymbol"] = dict(name=name, binding=binding, section=".gnu_debugdata")
