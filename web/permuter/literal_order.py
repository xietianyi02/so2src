"""Order source literals in a Clang/LLD build without changing their uses."""
import ast
import json

from elftools.elf.elffile import ELFFile

import link_gc
from source_batches import descendants, parse


def _spellings(part):
    values = set()
    for node in descendants(parse(part, "c++"), "string_literal"):
        if not node.text.startswith(b'"'):
            continue
        try:
            value = ast.literal_eval(node.text.decode("ascii")).encode("ascii")
        except (ValueError, SyntaxError, UnicodeError, AttributeError):
            continue
        if all(32 <= c < 127 or c in b"\t\n\r" for c in value):
            values.add(value)
    return values


def _pool(obj, part):
    # Restrict the ranking to one mergeable, byte-sized string section. Every
    # item must already have both an input spelling and a compiler-emitted use.
    pools = [s for s in obj.iter_sections() if s.name.startswith(".rodata.str") and s["sh_flags"] & 0x37 == 0x32]
    if len(pools) != 1 or pools[0]["sh_entsize"] != 1 or not 0 < pools[0]["sh_size"] <= 1 << 19:
        return
    payload = pools[0].data()
    strings = payload[:-1].split(b"\0")
    if (not payload.endswith(b"\0") or len(strings) < 2 or len(set(strings)) != len(strings)
            or not set(strings) <= _spellings(part)):
        return
    return len(payload), set(strings)


def _rank(original, obj, part):
    sec = original.get_section_by_name(".rodata")
    pool = _pool(obj, part)
    if not sec or not pool:
        return
    string_size, values = pool
    prefix = bytearray()
    for s in obj.iter_sections():
        if s.name.startswith(".rodata.cst"):
            align = max(1, s["sh_addralign"])
            size = s["sh_size"]
            if size + len(prefix) + align > 1 << 20:
                return
            raw = s.data()
            if s["sh_flags"] & 0x30 == 0x10:
                # LLD merges equal elements, even when the compiler used
                # distinct labels for the same vector constant.
                step = s["sh_entsize"]
                if step not in (1, 2, 4, 8, 16, 32, 64) or size % step:
                    return
                raw = b"".join(dict.fromkeys(raw[i:i+step] for i in range(0, size, step)))
            prefix.extend(bytes(-len(prefix) % align))
            prefix.extend(raw)
    start = len(prefix)
    end = start + string_size
    contents = sec.data()
    region = contents[start:end]
    if len(region) != string_size or not region.endswith(b"\0"):
        return
    rows = region[:-1].split(b"\0")
    if len(rows) != len(values) or set(rows) != values:
        return
    # LLD orders elements within each merge bucket by first use. A private
    # pointer array supplies that ordering; --gc-sections drops the array.
    header = [
        "#pragma once", "#ifdef SO2SRC_DEFINE_LITERALS",
        "// Preserve first-use order of the existing string literals at compile time.",
        "__attribute__((used)) static const char *const so2src_literal_order[] = {",
        *["    " + json.dumps(v.decode("ascii")) + "," for v in rows],
        "};", "#endif", "",
    ]
    return "\n".join(header), sec["sh_addr"] + end, bool(prefix) and contents.startswith(prefix)


def proposal(original, folder, tu, part, config, old):
    layout = config["layout"]
    wildcard = "*(.rodata .rodata.*)"
    script = layout.get("linkScript", "")
    if (layout.get("pool") or script.count(wildcard) != 1 or "--gc-sections" not in config["ldflags"]
            or "-fdata-sections" not in config["flags"] or "so2src_literal_order" in part):
        return
    with original.open("rb") as a, (folder / tu["object"]).open("rb") as b:
        obj = ELFFile(b)
        rank = _rank(ELFFile(a), obj, part)
        sections = {s.name for s in obj.iter_sections() if s.name.startswith(".rodata.")
                    and s["sh_flags"] & 0x37 == 2 and link_gc.SECTION.fullmatch(s.name)}
    if not rank:
        return
    header, end, keep = rank
    placement = ("KEEP(*(.rodata.cst*))" if keep else "*(.rodata.cst*)") + " *(.rodata.str*) "
    named = old["order"].get(".rodata", [])
    if named:
        first, symbol = named[0]
        if not end <= first < end + 64 or first >= 1 << 30:
            return
        placement += f". = MAX(., {first:#x}); "
        if symbol.startswith("_ZTS"):
            placement += "*(.rodata._ZTS*) "
        else:
            for _, name in named:
                if ".rodata." + name in sections:
                    placement += f"*(.rodata.{name}) "
    order = {k: v for k, v in layout.get("order", {}).items() if k != ".rodata"}
    return dict(config, layout=dict(layout, pool=header, order=order,
                                   linkScript=script.replace(wildcard, placement + wildcard)))
