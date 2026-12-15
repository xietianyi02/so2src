"""Build one immutable ELF content index in a short-lived backend process."""
from contextlib import closing
import json
import mmap
import os
from pathlib import Path
import posixpath
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "elf-inspector"))
from native_fields import Inspector
from native_debug import dwarf_info
from forensics.streaming import compilation_units
from elftools.elf.sections import SymbolTableSection


def category(t):
    core = {"header": "header", "programs": "segments", "sections": "sections", "file": "hex"}
    if t["id"] in core:
        return core[t["id"]]
    section = t.get("sectionType")
    if section == "SHT_DYNAMIC" or t["name"].startswith("PT_DYNAMIC"):
        return "dynamic"
    if section in ("SHT_SYMTAB", "SHT_DYNSYM"):
        return "symbols"
    if section in ("SHT_REL", "SHT_RELA", "SHT_RELR"):
        return "relocs"
    return t["kind"] if t["kind"] in ("notes", "strings") else "extra"


def text(value):
    return value.decode("utf8", "replace") if isinstance(value, bytes) else str(value or "")


def attr(die, name, default=None):
    item = die.attributes.get("DW_AT_" + name)
    return item.value if item else default


def source_paths(dwarf, cu, root):
    base = text(attr(root, "comp_dir"))
    name = text(attr(root, "name"))
    if name:
        yield posixpath.normpath(posixpath.join(base, name))
    program = dwarf.line_program_for_CU(cu)
    if program is None:
        return
    dirs = [text(d) for d in program["include_directory"]]
    if program["version"] < 5:
        dirs.insert(0, "")
    for item in program["file_entry"]:
        index = item.dir_index or 0
        directory = dirs[index] if 0 <= index < len(dirs) else ""
        yield posixpath.normpath(posixpath.join(base, directory, text(item.name)))


TYPES = {"DW_TAG_" + tag: name for tag, name in (
    ("class_type", "class"), ("structure_type", "struct"), ("union_type", "union"),
    ("enumeration_type", "enum"), ("typedef", "typedef"))}


def build(db, key, doc):
    manifest = doc.manifest()
    elf = doc.elf
    manifest["entry"] = hex(elf["e_entry"])
    for item in manifest["tables"]:
        item["category"] = category(item)
    warnings = manifest["warnings"]
    executable = [dict(name=t["name"],address=t["virtualAddress"],size=t["sectionSize"])
                  for t in manifest["tables"] if int(t.get("flags","0"),16) & 4]
    deps = []
    try:
        dynamic = elf.get_section_by_name(".dynamic")
        if dynamic:
            deps = [tag.needed for tag in dynamic.iter_tags("DT_NEEDED")]
    except Exception as exc:
        warnings.append("动态依赖 · "+str(exc))
    manifest["facts"] = dict(arch=elf.get_machine_arch(),kind=elf["e_type"],bits=elf.elfclass,
                             sectionCount=len(doc.sections),segments=elf.num_segments(),
                             sections=executable,deps=deps)
    # Union of indexed file regions, excluding the synthetic whole-file view.
    gaps = []
    end = 0
    for start,stop in sorted((r.start,r.end) for r in doc.regions.values() if r.key!="file" and r.size):
        if start>end:
            gaps.append([end,start])
        end = max(end,stop)
    if end<len(doc.data):
        gaps.append([end,len(doc.data)])
    manifest["gaps"] = gaps
    manifest["regionBytes"] = len(doc.data)-sum(stop-start for start,stop in gaps)
    batch = []

    def flush(stage):
        with db:
            db.executemany("INSERT INTO items VALUES(?,?,?,?,?,?,?,?,?)", batch)
            batch.clear()
            db.execute("UPDATE results SET manifest=?,stage=?,revision=revision+1 WHERE hash=?",
                       (json.dumps(manifest, ensure_ascii=False), stage, key))

    def record(mode, name, kind, table, state, offset, details, stage):
        batch.append((key, mode, name, kind, table, state, offset,
                      json.dumps(details, ensure_ascii=False), name.casefold()))
        if len(batch) >= 4096:
            flush(stage)

    flush("读取符号表")
    for i in range(elf.num_sections()):
        if doc.sections[i].sh_type not in ("SHT_DYNSYM", "SHT_SYMTAB"):
            continue
        try:
            table = elf.get_section(i)
            if not isinstance(table, SymbolTableSection):
                continue
            for n, sym in enumerate(table.iter_symbols()):
                section = sym["st_shndx"]
                state = "已定义"
                if section in (0, "SHN_UNDEF"):
                    state = "未定义" if n else "保留项"
                elif section == "SHN_COMMON":
                    state = "暂定定义"
                if isinstance(section, int) and "s"+str(section) in doc.regions:
                    section = doc.regions["s"+str(section)].name
                offset = table["sh_offset"] + n * table["sh_entsize"]
                record("symbols", sym.name, str(sym["st_info"].type).removeprefix("STT_"),
                       table.name, state, offset,
                       dict(size=sym["st_size"], value=hex(sym["st_value"]), section=section,
                            binding=str(sym["st_info"].bind).removeprefix("STB_"),
                            visibility=str(sym["st_other"].visibility).removeprefix("STV_"),
                            target="s"+str(i), relative=n * table["sh_entsize"]),
                       f"{table.name} · {n+1} / {table.num_symbols()}")
        except Exception as exc:
            warnings.append(f"符号表 [{i}] · {exc}")
    flush("读取 DWARF 编译单元")
    if not elf.has_dwarf_info(strict=True):
        return
    try:
        # Avoid copying all debug sections for a linked, uncompressed shared object.
        copy_sections = elf["e_type"]=="ET_REL" or any(
            r.name.startswith(".zdebug") or (r.name.startswith(".debug") and r.kind=="compressed")
            for r in doc.regions.values())
        dwarf = elf.get_dwarf_info(follow_links=False) if copy_sections else dwarf_info(doc)
        section = dwarf.debug_info_sec
        target = next((r.key for r in doc.regions.values() if r.name == section.name), None)
        seen = set()
        for i, cu in enumerate(compilation_units(dwarf)):
            stage = f"DWARF · 编译单元 {i+1} · {cu.cu_offset*100//max(1,section.size)}%"
            root = cu.get_top_DIE()
            try:
                for path in source_paths(dwarf, cu, root):
                    if path not in seen:
                        seen.add(path)
                        record("sources", path, "", "", "", 0, {}, stage)
            except Exception as exc:
                if len(warnings) < 30:
                    warnings.append(f"行号表 {i+1} · {exc}")
            for die in cu.iter_DIEs():
                kind = TYPES.get(die.tag)
                if not kind or not (name := text(attr(die, "name"))):
                    continue
                members = []
                for child in die.iter_children():
                    if child.tag in ("DW_TAG_member", "DW_TAG_enumerator", "DW_TAG_inheritance"):
                        value = attr(child, "data_member_location", attr(child, "const_value"))
                        members.append([text(attr(child, "name")), value if isinstance(value, int) else None])
                state = "声明" if attr(die, "declaration") else "定义"
                record("types", name, kind, section.name, state, section.global_offset + die.offset,
                       dict(size=attr(die, "byte_size"), members=members, relative=die.offset,
                            target=target if target and doc.regions[target].kind == "dwarf" else None), stage)
            if i % 32 == 0:
                flush(stage)
    except Exception as exc:
        warnings.append("DWARF · " + str(exc))
    flush("保存结果")


if __name__ == "__main__":
    database, key, path = sys.argv[1:]
    if hasattr(os, "nice"):
        os.nice(5)
    with closing(sqlite3.connect(database, timeout=30)) as db, open(path, "rb") as stream:
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            build(db, key, Inspector(data))
