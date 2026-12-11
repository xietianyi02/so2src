"""Page through an ELF file by physical byte offset. Used by HTTP and the agent CLI."""

import argparse
from dataclasses import dataclass
import json
import mmap
from pathlib import Path
import sys

from elftools.elf.descriptions import (
    describe_dt_flags,
    describe_dt_flags_1,
    describe_p_flags,
    describe_reloc_type,
    describe_sh_flags,
)
from elftools.elf.elffile import ELFFile

from dwarf_fields import instruction_engine
from native_debug import dwarf_records, frame_records, instruction_records


@dataclass
class Region:
    key: str
    name: str
    start: int
    size: int
    kind: str
    header: object = None
    stride: int = 0
    layout: object = None

    @property
    def end(self):
        return self.start + self.size


STRUCTURES = {
    "SHT_SYMTAB": "Elf_Sym",
    "SHT_DYNSYM": "Elf_Sym",
    "SHT_REL": "Elf_Rel",
    "SHT_RELA": "Elf_Rela",
    "SHT_DYNAMIC": "Elf_Dyn",
    "SHT_GNU_versym": "Elf_Versym",
    "SHT_SUNW_syminfo": "Elf_Sunw_Syminfo",
}
WORDS = {
    "SHT_GROUP": ("section_index", 4),
    "SHT_SYMTAB_SHNDX": ("section_index", 4),
    "SHT_INIT_ARRAY": ("init_function", 0),
    "SHT_FINI_ARRAY": ("fini_function", 0),
    "SHT_PREINIT_ARRAY": ("preinit_function", 0),
    "SHT_RELR": ("relr", 0),
}
DWARF = {
    ".debug_info",
    ".debug_line",
    ".debug_ranges",
    ".debug_loc",
    ".debug_abbrev",
    ".debug_aranges",
    ".debug_addr",
    ".debug_str_offsets",
    ".debug_rnglists",
    ".debug_loclists",
}


def display(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, int):
        return str(value)
    if hasattr(value, "items"):
        return " / ".join(str(v) for _, v in value.items())
    return str(value)


class Inspector:
    def __init__(self, data):
        self.data = data
        self.elf = ELFFile(data)
        self.structs = self.elf.structs
        self.order = "little" if self.elf.little_endian else "big"
        self.word = self.elf.elfclass // 8
        self.regions = {}
        self.sections = []
        self.version_layouts = {}
        self.relr_base = {}
        self.warnings = []
        self.add(
            "header",
            "ELF Header",
            0,
            self.structs.Elf_Ehdr.sizeof(),
            "struct",
            layout=self.structs.Elf_Ehdr,
        )
        for key, name, prefix, count, layout in (
            ("programs", "Program Headers", "ph", self.elf.num_segments(), self.structs.Elf_Phdr),
            ("sections", "Section Headers", "sh", self.elf.num_sections(), self.structs.Elf_Shdr),
        ):
            base = self.elf["e_" + prefix + "off"]
            stride = self.elf["e_" + prefix + "entsize"]
            if count and (stride < layout.sizeof() or base + count * stride > len(data)):
                raise ValueError(f"{name} exceeds file bounds or has invalid entry size")
            if count:
                self.add(key, name, base, count * stride, "struct", stride=stride, layout=layout)
        self._index_sections()
        self._index_segments()
        self.add("file", "全文件原始字节", 0, len(data), "raw")

    def add(self, key, name, start, size, kind, **kwargs):
        region = Region(key, name, start, size, kind, **kwargs)
        self.regions[key] = region
        return region

    def _index_sections(self):
        if "sections" not in self.regions:
            return
        table = self.regions["sections"]
        for i in range(table.size // table.stride):
            at = table.start + i * table.stride
            self.sections.append(table.layout.parse(self.data[at : at + table.layout.sizeof()]))
        names = self.elf.get_shstrndx()
        for i, header in enumerate(self.sections):
            name = self.string(names, header.sh_name) if names else ""
            kind = header.sh_type
            base, size = header.sh_offset, header.sh_size
            if kind in ("SHT_NULL", "SHT_NOBITS"):
                size = 0
            if size and (base > len(self.data) or size > len(self.data) - base):
                self.warnings.append(f"[{i}] {name} 超出文件范围")
                continue
            layout = getattr(self.structs, STRUCTURES.get(kind, ""), None)
            if not size:
                mode = "empty"
            elif header.sh_flags & 0x800:
                mode = "compressed"
            elif layout:
                mode = "struct"
            elif kind in WORDS or name in (".got", ".got.plt", ".jcr"):
                mode = "words"
            elif (
                kind == "SHT_STRTAB"
                or name in (".debug_str", ".debug_line_str", ".comment")
                or (header.sh_flags & 0x20 and header.sh_entsize == 1)
            ):
                mode = "strings"
            elif kind == "SHT_NOTE":
                mode = "notes"
            elif kind in ("SHT_HASH", "SHT_GNU_HASH"):
                mode = "hash"
            elif name == ".gnu_debuglink":
                mode = "debuglink"
            elif (
                name in (".eh_frame", ".debug_frame", ".eh_frame_hdr")
                and self.elf["e_type"] != "ET_REL"
            ):
                mode = "frames"
            elif kind in ("SHT_GNU_verdef", "SHT_GNU_verneed"):
                mode = "versions"
            elif name in DWARF and self.elf["e_type"] != "ET_REL":
                mode = "dwarf"
            elif kind == "SHT_PROGBITS" and header.sh_flags & 4 and instruction_engine(self.elf):
                mode = "instructions"
            else:
                mode = "raw"
            self.add(
                f"s{i}",
                name or f"Section #{i}",
                base,
                size,
                mode,
                header=header,
                stride=header.sh_entsize,
                layout=layout,
            )

    def _index_segments(self):
        table = self.regions.get("programs")
        if not table:
            return
        for i in range(table.size // table.stride):
            at = table.start + i * table.stride
            p = table.layout.parse(self.data[at : at + table.layout.sizeof()])
            if not p.p_filesz:
                continue
            if p.p_offset + p.p_filesz > len(self.data):
                self.warnings.append(f"Program #{i} 超出文件范围")
                continue
            if p.p_type == "PT_DYNAMIC":
                self.add(
                    f"p{i}",
                    f"PT_DYNAMIC [{i}]",
                    p.p_offset,
                    p.p_filesz,
                    "struct",
                    layout=self.structs.Elf_Dyn,
                )
            elif p.p_type in ("PT_NOTE", "PT_INTERP"):
                self.add(
                    f"p{i}",
                    f"{p.p_type} [{i}]",
                    p.p_offset,
                    p.p_filesz,
                    "notes" if p.p_type == "PT_NOTE" else "strings",
                )

    def string(self, index, offset):
        if not 0 <= index < len(self.sections):
            return ""
        h = self.sections[index]
        if h.sh_type != "SHT_STRTAB" or not 0 <= offset < h.sh_size:
            return ""
        start = h.sh_offset + offset
        stop = min(h.sh_offset + h.sh_size, len(self.data), start + 4096)
        end = self.data.find(b"\0", start, stop)
        return display(self.data[start : end if end >= 0 else stop]) + ("…" if end < 0 else "")

    def uint(self, at, n):
        return int.from_bytes(self.data[at : at + n], self.order)

    def manifest(self):
        tables = []
        for r in self.regions.values():
            item = dict(
                id=r.key,
                name=r.name,
                offset=r.start,
                size=r.size,
                kind=r.kind,
                stride=r.stride or (r.layout.sizeof() if r.layout else 0),
            )
            if r.header is not None:
                item.update(
                    sectionType=r.header.sh_type,
                    sectionSize=r.header.sh_size,
                    virtualAddress=hex(r.header.sh_addr),
                    flags=hex(r.header.sh_flags),
                )
            tables.append(item)
        return dict(
            size=len(self.data),
            bits=self.elf.elfclass,
            byteOrder=self.order,
            machine=self.elf["e_machine"],
            warnings=self.warnings,
            tables=tables,
        )

    def _struct_record(self, r, at):
        layout = r.layout
        width = layout.sizeof()
        stride = r.stride or width
        if (at - r.start) % stride or width > stride or at + stride > r.end:
            raise ValueError("偏移或条目长度不符合结构布局")
        value = layout.parse(self.data[at : at + width])
        fields = []
        title = f"{layout.name} [{(at-r.start)//stride}]"

        def unpack(schema, values, pos):
            for field in schema.subcons:
                n, key = field.sizeof(), field.name
                if not n:
                    continue
                if key == "e_ident":
                    unpack(field, values[key], pos)
                else:
                    val = values[key] if key else self.data[pos : pos + n].hex()
                    fields.append((key or "EI_PAD", pos, n, val))
                    if key == "st_info":
                        fields.extend((f"st_info.{k}", pos, n, v) for k, v in val.items())
                    elif key == "st_other":
                        byte = self.data[pos]
                        visibility = ("STV_DEFAULT", "STV_INTERNAL", "STV_HIDDEN", "STV_PROTECTED")[
                            byte & 3
                        ]
                        fields[-1] = (key, pos, n, hex(byte))
                        fields.append(("st_other.visibility", pos, n, visibility))
                    elif key == "r_info":
                        sym, typ = value.r_info_sym, value.r_info_type
                        if self.word == 8:
                            sym_at = pos + (4 if self.elf.little_endian else 0)
                            type_at = pos + (0 if self.elf.little_endian else 4)
                        else:
                            sym_at = pos + (1 if self.elf.little_endian else 0)
                            type_at = pos + (0 if self.elf.little_endian else 3)
                        fields.extend(
                            [
                                ("R_SYM", sym_at, 4 if self.word == 8 else 3, sym),
                                (
                                    "R_TYPE",
                                    type_at,
                                    4 if self.word == 8 else 1,
                                    f"{typ} · {describe_reloc_type(typ, self.elf)}",
                                ),
                            ]
                        )
                    elif key == "sh_flags":
                        fields[-1] = (key, pos, n, f"{val:#x} {describe_sh_flags(val)}")
                    elif key == "p_flags":
                        fields[-1] = (key, pos, n, f"{val:#x} {describe_p_flags(val)}")
                pos += n

        unpack(layout, value, at)
        if r.key == "sections":
            idx = (at - r.start) // stride
            section = self.regions.get(f"s{idx}")
            if section:
                title = f"[{idx}] {section.name}"
        elif r.key == "programs":
            title = f"[{(at-r.start)//stride}] {value.p_type}"
        if r.header is not None:
            if layout is self.structs.Elf_Sym:
                title = self.string(r.header.sh_link, value.st_name) or title
            elif layout in (self.structs.Elf_Rel, self.structs.Elf_Rela):
                link = r.header.sh_link
                if 0 <= link < len(self.sections):
                    sym = self.sections[link]
                    idx = value.r_info_sym
                    if (
                        sym.sh_entsize >= self.structs.Elf_Sym.sizeof()
                        and idx < sym.sh_size // sym.sh_entsize
                    ):
                        name_at = sym.sh_offset + idx * sym.sh_entsize
                        symbol = self.string(sym.sh_link, self.uint(name_at, 4))
                        if symbol:
                            title += " · " + symbol
            elif layout is self.structs.Elf_Versym:
                val = self.uint(at, 2)
                fields.extend(
                    [
                        ("version_index", at, 2, val & 0x7FFF),
                        ("version_hidden", at, 2, bool(val & 0x8000)),
                    ]
                )
            elif layout is self.structs.Elf_Dyn:
                title = str(value.d_tag)
                if title in ("DT_NEEDED", "DT_SONAME", "DT_RUNPATH", "DT_RPATH"):
                    title += " · " + self.string(r.header.sh_link, value.d_val)
                if title in ("DT_FLAGS", "DT_FLAGS_1"):
                    flags = describe_dt_flags if title == "DT_FLAGS" else describe_dt_flags_1
                    fields.append((title, at + self.word, self.word, flags(value.d_val)))
        if stride > width:
            fields.append(("entry_tail", at + width, stride - width, "条目附加字节"))
        return at + stride, title, fields

    def _word_record(self, r, at):
        name, width = WORDS.get(r.header.sh_type, ("pointer", self.word))
        width = width or self.word
        stride = r.stride or width
        if stride != width or (at - r.start) % width or at + width > r.end:
            raise ValueError("指针或索引条目不完整")
        value = self.uint(at, width)
        if r.header.sh_type == "SHT_GROUP" and at == r.start:
            name = "group_flags"
        fields = [(name, at, width, hex(value))]
        if name == "relr":
            if value & 1:
                base = self.relr_base.get(at)
                if base is None:
                    p = at - width
                    while p >= r.start and self.uint(p, width) & 1:
                        p -= width
                    if p < r.start:
                        raise ValueError("RELR 位图之前没有基地址")
                    bitmaps = (at - p) // width - 1
                    base = self.uint(p, width) + width + bitmaps * (width * 8 - 1) * width
                addresses = [
                    hex(base + (bit - 1) * width)
                    for bit in range(1, 8 * width)
                    if value & (1 << bit)
                ]
                fields.append(("relocation_addresses", at, width, ", ".join(addresses)))
                self.relr_base[at + width] = base + (8 * width - 1) * width
            else:
                self.relr_base[at + width] = value + width
        return at + width, name, fields

    def _hash_record(self, r, at):
        gnu = r.header.sh_type == "SHT_GNU_HASH"
        names = (
            ["nbuckets", "symoffset", "bloom_size", "bloom_shift"] if gnu else ["nbucket", "nchain"]
        )
        header_end = r.start + 4 * len(names)
        if header_end > r.end:
            raise ValueError("哈希表头已截断")
        if at == r.start:
            return (
                header_end,
                "Hash header",
                [(name, at + 4 * i, 4, self.uint(at + 4 * i, 4)) for i, name in enumerate(names)],
            )
        bloom_end = header_end + (self.uint(r.start + 8, 4) * self.word if gnu else 0)
        bucket_end = bloom_end + self.uint(r.start, 4) * 4
        if at < bloom_end:
            name, base, width = "bloom", header_end, self.word
        elif at < bucket_end:
            name, base, width = "bucket", bloom_end, 4
        else:
            name, base, width = "chain", bucket_end, 4
        if at < base or (at - base) % width or at + width > r.end or bucket_end > r.end:
            raise ValueError("哈希数组偏移或长度无效")
        return (
            at + width,
            f"{name}[{(at-base)//width}]",
            [(name, at, width, hex(self.uint(at, width)))],
        )

    def _note_record(self, r, at):
        if at + 12 > r.end:
            raise ValueError("Note 头已截断")
        ns, ds, typ = (self.uint(at + i, 4) for i in (0, 4, 8))
        name = at + 12
        align = 8 if r.header is not None and r.header.sh_addralign == 8 else 4
        aligned = lambda p: r.start + ((p - r.start + align - 1) // align) * align
        desc = aligned(name + ns)
        end = aligned(desc + ds)
        if desc + ds > r.end:
            raise ValueError("Note 数据已截断")
        end = min(end, r.end)
        owner = display(self.data[name : name + min(ns, 256)]).rstrip("\0")
        fields = [
            ("n_namesz", at, 4, ns),
            ("n_descsz", at + 4, 4, ds),
            ("n_type", at + 8, 4, typ),
            ("name", name, ns, owner),
        ]
        if desc > name + ns:
            fields.append(("name_padding", name + ns, desc - name - ns, "对齐填充"))
        fields.append(("desc", desc, ds, "描述数据"))
        if owner == "GNU" and typ == 1 and ds == 16:
            fields.extend(
                (key, desc + 4 * i, 4, self.uint(desc + 4 * i, 4))
                for i, key in enumerate(("os", "major", "minor", "patch"))
            )
        if owner == "GNU" and typ == 3:
            fields.append(("build_id", desc, ds, self.data[desc : desc + min(ds, 128)].hex()))
        if owner == "GNU" and typ == 5:
            pos = desc
            while pos < desc + ds:
                if pos + 8 > desc + ds:
                    raise ValueError("GNU property 头已截断")
                length = self.uint(pos + 4, 4)
                aligned_end = pos + 8 + ((length + self.word - 1) // self.word) * self.word
                if aligned_end > desc + ds:
                    raise ValueError("GNU property 数据已截断")
                fields.extend(
                    [
                        ("pr_type", pos, 4, hex(self.uint(pos, 4))),
                        ("pr_datasz", pos + 4, 4, length),
                        ("pr_data", pos + 8, length, "GNU 属性值"),
                    ]
                )
                if aligned_end > pos + 8 + length:
                    fields.append(
                        (
                            "pr_padding",
                            pos + 8 + length,
                            aligned_end - pos - 8 - length,
                            "属性对齐填充",
                        )
                    )
                pos = aligned_end
        if end > desc + ds:
            fields.append(("desc_padding", desc + ds, end - desc - ds, "对齐填充"))
        return end, f"{owner} · Note {typ}", fields

    def _version_record(self, r, at):
        definition = r.header.sh_type == "SHT_GNU_verdef"
        main, aux = (
            (self.structs.Elf_Verdef, self.structs.Elf_Verdaux)
            if definition
            else (self.structs.Elf_Verneed, self.structs.Elf_Vernaux)
        )
        prefix = "vd" if definition else "vn"
        # Linkers can place all main records first and their auxiliaries later.
        if r.key not in self.version_layouts:
            layouts = {}
            pos = r.start
            while pos < r.end:
                if pos + main.sizeof() > r.end or pos in layouts:
                    raise ValueError("版本记录越界或重复")
                layouts[pos] = main
                values = main.parse(self.data[pos : pos + main.sizeof()])
                aux_pos = pos + values[prefix + "_aux"]
                for i in range(values[prefix + "_cnt"]):
                    if aux_pos < pos + main.sizeof() or aux_pos + aux.sizeof() > r.end:
                        raise ValueError("版本辅助记录越界")
                    layouts[aux_pos] = aux
                    vals = aux.parse(self.data[aux_pos : aux_pos + aux.sizeof()])
                    step = vals["vda_next" if definition else "vna_next"]
                    if step < aux.sizeof() and i + 1 < values[prefix + "_cnt"]:
                        raise ValueError("版本辅助记录链提前结束")
                    aux_pos += step
                step = values[prefix + "_next"]
                if not step:
                    break
                if step < main.sizeof() or pos + step >= r.end:
                    raise ValueError("版本链偏移无效")
                pos += step
            self.version_layouts[r.key] = layouts
        layouts = self.version_layouts[r.key]
        schema = layouts.get(at)
        if schema is None:
            end = min((p for p in layouts if p > at), default=r.end)
            return end, "未解释的版本表字节", [("raw", at, end - at, "原始字节")]
        item = Region("", "", at, r.end - at, "struct", layout=schema)
        end, title, fields = self._struct_record(item, at)
        annotated = []
        for name, pos, size, value in fields:
            if name in ("vda_name", "vna_name", "vn_file"):
                title = self.string(r.header.sh_link, value) or title
                value = f"{value:#x} · {title}"
            annotated.append((name, pos, size, value))
        return end, title, annotated

    def _record(self, r, at):
        if r.kind == "versions":
            return self._version_record(r, at)
        if r.kind == "struct":
            return self._struct_record(r, at)
        if r.kind == "words":
            return self._word_record(r, at)
        if r.kind == "notes":
            return self._note_record(r, at)
        if r.kind == "hash":
            return self._hash_record(r, at)
        if r.kind == "strings":
            end = self.data.find(b"\0", at, r.end)
            if end < 0:
                raise ValueError("字符串缺少 NUL 终止符")
            value = display(self.data[at : min(end, at + 1024)]) + ("…" if end - at > 1024 else "")
            return end + 1, value or "NUL", [("string", at, end + 1 - at, value)]
        if r.kind == "compressed" and at == r.start:
            layout = self.structs.Elf_Chdr
            return self._struct_record(Region("", "", at, r.size, "struct", layout=layout), at)
        if r.kind == "debuglink" and at == r.start:
            nul = self.data.find(b"\0", at, r.end)
            crc = at + ((nul - at + 4) // 4) * 4
            if nul < 0 or crc + 4 > r.end:
                raise ValueError("GNU debuglink 已截断")
            fields = [("filename", at, nul - at + 1, display(self.data[at : min(nul, at + 1024)]))]
            if crc != nul + 1:
                fields.append(("padding", nul + 1, crc - nul - 1, "对齐填充"))
            fields.append(("crc32", crc, 4, hex(self.uint(crc, 4))))
            return crc + 4, ".gnu_debuglink", fields
        n = min(32, r.end - at)
        return at + n, "原始字节", [("raw", at, n, "未作语义解释")]

    def page(self, key, offset=0, limit=32):
        if not 1 <= limit <= 256:
            raise ValueError("limit 应在 1 至 256 之间")
        r = self.regions.get(key)
        if r is None:
            matches = [region for region in self.regions.values() if region.name == key]
            if len(matches) != 1:
                raise ValueError("表名不存在或不唯一，请使用目录中的表 ID")
            r = matches[0]
        if not 0 <= offset <= r.size:
            raise ValueError("偏移超出所选区域")
        at = r.start + offset
        rows = []
        iterator = None
        if r.kind == "frames":
            iterator = frame_records(self, r, at)
        elif r.kind == "dwarf":
            iterator = dwarf_records(self, r, at)
        elif r.kind == "instructions":
            iterator = instruction_records(self, r, at, limit)
        for _ in range(limit):
            if at >= r.end:
                break
            end, title, fields = next(iterator) if iterator is not None else self._record(r, at)
            if not at < end <= r.end:
                raise ValueError("记录越过区段边界")
            row = dict(title=title, offset=at, size=end - at, fields=[])
            for name, pos, size, value, *reference in fields:
                if pos < at or size < 0 or pos + size > end:
                    raise ValueError(f"{name} 字段范围无效")
                row["fields"].append(
                    dict(
                        name=name,
                        offset=pos,
                        size=size,
                        value=display(value),
                        raw=self.data[pos : pos + min(size, 64)].hex(" "),
                    )
                )
                if reference:
                    target_name, target_offset = reference[0]
                    target = next((x for x in self.regions.values() if x.name == target_name), None)
                    if (
                        target
                        and target.kind not in ("compressed", "empty")
                        and 0 <= target_offset < target.size
                    ):
                        row["fields"][-1]["target"] = dict(
                            table=target.key, name=target.name, offset=target_offset
                        )
            rows.append(row)
            at = end
        return dict(
            table=r.key, offset=offset, next=at - r.start if at < r.end else None, rows=rows
        )


def inspect_file(path, table=None, offset=0, limit=32):
    with open(path, "rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        inspector = Inspector(data)
        return inspector.manifest() if table is None else inspector.page(table, offset, limit)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", type=Path, nargs="+")
    parser.add_argument("--table", help="table ID or unique name from the manifest")
    parser.add_argument(
        "--offset", type=lambda n: int(n, 0), default=0, help="table-relative byte offset"
    )
    parser.add_argument("--limit", type=int, default=32)
    args = parser.parse_args()
    failed = False
    for path in args.files:
        try:
            result = inspect_file(path, args.table, args.offset, args.limit)
        except Exception as exc:
            result = {"error": str(exc)}
            failed = True
        print(json.dumps(dict(file=str(path), **result), ensure_ascii=False))
    sys.exit(int(failed))
