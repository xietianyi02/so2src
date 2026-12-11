"""Bounded DWARF and instruction iterators for the paged file reader."""

from capstone import Cs, CS_ARCH_ARM64, CS_ARCH_X86
from elftools.dwarf.dwarfinfo import DWARFInfo, DebugSectionDescriptor, DwarfConfig

from dwarf_fields import AT_NAMES, FORM_NAMES, TAG_NAMES, display, instruction_engine


def instruction_records(doc, region, at, limit):
    architecture, mode = instruction_engine(doc.elf)
    disasm = Cs(architecture, mode)
    disasm.detail = True
    disasm.skipdata = True
    addr = region.header.sh_addr + at - region.start
    if architecture == CS_ARCH_ARM64 and (at - region.start) % 4:
        raise ValueError("AArch64 指令需要四字节对齐")
    window = doc.data[at : min(region.end, at + 16 * limit + 16)]
    for ins in disasm.disasm(window, addr, count=limit):
        text = (ins.mnemonic + " " + ins.op_str).strip()
        fields = [("instruction" if ins.id else "raw", at, ins.size, text)]
        if ins.id and architecture == CS_ARCH_X86:
            for name, off, size in (
                ("modrm", ins.modrm_offset, 1),
                ("displacement", ins.disp_offset, ins.disp_size),
                ("immediate", ins.imm_offset, ins.imm_size),
            ):
                if off and size and off + size <= ins.size:
                    fields.append((name, at + off, size, hex(doc.uint(at + off, size))))
        at += ins.size
        yield at, f"{ins.address:#x} · {text}", fields
    if at < region.end:
        n = min(region.end - at, 4)
        yield at + n, "未解码字节", [("raw", at, n, "指令不完整或编码未知")]


class SectionStream:
    """pyelftools needs independent seek cursors for sections in one mapping."""

    def __init__(self, data, region):
        self.data, self.start, self.size = data, region.start, region.size
        self.pos = 0

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        pos = (0, self.pos, self.size)[whence] + offset
        if not 0 <= pos <= self.size:
            raise ValueError("DWARF 节内偏移越界")
        self.pos = pos
        return pos

    def read(self, n=-1):
        n = self.size - self.pos if n < 0 else min(n, self.size - self.pos)
        at = self.start + self.pos
        self.pos += n
        return self.data[at : at + n]


def dwarf_info(doc):
    by_name = {r.name: r for r in doc.regions.values() if r.header is not None}
    descriptors = {}
    for name in (
        "debug_info",
        "debug_aranges",
        "debug_abbrev",
        "debug_frame",
        "eh_frame",
        "debug_str",
        "debug_loc",
        "debug_ranges",
        "debug_line",
        "debug_pubtypes",
        "debug_pubnames",
        "debug_addr",
        "debug_str_offsets",
        "debug_line_str",
        "debug_loclists",
        "debug_rnglists",
        "debug_sup",
        "gnu_debugaltlink",
        "debug_types",
    ):
        r = by_name.get("." + name)
        descriptors[name + "_sec"] = (
            None
            if r is None or r.kind == "compressed"
            else DebugSectionDescriptor(
                SectionStream(doc.data, r), r.name, r.start, r.size, r.header.sh_addr
            )
        )
    config = DwarfConfig(doc.elf.little_endian, doc.elf.get_machine_arch(), doc.word)
    return DWARFInfo(config, **descriptors)


class Cursor:
    def __init__(self, doc, pos, end):
        self.doc, self.pos, self.end = doc, pos, end
        self.fields = []

    def take(self, name, n, show=None):
        if n < 0 or self.pos + n > self.end:
            raise ValueError(f"{name} 字段已截断")
        pos = self.pos
        self.pos += n
        value = self.doc.uint(pos, n) if n <= 8 else None
        self.fields.append((name, pos, n, show if show is not None else value))
        return value

    def leb(self, name, signed=False, names=None):
        pos, value = self.pos, 0
        for shift in range(0, 70, 7):
            if self.pos >= self.end:
                break
            b = self.doc.data[self.pos]
            self.pos += 1
            value |= (b & 127) << shift
            if b < 128:
                if signed and b & 64:
                    value -= 1 << (shift + 7)
                self.fields.append((name, pos, self.pos - pos, (names or {}).get(value, value)))
                return value
        raise ValueError(f"{name} 的 LEB128 编码无效")


def length_at(doc, pos, end):
    if pos + 4 > end:
        raise ValueError("DWARF 单元长度已截断")
    length = doc.uint(pos, 4)
    if length == 0xFFFFFFFF and pos + 12 <= end:
        return doc.uint(pos + 4, 8), 12, 8
    if length >= 0xFFFFFFF0:
        raise ValueError("DWARF 单元长度保留值或已截断")
    return length, 4, 4


def abbrev_records(doc, r, at):
    while at < r.end:
        c = Cursor(doc, at, r.end)
        code = c.leb("abbrev_code")
        if code:
            c.leb("tag", names=TAG_NAMES)
            c.take("has_children", 1)
            while True:
                attr = c.leb("attribute", names=AT_NAMES)
                form = c.leb("form", names=FORM_NAMES)
                if not (attr or form):
                    break
                if form == 0x21:
                    c.leb("implicit_const", signed=True)
        at = c.pos
        yield at, f"Abbrev #{code}", c.fields


def die_records(doc, r, unit, unit_start, at, stop, offset_size, prefix):
    base = r.start
    top = base + unit.cu_die_offset
    if at == unit_start:
        c = Cursor(doc, at, top)
        c.take("initial_length", 4)
        if prefix == 12:
            c.take("unit_length", 8)
        version = c.take("version", 2)
        if version == 5:
            kind = c.take("unit_type", 1)
            c.take("address_size", 1)
            c.take("debug_abbrev_offset", offset_size)
            if kind in (2, 6):
                c.take("type_signature", 8)
                c.take("type_offset", offset_size)
            elif kind in (4, 5):
                c.take("dwo_id", 8)
        elif 2 <= version <= 4:
            c.take("debug_abbrev_offset", offset_size)
            c.take("address_size", 1)
        else:
            raise ValueError("不支持的 DWARF 版本")
        if c.pos != top:
            raise ValueError("编译单元头长度不一致")
        yield top, f"DWARF {version} · CU {(unit_start-base):#x}", c.fields
        at = top
    while at < stop:
        if at < top:
            raise ValueError("偏移位于编译单元头内部")
        die = unit.get_DIE_from_refaddr(at - base)
        end = at + die.size
        if not at < end <= stop:
            raise ValueError("DIE 超出编译单元")
        attrs = list(die.attributes.values())
        first = base + attrs[0].offset if attrs else end
        fields = [("abbrev_code", at, first - at, die.abbrev_code)]
        for i, attr in enumerate(attrs):
            next_at = base + attrs[i + 1].offset if i + 1 < len(attrs) else end
            pos = base + attr.offset
            field = (attr.name, pos, next_at - pos, f"{attr.form} · {display(attr.value)}")
            target = None
            if attr.form in ("DW_FORM_strp", "DW_FORM_line_strp"):
                target = (
                    ".debug_str" if attr.form == "DW_FORM_strp" else ".debug_line_str",
                    attr.raw_value,
                )
            elif attr.form in (
                "DW_FORM_ref1",
                "DW_FORM_ref2",
                "DW_FORM_ref4",
                "DW_FORM_ref8",
                "DW_FORM_ref_udata",
            ):
                target = (r.name, unit.cu_offset + attr.raw_value)
            elif attr.form == "DW_FORM_ref_addr":
                target = (r.name, attr.raw_value)
            elif attr.form in ("DW_FORM_sec_offset", "DW_FORM_loclistx", "DW_FORM_rnglistx"):
                sections = {
                    "DW_AT_stmt_list": ".debug_line",
                    "DW_AT_ranges": ".debug_rnglists" if unit["version"] >= 5 else ".debug_ranges",
                    "DW_AT_location": ".debug_loclists" if unit["version"] >= 5 else ".debug_loc",
                }
                if attr.name in sections:
                    target = (sections[attr.name], attr.value)
            fields.append(field + (target,) if target is not None else field)
        name = die.attributes.get("DW_AT_name")
        title = die.tag or "DW_TAG_null"
        if name:
            title += " · " + display(name.value)
        yield end, title, fields
        at = end


RANGES = {
    0: ("end_of_list", ""),
    1: ("base_addressx", "u"),
    2: ("startx_endx", "uu"),
    3: ("startx_length", "uu"),
    4: ("offset_pair", "uu"),
    5: ("base_address", "a"),
    6: ("start_end", "aa"),
    7: ("start_length", "au"),
}
LOCATIONS = RANGES.copy()
LOCATIONS.update(
    {
        5: ("default_location", ""),
        6: ("base_address", "a"),
        7: ("start_end", "aa"),
        8: ("start_length", "au"),
    }
)


def contribution(doc, r, start, at, stop, osize, prefix):
    c = Cursor(doc, start, stop)
    c.take("initial_length", 4)
    if prefix == 12:
        c.take("unit_length", 8)
    version = c.take("version", 2)
    aranges = r.name == ".debug_aranges"
    if version != (2 if aranges else 5):
        raise ValueError(f"{r.name} 不支持版本 {version}")
    if aranges:
        c.take("debug_info_offset", osize)
    offsets = r.name == ".debug_str_offsets"
    if offsets:
        c.take("padding", 2)
        addr_size, seg_size = 0, 0
    else:
        addr_size = c.take("address_size", 1)
        seg_size = c.take("segment_selector_size", 1)
        if addr_size not in (1, 2, 4, 8) or seg_size not in (0, 1, 2, 4, 8):
            raise ValueError("不支持的地址或段选择器宽度")
    lists = r.name in (".debug_loclists", ".debug_rnglists")
    count = c.take("offset_entry_count", 4) if lists else 0
    if aranges:
        align = 2 * addr_size + seg_size
        pad = (start - c.pos) % align
        if pad:
            c.take("padding", pad, "元组对齐填充")
    entries = c.pos
    if entries + count * osize > stop:
        raise ValueError("列表偏移表超出 contribution")
    if at == start:
        yield entries, r.name + " header", c.fields
        at = entries
    if at < entries:
        raise ValueError("偏移位于 DWARF 表头内部")
    while at < stop:
        c = Cursor(doc, at, stop)
        title = r.name
        if offsets or at < entries + count * osize:
            if (at - entries) % osize:
                raise ValueError("偏移表条目未对齐")
            c.take("str_offset" if offsets else "list_offset", osize)
        elif lists:
            loc = r.name == ".debug_loclists"
            code = c.take("entry_kind", 1)
            details = (LOCATIONS if loc else RANGES).get(code)
            if not details:
                raise ValueError(f"未知列表项 {code:#x}")
            name, operands = details
            title = ("DW_LLE_" if loc else "DW_RLE_") + name
            for i, typ in enumerate(operands):
                key = (
                    name.split("_")[i]
                    if name != "offset_pair"
                    else ("begin_offset", "end_offset")[i]
                )
                if typ == "u":
                    c.leb(key)
                else:
                    if seg_size:
                        c.take("segment", seg_size)
                    c.take("address" if name.startswith("base_") else key, addr_size)
            if loc and code not in (0, 1, 6):
                length = c.leb("expression_length")
                c.take("expression", length, "DWARF 表达式字节")
        else:
            stride = addr_size * (2 if aranges else 1) + seg_size
            if (at - entries) % stride:
                raise ValueError("地址条目未对齐")
            if seg_size:
                c.take("segment", seg_size)
            c.take("address", addr_size)
            if aranges:
                c.take("length", addr_size)
        yield c.pos, title, c.fields
        at = c.pos


def dwarf_records(doc, r, at):
    if r.name in (".debug_ranges", ".debug_loc"):
        yield from _legacy_records(doc, r, at)
        return
    if r.name == ".debug_abbrev":
        yield from abbrev_records(doc, r, at)
        return
    dwarf = dwarf_info(doc) if r.name == ".debug_info" else None
    start = r.start
    while start < r.end:
        length, prefix, osize = length_at(doc, start, r.end)
        stop = start + prefix + length
        if not length or stop > r.end:
            raise ValueError("DWARF 单元长度超出所选节")
        if at < stop:
            if r.name == ".debug_line":
                yield from line_records(doc, r, start, at, stop, osize, prefix)
            elif dwarf:
                unit = dwarf.get_CU_at(start - r.start)
                yield from die_records(doc, r, unit, start, at, stop, osize, prefix)
            else:
                yield from contribution(doc, r, start, at, stop, osize, prefix)
            at = stop
        start = stop


def _legacy_records(doc, r, at):
    # A legacy list carries no address width. Verify all CU headers agree first.
    info = next(
        (v for v in doc.regions.values() if v.name == ".debug_info" and v.kind == "dwarf"), None
    )
    widths = set()
    if info:
        p = info.start
        while p < info.end:
            length, prefix, osize = length_at(doc, p, info.end)
            end = p + prefix + length
            if length < 3 or end > info.end:
                raise ValueError("编译单元长度无效")
            version = doc.uint(p + prefix, 2)
            if 2 <= version <= 4:
                width_at = p + prefix + 2 + osize
                if width_at >= end:
                    raise ValueError("编译单元地址宽度已截断")
                widths.add(doc.uint(width_at, 1))
            p = end
    if len(widths) != 1 or not widths <= {1, 2, 4, 8}:
        raise ValueError("无法从编译单元唯一确定旧式地址列表的地址宽度")
    (width,) = widths
    while at < r.end:
        c = Cursor(doc, at, r.end)
        begin = c.take("begin", width)
        end = c.take("end", width)
        if begin == (1 << (8 * width)) - 1:
            title = "基地址选择"
        elif not (begin or end):
            title = "列表结束"
        else:
            title = "地址范围"
            if r.name == ".debug_loc":
                n = c.take("expression_length", 2)
                c.take("expression", n, "DWARF 位置表达式")
        at = c.pos
        yield at, title, c.fields


def frame_records(doc, r, at):
    from elftools.dwarf.structs import DWARFStructs
    from dwarf_fields import LocatedCallFrameInfo, Section, decode_frame_entry, encoded_reader

    section = doc.elf.get_section(int(r.key[1:]))
    output = Section(section)
    stream = SectionStream(doc.data, r)
    structs = DWARFStructs(doc.elf.little_endian, 32, doc.word)
    if r.name == ".eh_frame_hdr":
        c = Cursor(doc, r.start, r.end)
        version = c.take("version", 1)
        if version != 1:
            raise ValueError("不支持的展开索引版本")
        ptr = c.take("eh_frame_ptr_enc", 1)
        cnt = c.take("fde_count_enc", 1)
        encoding = c.take("table_enc", 1)

        def encoded(c, key, enc):
            stream.seek(c.pos - r.start)
            value = encoded_reader(structs, enc).parse_stream(stream)
            c.take(key, r.start + stream.tell() - c.pos, hex(value))
            return value

        if ptr != 0xFF:
            encoded(c, "eh_frame_ptr", ptr)
        count = encoded(c, "fde_count", cnt) if cnt != 0xFF else 0
        if at == r.start:
            yield c.pos, "展开索引头", c.fields
            at = c.pos
        if at < c.pos or encoding == 0xFF and at < r.end:
            raise ValueError("无有效展开索引项")
        header_end = c.pos
        while at < r.end:
            c = Cursor(doc, at, r.end)
            encoded(c, "initial_location", encoding)
            encoded(c, "fde_pointer", encoding)
            if (encoding & 15) not in (1, 9):
                stride = c.pos - at
                if (at - header_end) % stride or (at - header_end) // stride >= count:
                    raise ValueError("展开索引项超出表范围或未对齐")
            at = c.pos
            yield at, "FDE 查找条目", c.fields
        return
    info = LocatedCallFrameInfo(stream, section, structs)
    while at < r.end:
        length, prefix, _ = length_at(doc, at, r.end)
        end = at + prefix + length
        if end > r.end:
            raise ValueError("CIE/FDE 已截断")
        entry = info._parse_entry_at(at - r.start)
        decode_frame_entry(output, info, entry)
        record = output.records.pop()
        yield end, record["title"], [
            (f["name"], f["o"], f["n"], f["value"]) for f in record["fields"]
        ]
        at = end


def line_records(doc, r, start, at, stop, osize, prefix):
    from elftools.dwarf.structs import DWARFStructs
    from dwarf_fields import Section, iter_line_ops

    c = Cursor(doc, start, stop)
    c.take("initial_length", 4)
    if prefix == 12:
        c.take("unit_length", 8)
    version = c.take("version", 2)
    if not 2 <= version <= 5:
        raise ValueError("不支持的行号表版本")
    addr_size = doc.word
    if version == 5:
        addr_size = c.take("address_size", 1)
        segment = c.take("segment_selector_size", 1)
        if segment:
            raise ValueError("尚未解释分段地址行号表")
    length = c.take("header_length", osize)
    program_start = c.pos + length
    if program_start > stop:
        raise ValueError("行号表头越过单元边界")
    c.end = program_start
    c.take("minimum_instruction_length", 1)
    if version >= 4:
        c.take("maximum_operations_per_instruction", 1)
    c.take("default_is_stmt", 1)
    line_base = doc.uint(c.pos, 1)
    c.take("line_base", 1, line_base - 256 if line_base >= 128 else line_base)
    c.take("line_range", 1)
    opcode_base = c.take("opcode_base", 1)
    if not opcode_base:
        raise ValueError("无效的 opcode_base")
    lengths = [c.take(f"standard_opcode_lengths[{i}]", 1) for i in range(1, opcode_base)]
    if at == start:
        yield c.pos, f"DWARF {version} · 行号单元头", c.fields
        at = c.pos
    stream = SectionStream(doc.data, r)
    structs = DWARFStructs(doc.elf.little_endian, osize * 8, addr_size, version)

    def entries():
        for kind in ("directory", "file_name"):
            if version < 5:
                while c.pos < c.end:
                    c.fields = []
                    nul = doc.data.find(b"\0", c.pos, c.end)
                    if nul < 0:
                        raise ValueError("路径字符串缺少终止符")
                    name = display(doc.data[c.pos : min(nul, c.pos + 4096)])
                    c.take("DW_LNCT_path", nul - c.pos + 1, name)
                    if name and kind == "file_name":
                        for key in ("directory_index", "timestamp", "file_size"):
                            c.leb(key)
                    yield c.pos, name or kind + " end", c.fields
                    if not name:
                        break
            else:
                c.fields = []
                formats = []
                for _ in range(c.take(kind + "_entry_format_count", 1)):
                    content = c.leb("content_type")
                    form = c.leb("form", names=FORM_NAMES)
                    formats.append((content, FORM_NAMES.get(form)))
                count = c.leb(kind + "_count")
                yield c.pos, kind + " formats", c.fields
                if count and not formats:
                    raise ValueError("空的路径条目格式")
                for _ in range(count):
                    c.fields = []
                    for content, form in formats:
                        stream.seek(c.pos - r.start)
                        parser = structs.Dwarf_dw_form.get(form)
                        if parser is None:
                            raise ValueError("不支持的路径字段格式 " + str(form))
                        value = parser.parse_stream(stream)
                        size = r.start + stream.tell() - c.pos
                        key = {
                            1: "DW_LNCT_path",
                            2: "DW_LNCT_directory_index",
                            3: "DW_LNCT_timestamp",
                            4: "DW_LNCT_size",
                            5: "DW_LNCT_MD5",
                        }.get(content, hex(content))
                        if form in ("DW_FORM_line_strp", "DW_FORM_strp"):
                            name = (
                                ".debug_line_str" if form == "DW_FORM_line_strp" else ".debug_str"
                            )
                            target = next((v for v in doc.regions.values() if v.name == name), None)
                            if target and target.kind == "strings" and value < target.size:
                                pos = target.start + value
                                end = doc.data.find(b"\0", pos, target.end)
                                if end >= 0:
                                    value = f"{value:#x} · " + display(
                                        doc.data[pos : min(pos + 4096, end)]
                                    )
                        c.take(key, size, display(value))
                    yield c.pos, kind, c.fields

    if at < program_start:
        for end, title, fields in entries():
            if end <= at:
                continue
            if fields[0][1] != at:
                raise ValueError("偏移不在行号表条目边界")
            yield end, title, fields
            at = end
        if at < program_start:
            yield program_start, "行号表头尾部", [("raw", at, program_start - at, "附加字节")]
            at = program_start

    class Program(dict):
        pass

    program = Program(version=version, opcode_base=opcode_base, standard_opcode_lengths=lengths)
    program.stream, program.structs, program.program_end_offset = stream, structs, stop - r.start
    section = Section(doc.elf.get_section(int(r.key[1:])))
    for end, title, fields in iter_line_ops(section, program, at - r.start):
        yield r.start + end, title, [(f["name"], f["o"], f["n"], f["value"]) for f in fields]
