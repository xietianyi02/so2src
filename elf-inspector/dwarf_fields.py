"""Translate pyelftools records into fields with physical ELF file coordinates."""

from io import BytesIO

from capstone import Cs, CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_MODE_BIG_ENDIAN
from elftools.construct import CString
from elftools.dwarf.callframe import CallFrameInfo, CIE, ZERO, instruction_name
from elftools.dwarf.descriptions import describe_DWARF_expr
from elftools.dwarf.enums import ENUM_DW_AT as DW_AT, ENUM_DW_FORM as DW_FORM, ENUM_DW_TAG as DW_TAG
from elftools.dwarf.locationlists import LocationParser
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection


AT_NAMES = {value: name for name, value in DW_AT.items() if isinstance(value, int)}
FORM_NAMES = {value: name for name, value in DW_FORM.items() if isinstance(value, int)}
TAG_NAMES = {value: name for name, value in DW_TAG.items() if isinstance(value, int)}


def display(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


class Section:
    def __init__(self, section):
        self.name = section.name
        self.base = section["sh_offset"]
        self.size = section["sh_size"]
        self.records = []

    def field(self, name, start, end, value, meaning):
        if not 0 <= start <= end <= self.size:
            raise ValueError(f"{self.name}: invalid field range {start:#x}–{end:#x}")
        return dict(name=str(name), o=self.base + start, n=end - start,
                    value=display(value), meaning=meaning)

    def add(self, title, kind, fields):
        self.records.append(dict(title=title, kind=kind, fields=fields))


class Reader:
    def __init__(self, section, stream):
        self.section = section
        self.stream = stream

    def read(self, name, parser, meaning, names=None):
        start = self.stream.tell()
        value = parser.parse_stream(self.stream)
        shown = names.get(value, hex(value)) if names else value
        return value, self.section.field(name, start, self.stream.tell(), shown, meaning)


def decode_entries(section, units, locations, ranges):
    for unit in units:
        for die in unit.iter_DIEs():
            end = die.offset + die.size
            attributes = list(die.attributes.values())
            code_end = attributes[0].offset if attributes else end
            fields = [section.field("abbrev_code", die.offset, code_end, die.abbrev_code,
                                    "引用此条目使用的缩略表声明。")]
            for index, attr in enumerate(attributes):
                next_offset = attributes[index + 1].offset if index + 1 < len(attributes) else end
                fields.append(section.field(attr.name, attr.offset, next_offset, attr.value, attr.form))
                if attr.name == "DW_AT_ranges" and unit["version"] < 5:
                    ranges[attr.value] = unit
                if (unit["version"] < 5 and LocationParser.attribute_has_location(attr, unit["version"])
                        and isinstance(attr.value, int)):
                    locations[attr.value] = unit
            tag = die.tag or "DW_TAG_null"
            name = die.attributes.get("DW_AT_name")
            title = f"{tag} @ {die.offset:#x}"
            if name:
                title += " · " + display(name.value)
            section.add(title, "调试信息条目（Debugging Information Entry）", fields)


def decode_abbreviations(section, dwarf):
    stream = dwarf.debug_abbrev_sec.stream
    stream.seek(0)
    structs = dwarf.structs
    reader = Reader(section, stream)
    while stream.tell() < section.size:
        start = stream.tell()
        code, field = reader.read("abbrev_code", structs.the_Dwarf_uleb128, "缩略声明编号。")
        fields = [field]
        if code:
            _, field = reader.read("tag", structs.the_Dwarf_uleb128, "调试条目标签。", TAG_NAMES)
            fields.append(field)
            _, field = reader.read("has_children", structs.the_Dwarf_uint8, "条目是否有子条目。")
            fields.append(field)
            while stream.tell() < section.size:
                name, field = reader.read("attribute", structs.the_Dwarf_uleb128, "属性编号。", AT_NAMES)
                fields.append(field)
                form, field = reader.read("form", structs.the_Dwarf_uleb128, "属性编码。", FORM_NAMES)
                fields.append(field)
                if not name and not form:
                    break
                if form == DW_FORM["DW_FORM_implicit_const"]:
                    _, field = reader.read("implicit_const", structs.the_Dwarf_sleb128, "存于缩略表中的属性值。")
                    fields.append(field)
        section.add(f"#{code} @ {start:#x}", "缩略声明（Abbreviation）", fields)


STANDARD_NAMES = (
    "", "copy", "advance_pc", "advance_line", "set_file", "set_column", "negate_stmt",
    "set_basic_block", "const_add_pc", "fixed_advance_pc", "set_prologue_end",
    "set_epilogue_begin", "set_isa",
)
EXTENDED_NAMES = {1: "end_sequence", 2: "set_address", 3: "define_file", 4: "set_discriminator"}


def decode_lines(section, dwarf, units):
    seen = set()
    for unit in units:
        program = dwarf.line_program_for_CU(unit)
        if program is None or program.program_start_offset in seen:
            continue
        seen.add(program.program_start_offset)
        for _, title, fields in iter_line_ops(section, program, program.program_start_offset):
            section.add(title, "行号指令（Line Instruction）", fields)


def iter_line_ops(section, program, offset):
    stream = program.stream
    stream.seek(offset)
    reader = Reader(section, stream)
    structs = program.structs
    while stream.tell() < program.program_end_offset:
        start = stream.tell()
        opcode, field = reader.read("opcode", structs.the_Dwarf_uint8, "行号程序操作码。")
        fields = [field]
        if opcode == 0:
            length, field = reader.read("opcode_length", structs.the_Dwarf_uleb128, "扩展指令的字节数。")
            fields.append(field)
            target = stream.tell() + length
            if not length or target > program.program_end_offset:
                raise ValueError("invalid extended line opcode length")
            ext, field = reader.read("extended_opcode", structs.the_Dwarf_uint8, "扩展操作码。")
            fields.append(field)
            name = "DW_LNE_" + EXTENDED_NAMES.get(ext, f"0x{ext:x}")
            if ext == 2:
                _, field = reader.read("address", structs.the_Dwarf_target_addr, "新指令地址。")
                fields.append(field)
            elif ext == 3 and program["version"] < 5:
                _, field = reader.read("path", CString(""), "新文件名。")
                fields.append(field)
                for key, description in [("directory_index", "目录索引。"), ("timestamp", "修改时间。"), ("file_size", "文件大小。")]:
                    _, field = reader.read(key, structs.the_Dwarf_uleb128, description)
                    fields.append(field)
            elif ext == 4:
                _, field = reader.read("discriminator", structs.the_Dwarf_uleb128, "同一源码行的区分编号。")
                fields.append(field)
            if stream.tell() > target:
                raise ValueError("extended line operand crosses its instruction boundary")
            # Unrecognized extension payloads retain a visible gap.
            stream.seek(target)
        elif opcode < program["opcode_base"]:
            name = "DW_LNS_" + (STANDARD_NAMES[opcode] if opcode < len(STANDARD_NAMES) else f"0x{opcode:x}")
            parser = {3: structs.the_Dwarf_sleb128, 9: structs.the_Dwarf_uint16}.get(
                opcode, structs.the_Dwarf_uleb128)
            for _ in range(program["standard_opcode_lengths"][opcode - 1]):
                _, field = reader.read("operand", parser, "操作数。")
                fields.append(field)
        else:
            name = "特殊操作码（Special Opcode）"
        if stream.tell() > program.program_end_offset:
            raise ValueError("line opcode crosses its unit boundary")
        yield stream.tell(), f"{name} @ {start:#x}", fields


def decode_legacy_lists(section, descriptor, references, locations=False):
    stream = descriptor.stream
    limit = section.size
    for offset, unit in sorted(references.items()):
        if not 0 <= offset < limit:
            raise ValueError(f"invalid list offset {offset:#x}")
        structs = unit.structs
        stream.seek(offset)
        reader = Reader(section, stream)
        address_size = unit["address_size"]
        while stream.tell() < limit:
            start = stream.tell()
            begin, begin_field = reader.read("begin", structs.the_Dwarf_target_addr, "起始地址或偏移。")
            end, end_field = reader.read("end", structs.the_Dwarf_target_addr, "结束地址、偏移或基地址。")
            fields = [begin_field, end_field]
            terminator = begin == end == 0
            base = begin == (1 << (8 * address_size)) - 1
            if locations and not (base or terminator):
                length, field = reader.read("expression_length", structs.the_Dwarf_uint16, "位置表达式长度。")
                fields.append(field)
                pos = stream.tell()
                expression = stream.read(length)
                if len(expression) != length:
                    raise ValueError("truncated location expression")
                try:
                    value = describe_DWARF_expr(expression, structs, unit.cu_offset)
                    fields.append(section.field("expression", pos, stream.tell(), value,
                                                "计算对象位置的 DWARF 表达式。"))
                except Exception:
                    # The byte range remains visible as a gap for unknown expressions.
                    pass
            kind = "位置列表（Location List）" if locations else "范围列表（Range List）"
            section.add(f"@ {start:#x}", kind, fields)
            if terminator:
                break


def decode_dwarf(elf):
    if not elf.has_dwarf_info(strict=True):
        return dict(tables=[], warnings=[])
    dwarf = elf.get_dwarf_info(follow_links=False)
    physical = {section.name: section for section in elf.iter_sections()
                if section.name.startswith(".debug_") and not section.compressed}
    locations, ranges = {}, {}
    warnings = []
    tables = []

    def collect(name, descriptor, decode):
        if name not in physical or descriptor is None or physical[name]["sh_size"] != descriptor.size:
            return
        section = Section(physical[name])
        try:
            decode(section)
        except Exception as error:
            warnings.append(f"{name} · {error}")
        if section.records:
            tables.append(dict(name=name, records=section.records, kind="dwarf"))

    try:
        units = list(dwarf.iter_CUs())
    except Exception as error:
        units = []
        warnings.append(f".debug_info · {error}")

    collect(".debug_info", dwarf.debug_info_sec, lambda section: decode_entries(section, units, locations, ranges))
    collect(".debug_types", dwarf.debug_types_sec, lambda section: decode_entries(section, dwarf.iter_TUs(), {}, {}))
    collect(".debug_abbrev", dwarf.debug_abbrev_sec, lambda section: decode_abbreviations(section, dwarf))
    collect(".debug_line", dwarf.debug_line_sec, lambda section: decode_lines(section, dwarf, units))
    collect(".debug_loc", dwarf.debug_loc_sec, lambda section: decode_legacy_lists(section, dwarf.debug_loc_sec, locations, True))
    collect(".debug_ranges", dwarf.debug_ranges_sec, lambda section: decode_legacy_lists(section, dwarf.debug_ranges_sec, ranges))
    return dict(tables=tables, warnings=warnings)


def instruction_engine(elf):
    architectures = {
        "EM_386": (CS_ARCH_X86, CS_MODE_32),
        "EM_X86_64": (CS_ARCH_X86, CS_MODE_64),
        "EM_AARCH64": (CS_ARCH_ARM64, 0 if elf.little_endian else CS_MODE_BIG_ENDIAN),
    }
    return architectures.get(elf["e_machine"])


def decode_executable_sections(elf, result):
    architecture = instruction_engine(elf)
    if architecture is None:
        return
    disassembler = Cs(*architecture)
    disassembler.skipdata = True
    for elf_section in elf.iter_sections():
        if elf_section["sh_type"] != "SHT_PROGBITS" or not elf_section["sh_flags"] & 4 or elf_section.compressed:
            continue
        section = Section(elf_section)
        virtual_address = elf_section["sh_addr"]
        try:
            for instruction in disassembler.disasm(elf_section.data(), virtual_address):
                if not instruction.id:
                    continue
                offset = instruction.address - virtual_address
                value = f"{instruction.mnemonic} {instruction.op_str}".rstrip()
                field = section.field("instruction", offset, offset + instruction.size, value,
                                      "机器指令（Machine Instruction）。")
                section.add(f"{instruction.address:#x} · {value}", "指令（Instruction）", [field])
        except Exception as error:
            result["warnings"].append(f"{section.name} · {error}")
        if section.records:
            result["tables"].append(dict(name=section.name, records=section.records, kind="instructions"))


class LocatedCallFrameInfo(CallFrameInfo):
    def __init__(self, stream, section, structs):
        self.locations = {}
        super().__init__(stream, section["sh_size"], section["sh_addr"], structs,
                         for_eh_frame=section.name == ".eh_frame")

    def _parse_entry_at(self, offset):
        # pyelftools 0.32 advances relative to the cursor on a cache hit.
        # A referenced CIE can be behind the FDE currently being decoded.
        self.stream.seek(offset)
        return super()._parse_entry_at(offset)

    def _parse_instructions(self, structs, offset, end_offset):
        # pyelftools loops until end_offset. A one-byte window reads exactly one
        # instruction, including all of its operands, and exposes its byte span.
        first = offset
        positioned = []
        while offset < end_offset:
            instruction, = super()._parse_instructions(structs, offset, offset + 1)
            stop = self.stream.tell()
            if not offset < stop <= end_offset:
                raise ValueError("CFI instruction crosses its entry boundary")
            positioned.append((offset, stop, instruction))
            offset = stop
        self.locations[first] = positioned
        return [instruction for _, _, instruction in positioned]


def encoded_reader(structs, encoding):
    return CallFrameInfo._eh_encoding_to_field(structs)[encoding & 0xf]("")


def decode_frame_entry(section, info, entry):
    stream = info.stream
    stream.seek(entry.offset)
    reader = Reader(section, stream)
    structs = info.base_structs if isinstance(entry, ZERO) else entry.structs
    fields = []

    def read(name, parser, meaning):
        value, field = reader.read(name, parser, meaning)
        fields.append(field)
        return value

    start = read("initial_length", structs.the_Dwarf_uint32, "记录长度，或 64 位长度标记。")
    if isinstance(entry, ZERO):
        section.add(f"@ {entry.offset:#x}", "展开表结束标记（Frame Terminator）", fields)
        return
    if start == 0xffffffff:
        read("unit_length", structs.the_Dwarf_uint64, "64 位记录长度。")
    is_cie = isinstance(entry, CIE)
    if is_cie:
        read("cie_id", structs.the_Dwarf_offset, "公共信息条目标识。")
        version = read("version", structs.the_Dwarf_uint8, "公共信息条目版本。")
        augmentation = read("augmentation", CString(""), "扩展字段编码字符串。")
        if version >= 4:
            read("address_size", structs.the_Dwarf_uint8, "地址字节数。")
            read("segment_selector_size", structs.the_Dwarf_uint8, "段选择器字节数。")
        read("code_alignment_factor", structs.the_Dwarf_uleb128, "代码对齐因子。")
        read("data_alignment_factor", structs.the_Dwarf_sleb128, "数据对齐因子。")
        read("return_address_register", structs.the_Dwarf_uleb128 if version > 1 else structs.the_Dwarf_uint8,
             "返回地址寄存器编号。")
    else:
        read("cie_pointer", structs.the_Dwarf_offset, "关联公共信息条目的指针。")
        augmentation = entry.cie.header.augmentation
        if info.for_eh_frame:
            parser = encoded_reader(structs, entry.cie.augmentation_dict["FDE_encoding"])
        else:
            parser = structs.the_Dwarf_target_addr
        read("initial_location", parser, "展开记录起始地址的编码值。")
        read("address_range", parser, "展开记录覆盖的地址范围长度。")
    if info.for_eh_frame and augmentation.startswith(b"z"):
        length = read("augmentation_length", structs.the_Dwarf_uleb128, "扩展字段的字节数。")
        end = stream.tell() + length
        if is_cie:
            for letter in augmentation[1:]:
                if letter == ord("R"):
                    read("fde_encoding", structs.the_Dwarf_uint8, "FDE 指针编码。")
                elif letter == ord("L"):
                    read("lsda_encoding", structs.the_Dwarf_uint8, "LSDA 指针编码。")
                elif letter == ord("P"):
                    encoding = read("personality_encoding", structs.the_Dwarf_uint8, "个性例程指针编码。")
                    read("personality_pointer", encoded_reader(structs, encoding), "个性例程指针。")
                elif letter != ord("S"):
                    break
        elif length and entry.cie.augmentation_dict.get("LSDA_encoding", 0xff) != 0xff:
            read("lsda_pointer", encoded_reader(structs, entry.cie.augmentation_dict["LSDA_encoding"]),
                 "语言特定数据区指针。")
        if stream.tell() > end:
            raise ValueError("CFI augmentation crosses its declared boundary")
        stream.seek(end)
    for begin, end, instruction in info.locations.get(stream.tell(), []):
        fields.append(section.field("cfi_instruction", begin, end,
                                    f"{instruction_name(instruction.opcode)} {instruction.args}",
                                    "调用帧指令与已解码操作数。"))
    name = "公共信息条目（CIE）" if is_cie else "帧描述条目（FDE）"
    section.add(f"{name} @ {entry.offset:#x}", name, fields)


def decode_frame_header(section, stream, structs):
    reader = Reader(section, stream)
    _, version = reader.read("version", structs.the_Dwarf_uint8, "展开索引头版本。")
    encodings = [
        reader.read(name, structs.the_Dwarf_uint8, meaning)
        for name, meaning in [
            ("eh_frame_ptr_enc", "展开表指针编码。"), ("fde_count_enc", "展开条目数编码。"),
            ("table_enc", "查找表条目的编码。"),
        ]
    ]
    pointer_encoding, count_encoding, table_encoding = (value for value, _ in encodings)
    fields = [version, *(field for _, field in encodings)]
    if pointer_encoding != 0xff:
        _, field = reader.read("eh_frame_ptr", encoded_reader(structs, pointer_encoding), "展开表的编码指针。")
        fields.append(field)
    count = 0
    if count_encoding != 0xff:
        count, field = reader.read("fde_count", encoded_reader(structs, count_encoding), "展开条目数。")
        fields.append(field)
    section.add("展开索引头（Exception Frame Header）", ".eh_frame_hdr", fields)
    if table_encoding != 0xff:
        parser = encoded_reader(structs, table_encoding)
        for _ in range(count):
            start = stream.tell()
            _, address = reader.read("initial_location", parser, "函数起始位置的编码值。")
            _, pointer = reader.read("fde_pointer", parser, "关联展开记录的编码指针。")
            section.add(f"@ {start:#x}", "展开索引条目（Frame Index Entry）", [address, pointer])


def decode_frames(elf, result):
    structs = DWARFStructs(elf.little_endian, 32, elf.elfclass // 8)
    for name in (".eh_frame", ".debug_frame", ".eh_frame_hdr"):
        elf_section = elf.get_section_by_name(name)
        if elf_section is None or elf_section.compressed:
            continue
        section = Section(elf_section)
        stream = BytesIO(elf_section.data())
        try:
            if name == ".eh_frame_hdr":
                decode_frame_header(section, stream, structs)
            else:
                info = LocatedCallFrameInfo(stream, elf_section, structs)
                for entry in info.get_entries():
                    decode_frame_entry(section, info, entry)
        except Exception as error:
            result["warnings"].append(f"{name} · {error}")
        if section.records:
            result["tables"].append(dict(name=name, records=section.records, kind="frames"))


def decode_relative_slots(elf, result):
    relative = {"EM_386": 8, "EM_X86_64": 8, "EM_AARCH64": 1027}.get(elf["e_machine"])
    if relative is None or elf["e_type"] not in ("ET_DYN", "ET_EXEC"):
        return
    sections = [s for s in elf.iter_sections() if s.name.startswith(".data.rel.ro")]
    offsets = {rel["r_offset"]: rel for table in elf.iter_sections()
               if isinstance(table, RelocationSection)
               for rel in table.iter_relocations() if rel["r_info_type"] == relative}
    width = elf.elfclass // 8
    order = "little" if elf.little_endian else "big"
    for target in sections:
        section = Section(target)
        data = target.data()
        for address, rel in sorted(offsets.items()):
            offset = address - target["sh_addr"]
            if not 0 <= offset <= len(data) - width:
                continue
            raw = int.from_bytes(data[offset:offset + width], order)
            addend = rel["r_addend"] if rel.is_RELA() else raw
            field = section.field("relative_slot", offset, offset + width, hex(raw),
                                  f"相对重定位的目标槽位。装载时写入装载基址加 {addend:#x}。")
            section.add(f"{address:#x}", "相对重定位槽位（Relative Relocation Slot）", [field])
        if section.records:
            result["tables"].append(dict(name=section.name, records=section.records, kind="data"))


def attribute(die, name, default=None):
    attr = die.attributes.get("DW_AT_" + name)
    return default if attr is None else attr.value


def scalar_type(die):
    for _ in range(20):
        if die.tag not in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type"):
            return die
        die = die.get_DIE_from_attribute("DW_AT_type")
    raise ValueError("recursive or deeply nested scalar type")


def object_layout(die, address_size, depth=0):
    """Return a size and byte-aligned fields for a concrete DWARF type."""
    if depth > 20:
        raise ValueError("recursive or deeply nested object type")
    tag = die.tag
    size = attribute(die, "byte_size")

    def target(owner=die):
        return object_layout(owner.get_DIE_from_attribute("DW_AT_type"), address_size, depth + 1)

    if tag in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type"):
        return target()
    if tag in ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
        return size or address_size, [(0, size or address_size, "", "pointer", None)]
    if tag in ("DW_TAG_base_type", "DW_TAG_enumeration_type"):
        if not isinstance(size, int) or not 0 < size <= 16:
            raise ValueError("unsupported scalar width")
        encoding = attribute(die, "encoding")
        choices = {attribute(child, "const_value"): display(attribute(child, "name"))
                   for child in die.iter_children() if child.tag == "DW_TAG_enumerator"}
        if tag == "DW_TAG_enumeration_type" and "DW_AT_type" in die.attributes:
            encoding = attribute(scalar_type(die.get_DIE_from_attribute("DW_AT_type")), "encoding")
        kind = "signed" if encoding in (5, 6) else "unsigned" if encoding in (2, 7, 8) else "bytes"
        return size, [(0, size, "", kind, choices)]
    if tag == "DW_TAG_array_type":
        element_size, elements = target()
        count = 1
        for subrange in die.iter_children():
            length = attribute(subrange, "count")
            if length is None:
                upper = attribute(subrange, "upper_bound")
                lower = attribute(subrange, "lower_bound", 0)
                length = upper - lower + 1 if isinstance(upper, int) and isinstance(lower, int) else None
            if not isinstance(length, int) or length < 0:
                raise ValueError("nonconstant array bound")
            count *= length
        if len(elements)*count > 4096:
            raise ValueError("array expansion exceeds the display limit")
        char = attribute(scalar_type(die.get_DIE_from_attribute("DW_AT_type")), "encoding") in (6, 8)
        if char and element_size == 1:
            return count, [(0, count, "", "characters", None)]
        return count*element_size, [(i*element_size+off, width, f"[{i}]{name}", kind, values)
                                    for i in range(count) for off, width, name, kind, values in elements]
    if tag not in ("DW_TAG_structure_type", "DW_TAG_class_type", "DW_TAG_union_type") or not isinstance(size, int):
        raise ValueError("unsupported object type")
    fields = []
    for member in die.iter_children():
        if member.tag not in ("DW_TAG_member", "DW_TAG_inheritance") or attribute(member, "declaration", False):
            continue
        offset = attribute(member, "data_member_location", 0 if tag == "DW_TAG_union_type" else None)
        if not isinstance(offset, int) or attribute(member, "bit_size") is not None:
            raise ValueError("nonconstant member offset or bit field")
        name = display(attribute(member, "name", "")) or f"<{member.offset:#x}>"
        member_size, children = target(member)
        if not 0 <= offset <= offset + member_size <= size:
            raise ValueError("member crosses its object boundary")
        fields.extend((offset+off, width, "."+name+child_name, kind, values)
                      for off, width, child_name, kind, values in children)
    return size, fields


def decode_typed_objects(elf, result):
    if not elf.has_dwarf_info(strict=True) or elf["e_type"] not in ("ET_DYN", "ET_EXEC"):
        return
    symbols = {}
    for table in elf.iter_sections():
        if isinstance(table, SymbolTableSection):
            for symbol in table.iter_symbols():
                if (symbol["st_info"]["type"] == "STT_OBJECT" and symbol["st_size"] > 0
                        and isinstance(symbol["st_shndx"], int)):
                    symbols[(symbol["st_value"], symbol["st_size"])] = symbol
    order = "little" if elf.little_endian else "big"
    tables = {}
    seen = set()
    dwarf = elf.get_dwarf_info(follow_links=False)
    for unit in dwarf.iter_CUs():
        width = unit["address_size"]
        for die in unit.iter_DIEs():
            location = attribute(die, "location")
            if (die.tag != "DW_TAG_variable" or not isinstance(location, list)
                    or len(location) != width + 1 or location[0] != 3 or "DW_AT_type" not in die.attributes):
                continue
            address = int.from_bytes(bytes(location[1:]), order)
            try:
                size, fields = object_layout(die.get_DIE_from_attribute("DW_AT_type"), width)
            except (KeyError, ValueError):
                continue
            symbol = symbols.get((address, size))
            if symbol is None or not fields or (address, size) in seen:
                continue
            elf_section = elf.get_section(symbol["st_shndx"])
            if elf_section["sh_type"] != "SHT_PROGBITS" or elf_section.compressed:
                continue
            offset = address - elf_section["sh_addr"]
            if not 0 <= offset <= offset + size <= elf_section["sh_size"]:
                continue
            seen.add((address, size))
            section = tables.setdefault(elf_section.name, Section(elf_section))
            data = elf_section.data()
            decoded = []
            cursor = 0
            # For unions each member is displayed as a possible interpretation.
            for start, length, name, kind, choices in sorted(fields, key=lambda item: item[0]):
                if start > cursor:
                    decoded.append(section.field("object_padding", offset+cursor, offset+start,
                                                 data[offset+cursor:offset+start].hex(" "),
                                                 "由 DWARF 类型大小和成员位置确定的布局填充。"))
                begin, end = offset+start, offset+start+length
                raw = data[begin:end]
                if kind == "characters":
                    value = raw.split(b"\0", 1)[0]
                elif kind in ("pointer", "signed", "unsigned"):
                    number = int.from_bytes(raw, order, signed=kind == "signed")
                    value = choices.get(number, number) if choices else hex(number) if kind == "pointer" else number
                else:
                    value = raw.hex(" ")
                decoded.append(section.field(name.removeprefix(".") or display(attribute(die, "name", symbol.name)),
                                             begin, end, value, "DWARF 类型成员的文件初始值。联合体成员可能共享字节。"))
                cursor = max(cursor, start+length)
            if cursor < size:
                decoded.append(section.field("object_padding", offset+cursor, offset+size,
                                             data[offset+cursor:offset+size].hex(" "),
                                             "由 DWARF 类型大小确定的尾部填充。"))
            name = display(attribute(die, "name", symbol.name))
            section.add(f"{name} @ {address:#x}", "带类型的静态对象（Typed Static Object）", decoded)
    for section in tables.values():
        result["tables"].append(dict(name=section.name, records=section.records, kind="data"))


def decode_file(data):
    elf = ELFFile(BytesIO(data))
    result = decode_dwarf(elf)
    decode_executable_sections(elf, result)
    decode_frames(elf, result)
    decode_relative_slots(elf, result)
    try:
        decode_typed_objects(elf, result)
    except Exception as error:
        result["warnings"].append(f"静态对象（Static Objects） · {error}")
    return result
