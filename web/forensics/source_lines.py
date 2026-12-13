"""Bind an optional compiler line-table probe to an exact ET_REL function version."""

from collections import defaultdict
from hashlib import sha256
from pathlib import PurePosixPath

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.constants import DW_LNE_set_address
from elftools.elf.elffile import ELFFile


def fingerprint(image, span):
    """No masked operands. Reject a debug build if any code or relocation changed."""
    section, base, size = span
    code = image.data(section)[base:base + size]
    if len(code) != size:
        return None
    digest = sha256(code)
    digest.update(repr((image.sections[section].name, base, size)).encode())
    for pos, rel in sorted(image.relocations[section].items()):
        if base <= pos < base + size:
            if rel is None:
                return None
            target = image.sections[rel.section].name if isinstance(rel.section, int) else rel.section
            digest.update(repr((pos, rel.kind, rel.name, target, rel.value, rel.addend)).encode())
    return digest.hexdigest()


def _points(image, source, raw):
    """DWARF 4 set_address has one 64-bit relocation per sequence in ET_REL."""
    index = image.elf.get_section_index(".debug_line")
    if index is None:
        return {}
    offsets = [0] + [i + 1 for i, c in enumerate(raw) if c == 10] + [len(raw) + 1]
    points = defaultdict(set)
    dwarf = image.elf.get_dwarf_info(follow_links=False)
    for cu in dwarf.iter_CUs():
        program = dwarf.line_program_for_CU(cu)
        if not program or program.header.version != 4:
            continue
        relocations = [r for pos, r in sorted(image.relocations[index].items())
                       if program.program_start_offset <= pos < program.program_end_offset]
        seq = iter(relocations)
        section = None
        previous = None
        for entry in program.get_entries():
            if entry.is_extended and entry.command == DW_LNE_set_address:
                rel = next(seq, None)
                if (not rel or rel.kind != 1 or not isinstance(rel.section, int)
                        or not image.sections[rel.section]["sh_flags"] & 4
                        or entry.args[0] != rel.value + rel.addend):
                    return {}
                section = rel.section
                previous = None
            row = entry.state
            if row is None:
                continue
            # A line matrix row owns [address, next address), e.g. both
            # TEST and its Jcc. Never carry it through a file or sequence
            # boundary, or through a row with no usable column.
            if previous:
                begin, position = previous
                if begin < row.address:
                    points[section].add((begin, row.address, position))
                previous = None
            if row.end_sequence:
                section = None
                continue
            if (section is None or not row.file or not row.column or not 0 < row.line < len(offsets)
                    or row.column > offsets[row.line] - offsets[row.line - 1] - 1):
                continue
            file = program.header.file_entry[row.file - 1]
            directory = program.header.include_directory[file.dir_index - 1] if file.dir_index else b""
            if PurePosixPath(directory.decode(), file.name.decode()) == PurePosixPath(source):
                previous = row.address, offsets[row.line - 1] + row.column - 1
        if next(seq, None) is not None:
            return {}
    return points


def read(obj, source, raw):
    """Return code identities and (PC, end PC, file byte) ranges."""
    from obj_verify import Image
    try:
        with obj.open("rb") as stream:
            image = Image(ELFFile(stream))
            points = _points(image, source, raw)
            result = {}
            for name, spans in image.functions.items():
                if len(spans) != 1:
                    continue
                section, start, size = spans[0]
                if section not in points or not (version := fingerprint(image, spans[0])):
                    continue
                result[name, version] = sorted((pc, min(stop, start + size), byte)
                                               for pc, stop, byte in points[section]
                                               if start <= pc < start + size)
            return result
    except (OSError, ELFError, DWARFError, KeyError, ValueError, IndexError, TypeError, AssertionError,
            NotImplementedError):
        return {}
