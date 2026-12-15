"""Compare executable ELF64 mappings using raw program headers and the iced-x86 decoder."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path
import struct

from iced_x86 import Decoder, Mnemonic


def sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def _read_mappings(path):
    result = {}
    offsets = {}
    with path.open("rb") as stream:
        header = stream.read(64)
        if (
            len(header) != 64
            or header[:7] != b"\x7fELF\x02\x01\x01"
            or struct.unpack_from("<HH", header, 16) not in ((2, 62), (3, 62))
        ):
            raise ValueError("独立解码需要小端 x86-64 可执行文件或共享库")
        image_type = struct.unpack_from("<H", header, 16)[0]
        entry = struct.unpack_from("<Q", header, 24)[0]
        interpreters = []
        (start,) = struct.unpack_from("<Q", header, 32)
        stride, count = struct.unpack_from("<HH", header, 54)
        if stride != 56 or start + count * stride > path.stat().st_size:
            raise ValueError("无效的 ELF 程序头")
        for i in range(count):
            stream.seek(start + stride * i)
            kind, flags, off, va, _, size, memory, _ = struct.unpack(
                "<II6Q", stream.read(stride)
            )
            if kind == 3:
                if interpreters or not size or off + size > path.stat().st_size:
                    raise ValueError("无效的 ELF 解释器段")
                stream.seek(off)
                interpreters.append(stream.read(size))
            if kind != 1 or not flags & 1:
                continue
            if size > memory or off + size > path.stat().st_size or va in result:
                raise ValueError("无效的可执行映射")
            stream.seek(off)
            offsets[va] = off
            result[va] = (flags, memory, stream.read(size))
    end = 0
    for base, (_, memory, _) in sorted(result.items()):
        if base < end:
            raise ValueError("可执行映射重叠")
        end = base + memory
    return result, offsets, (image_type, entry, tuple(interpreters))


def mappings(path):
    return _read_mappings(path)[0]


def section_ranges(path):
    """Read ELF64 section and symbol records directly, independently of pyelftools."""
    result = set()
    allocated = []
    with path.open("rb") as stream:
        header = stream.read(64)
        offset = struct.unpack_from("<Q", header, 40)[0]
        stride, count = struct.unpack_from("<HH", header, 58)
        if not offset:
            return [], []
        if stride != 64 or offset + stride > path.stat().st_size:
            raise ValueError("无效的 ELF64 节头")
        stream.seek(offset)
        if count == 0:
            count = struct.unpack("<II4QII2Q", stream.read(64))[5]
            stream.seek(offset)
        if offset + stride * count > path.stat().st_size:
            raise ValueError("无效的 ELF64 节表")
        sections = [struct.unpack("<II4QII2Q", stream.read(64)) for _ in range(count)]
        for _, kind, flags, addr, off, size, _, _, _, entsize in sections:
            if flags & 2 and size:
                allocated.append((addr, addr + size, off, kind, bool(flags & 4)))
            if flags & 2 and not flags & 4 and size:
                result.add((addr, addr + size))
            if kind in (2, 11) and entsize == 24:
                if size % entsize or off + size > path.stat().st_size:
                    raise ValueError("无效的 ELF64 符号表")
                stream.seek(off)
                for _ in range(size // entsize):
                    _, info, _, index, value, length = struct.unpack(
                        "<IBBHQQ", stream.read(24)
                    )
                    if info & 15 == 1 and 0 < index < count:
                        sec = sections[index]
                        if (
                            sec[2] & 6 == 6
                            and sec[3] <= value < value + length <= sec[3] + sec[5]
                        ):
                            result.add((value, value + length))
        # Independently verify an RX-mapped ELF64 header and program table.
        # No arbitrary unsectioned prefix or gap can be classified as metadata.
        entry, phoff = struct.unpack_from("<QQ", header, 24)
        ehsize, phsize, phnum = struct.unpack_from("<HHH", header, 52)
        end = 64 + phnum * 56
        if (not entry and phoff == ehsize == 64 and phsize == 56 and end <= path.stat().st_size
                and allocated and min(s[0] for s in allocated) == end
                and min((s[2] for s in allocated if s[3] != 8), default=None) == end):
            stream.seek(64)
            for _ in range(phnum):
                kind, flags, off, va, _, size, _, _ = struct.unpack("<II6Q", stream.read(56))
                if (kind == 1 and flags == 5 and off == va == 0
                        and any(x == pos and y <= size and exe and typ != 8
                                for x, y, pos, typ, exe in allocated)):
                    result.add((0,end))
    return sorted(allocated), sorted(result)


def data_ranges(path):
    return section_ranges(path)[1]


def section_plan(base, size, file_offset, allocated):
    """None denotes malformed coverage; an empty plan requests segment decoding."""
    end = base + size
    spans = []
    for lo, hi, off, sec_type, executable in allocated:
        if hi <= base or lo >= end:
            continue
        if (
            lo < base or hi > end or off != file_offset + lo - base
            or sec_type == 8 or (spans and lo < spans[-1][1])
        ):
            return None
        spans.append((lo, hi, "instruction" if executable else "data"))
    if not any(kind == "instruction" for _, _, kind in spans):
        return []
    plan = []
    cursor = base
    for lo, hi, kind in spans:
        if cursor < lo:
            plan.append((cursor, lo, "padding" if cursor != base else "unsectioned"))
        plan.append((lo, hi, kind))
        cursor = hi
    if cursor < end:
        plan.append((cursor, end, "unsectioned"))
    return plan


def padding_valid(raw):
    if raw.count(0) == len(raw) or raw.count(0xcc) == len(raw):
        return True
    return all(ins.mnemonic == Mnemonic.NOP and not ins.is_invalid for ins in Decoder(64, raw))


def mapped_rows(raw, base, data, plan):
    if plan is None:
        yield base, raw, "invalid allocated section range", False, "invalid"
        return
    for lo, hi, kind in plan or [(base, base + len(raw), "instruction")]:
        piece = raw[lo - base : hi - base]
        if kind == "padding":
            yield lo, piece, "ELF padding", padding_valid(piece), kind
        else:
            for addr, enc, op, valid in rows(piece, lo, data):
                yield addr, enc, op, valid, "data" if valid is None else "instruction"


def rows(data, base, ranges=()):
    end = base + len(data)
    cursor = base
    for start, stop in [*ranges, (end, end)]:
        if stop <= cursor or start > end:
            continue
        boundary = min(start, end)
        if cursor < boundary:
            decoder = Decoder(64, data[cursor - base : boundary - base], ip=cursor)
            for instruction in decoder:
                pc = instruction.ip
                raw = data[pc - base : pc - base + instruction.len]
                yield pc, raw, str(instruction), not instruction.is_invalid
        cursor = max(cursor, boundary)
        while cursor < min(stop, end):
            size = min(32, stop - cursor, end - cursor)
            yield cursor, data[cursor - base : cursor - base + size], "ELF data", None
            cursor += size


def _plans(maps, offsets, sections):
    return {base: section_plan(base, len(raw), offsets[base], sections)
            for base, (_, _, raw) in maps.items()}


def _stream(maps, plans, data):
    for base in sorted(maps):
        yield from mapped_rows(maps[base][2], base, data, plans[base])


def _relative(a, b, left, right):
    # Diagnostic only. Pair mappings and executable sections by ordinal when
    # counts agree. Never let a shifted byte contribute to the absolute verdict.
    result = []
    if len(a) != len(b):
        return result
    for x, y in zip(sorted(a), sorted(b)):
        pair = dict(originalBase=hex(x), rebuiltBase=hex(y), delta=y-x, sections=[])
        result.append(pair)
        if left[x] is None or right[y] is None:
            continue
        old = [(lo, hi) for lo, hi, k in left[x] if k == "instruction"]
        new = [(lo, hi) for lo, hi, k in right[y] if k == "instruction"]
        if len(old) != len(new):
            continue
        for (lo, hi), (start, end) in zip(old, new):
            l = a[x][2][lo-x:hi-x]
            r = b[y][2][start-y:end-y]
            pair["sections"].append(dict(original=hex(lo), rebuilt=hex(start), delta=start-lo,
                                         originalBytes=len(l), rebuiltBytes=len(r),
                                         equalBytesAtOffset=sum(i == j for i, j in zip(l, r))))
    return result


def verify(original, rebuilt, ledger, *, legacy_pairing=False):
    a, aoffset, image = _read_mappings(original)
    b, boffset, candidate = _read_mappings(rebuilt)
    asects, adata = section_ranges(original)
    bsects, bdata = section_ranges(rebuilt)
    left, right = _plans(a, aoffset, asects), _plans(b, boffset, bsects)
    geometry_equal = left == right and None not in left.values()
    bytes_equal = bool(a) and a == b
    matched = original_count = rebuilt_count = matched_bytes = unknown = 0
    if legacy_pairing:
        # Only used to authenticate pre-M5 archive receipts.
        def legacy(maps, offsets, sections, data):
            for base in sorted(a.keys() | b.keys()):
                raw = maps.get(base, (None, 0, b""))[2]
                plan = section_plan(base, len(raw), offsets.get(base, 0), sections)
                for row in mapped_rows(raw, base, data, plan):
                    yield (base, row[0]), *row[1:]
        old = legacy(a, aoffset, asects, adata)
        new = legacy(b, boffset, bsects, bdata)
    else:
        old, new = _stream(a, left, adata), _stream(b, right, bdata)
    with ledger.open("w") as output:
        x, y = next(old, None), next(new, None)
        while x is not None or y is not None:
            pc = min(row[0] for row in (x, y) if row is not None)
            l = x if x and x[0] == pc else None
            r = y if y and y[0] == pc else None
            equal = bool(l and r and l[4] == r[4] and l[3] is not False
                         and r[3] is not False and l[1] == r[1])
            kind = (l or r)[4]
            original_count += bool(l and l[4] == "instruction" and l[3])
            rebuilt_count += bool(r and r[4] == "instruction" and r[3])
            unknown += bool(l and l[3] is False) + bool(r and r[3] is False)
            matched += equal and kind == "instruction"
            matched_bytes += len(l[1]) if equal else 0
            output.write(
                json.dumps(
                    dict(
                        address=hex(pc[1] if legacy_pairing else pc),
                        original=l[1].hex() if l else None,
                        rebuilt=r[1].hex() if r else None,
                        instruction=l[2] if l else None,
                        rebuiltInstruction=r[2] if r else None,
                        equal=equal,
                        kind=kind,
                    )
                )
                + "\n"
            )
            if l:
                x = next(old, None)
            if r:
                y = next(new, None)
    size = sum(len(v[2]) for v in a.values())
    exact = (image == candidate and bytes_equal and geometry_equal and not unknown
             and matched_bytes == size and bool(original_count))
    return dict(
        exact=exact,
        decoder="iced-x86 1.21.0",
        originalSha256=sha256(original),
        rebuiltSha256=sha256(rebuilt),
        originalInstructions=original_count,
        rebuiltInstructions=rebuilt_count,
        matchedInstructions=matched,
        originalBytes=size,
        matchedBytes=matched_bytes,
        undecoded=unknown,
        executableMappingsEqual=bytes_equal,
        sectionBoundariesEqual=geometry_equal,
        boundariesConfirmed=exact,
        **({} if legacy_pairing else {"relativeMappings": _relative(a, b, left, right)}),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("rebuilt", type=Path)
    parser.add_argument("--ledger", type=Path, required=True)
    args = parser.parse_args()
    report = verify(args.original, args.rebuilt, args.ledger)
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["exact"] else 1)
