"""Compare executable ELF64 mappings using raw program headers and the iced-x86 decoder."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path
import struct

from iced_x86 import Decoder


def sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def mappings(path):
    result = {}
    with path.open("rb") as stream:
        header = stream.read(64)
        if (
            len(header) != 64
            or header[:7] != b"\x7fELF\x02\x01\x01"
            or struct.unpack_from("<HH", header, 16) != (3, 62)
        ):
            raise ValueError("需要小端 Linux x86-64 ET_DYN")
        (start,) = struct.unpack_from("<Q", header, 32)
        stride, count = struct.unpack_from("<HH", header, 54)
        if stride != 56 or start + count * stride > path.stat().st_size:
            raise ValueError("无效的 ELF 程序头")
        for i in range(count):
            stream.seek(start + stride * i)
            kind, flags, off, va, _, size, memory, _ = struct.unpack(
                "<II6Q", stream.read(stride)
            )
            if kind != 1 or not flags & 1:
                continue
            if size > memory or off + size > path.stat().st_size or va in result:
                raise ValueError("无效的可执行映射")
            stream.seek(off)
            result[va] = (flags, memory, stream.read(size))
    end = 0
    for base, (_, memory, _) in sorted(result.items()):
        if base < end:
            raise ValueError("可执行映射重叠")
        end = base + memory
    return result


def data_ranges(path):
    """Read ELF64 section and symbol records directly, independently of pyelftools."""
    result = set()
    with path.open("rb") as stream:
        header = stream.read(64)
        offset = struct.unpack_from("<Q", header, 40)[0]
        stride, count = struct.unpack_from("<HH", header, 58)
        if not offset:
            return []
        if stride != 64:
            raise ValueError("无效的 ELF64 节头长度")
        stream.seek(offset)
        if count == 0:
            count = struct.unpack("<II4QII2Q", stream.read(64))[5]
            stream.seek(offset)
        if offset + stride * count > path.stat().st_size:
            raise ValueError("无效的 ELF64 节表")
        sections = [struct.unpack("<II4QII2Q", stream.read(64)) for _ in range(count)]
        for _, kind, flags, addr, off, size, _, _, _, entsize in sections:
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
                            sec[2] & 4
                            and sec[3] <= value < value + length <= sec[3] + sec[5]
                        ):
                            result.add((value, value + length))
    return sorted(result)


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


def verify(original, rebuilt, ledger):
    a, b = mappings(original), mappings(rebuilt)
    adata, bdata = data_ranges(original), data_ranges(rebuilt)
    bytes_equal = bool(a) and a.keys() == b.keys()
    matched = original_count = rebuilt_count = matched_bytes = unknown = 0
    with ledger.open("w") as output:
        for base in sorted(a.keys() | b.keys()):
            lflags, lmem, left = a.get(base, (None, 0, b""))
            rflags, rmem, right = b.get(base, (None, 0, b""))
            bytes_equal &= (lflags, lmem, left) == (rflags, rmem, right)
            old, new = iter(rows(left, base, adata)), iter(rows(right, base, bdata))
            x, y = next(old, None), next(new, None)
            while x is not None or y is not None:
                pc = min(row[0] for row in (x, y) if row is not None)
                l = x if x and x[0] == pc else None
                r = y if y and y[0] == pc else None
                equal = bool(l and r and l[3] and r[3] and l[1] == r[1])
                same_data = bool(
                    l and r and l[3] is None and r[3] is None and l[1] == r[1]
                )
                original_count += bool(l and l[3])
                rebuilt_count += bool(r and r[3])
                unknown += bool(l and l[3] is False) + bool(r and r[3] is False)
                matched += equal
                matched_bytes += len(l[1]) if equal or same_data else 0
                output.write(
                    json.dumps(
                        dict(
                            address=hex(pc),
                            original=l[1].hex() if l else None,
                            rebuilt=r[1].hex() if r else None,
                            instruction=l[2] if l else None,
                            rebuiltInstruction=r[2] if r else None,
                            equal=equal or same_data,
                            kind="data" if l and l[3] is None else "instruction",
                        )
                    )
                    + "\n"
                )
                if l:
                    x = next(old, None)
                if r:
                    y = next(new, None)
    size = sum(len(v[2]) for v in a.values())
    return dict(
        exact=bool(
            bytes_equal and not unknown and matched_bytes == size and original_count
        ),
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
        boundariesConfirmed=bool(original_count)
        and not unknown
        and matched_bytes == size,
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
