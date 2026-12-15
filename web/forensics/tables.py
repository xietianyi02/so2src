"""Atomic evidence tables. Hash the same canonical JSON as run_metrics.identity."""
from hashlib import sha256
import json
from time import monotonic


def _pieces(value, encoder, depth=0):
    # Tables are either a list of rows or a mapping of collections. Keep the
    # C encoder for each row, never materialize a multi-GB table as a string.
    if depth < 2 and isinstance(value, dict):
        yield "{"
        keys = sorted(value) if encoder.sort_keys else value
        for pos, key in enumerate(keys):
            if pos:
                yield ","
            if isinstance(key, str):
                yield encoder.encode(key)
                yield ":"
                yield from _pieces(value[key], encoder, depth + 1)
            else:
                # Match JSONEncoder's handling of numeric, bool and null keys.
                yield encoder.encode({key: value[key]})[1:-1]
        yield "}"
    elif depth < 2 and isinstance(value, (list, tuple)):
        yield "["
        for pos, row in enumerate(value):
            if pos:
                yield ","
            yield encoder.encode(row)
        yield "]"
    else:
        yield encoder.encode(value)


def _blocks(value, canonical):
    encoder = json.JSONEncoder(sort_keys=canonical, ensure_ascii=canonical, separators=(",", ":"))
    buf = bytearray()
    for piece in _pieces(value, encoder):
        buf.extend(piece.encode())
        if len(buf) >= 256 << 10:
            yield buf
            buf = bytearray()
    if buf:
        yield buf


def identity(value):
    checksum = sha256()
    for block in _blocks(value, True):
        checksum.update(block)
    return checksum.hexdigest()


def write(path, value, *, canonical=False):
    start = monotonic()
    tmp = path.with_suffix(path.suffix + ".new")
    checksum = sha256() if canonical else None
    try:
        with tmp.open("wb") as out:
            for block in _blocks(value, canonical):
                out.write(block)
                if checksum is not None:
                    checksum.update(block)
            size = out.tell()
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dict(bytes=size, seconds=round(monotonic() - start, 3),
                contentSha256=checksum.hexdigest() if checksum is not None else None)
