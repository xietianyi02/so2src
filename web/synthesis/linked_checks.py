"""Negative search witnesses for changed link-time operands on otherwise exact objects."""
from elftools.elf.elffile import ELFFile

import elf_verify
from function_diff import decode
from obj_verify import Image


def _rows(image, base, size):
    section, pos = image.locate(base)
    if section is not None:
        raw = image.data(section)[pos:pos + size]
        if len(raw) == size:
            return decode(raw, base)


def _check(a, b, entry):
    start = int(entry["address"], 16)
    size = entry["originalBytes"]
    if not entry.get("candidateAddress") or entry["candidateBytes"] != size:
        return "unpaired-linked-span"
    dest = int(entry["candidateAddress"], 16)
    left, right = _rows(a, start, size), _rows(b, dest, size)
    if not left or not right or left.keys() != right.keys():
        return "linked-instruction-boundary"
    names = {int(r["offset"], 16): r["symbol"] for r in entry["object"]["relocations"]}
    for offset, old in left.items():
        new = right[offset]
        if old.target is None:
            if old.raw != new.raw:
                return "linked-encoding"
            continue
        if not old.same_reference_form(new):
            return "linked-reference-form"
        if start <= old.target < start + size:
            if old.target - start != new.target - dest:
                return "linked-internal-target"
            continue
        symbol = names.get(offset + old.field[0])
        expected = a.original_target(old, symbol)
        if expected is None or b.original_target(new, symbol) != expected:
            return "linked-reference-target"


def failures(original, candidate, units, report):
    """Never grant a proof. Only reject when the final link changes a measured body/target."""
    exact = [r for r in report["units"][:len(units)] if r.get("object_exact") is True]
    if not exact:
        return {}
    with original.open("rb") as a, candidate.open("rb") as b:
        left, right = Image(ELFFile(a), units), Image(ELFFile(b), elf_verify.inspect(candidate)["units"])
        return {r["key"]: problem for r in exact if (problem := _check(left, right, r))}
