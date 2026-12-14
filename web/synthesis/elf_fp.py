"""Typed SSE values in the SysV expression lifter.

Track the four 32-bit words of an XMM register independently. In particular,
an unpack with a constant high word can put an integer into the significand
of an IEEE double. The exponent and the subtracted bias determine its exact
weight. Only a complete, disjoint reconstruction can become a scalar cast.
"""
from dataclasses import dataclass
import math
import struct

from iced_x86 import MemorySizeExt, Mnemonic as M, OpKind, Register as R, RegisterExt

from synthesis.elf_types import Unsupported, require


@dataclass(frozen=True)
class Part:
    base: object
    offset: int


@dataclass(frozen=True)
class Scalar:
    text: str
    width: int


def width(spec):
    if not spec.get("indirect") and spec.get("encoding") == 4 and spec.get("size") in (4, 8):
        return spec["size"]


def scalar_words(value, old=()):
    n = value.width // 4
    return (value,) * n + (old[n:] if old else (None,) * (4 - n))


def operand(state, ins):
    if ins.op1_kind == OpKind.REGISTER:
        return require(state.fp.get(ins.op1_register), "unknown-vector-input")
    require(ins.op1_kind == OpKind.MEMORY and ins.is_ip_rel_memory_operand and not ins.segment_prefix,
            "unknown-vector-address")
    size, address = MemorySizeExt.size(ins.memory_size), ins.ip_rel_memory_address
    idx, _ = state.data.image.locate(address)
    require(size in (4, 8, 16) and idx is not None and not state.data.image.sections[idx]["sh_flags"] & 1
            and not state.data.references(address, size), "nonconstant-vector")
    raw = state.data.read(address, size)
    return tuple(v for v, in struct.iter_unpack("<I", raw)) + (0,) * (4 - size // 4)


def number(words, size):
    lane = words[:size // 4]
    x = lane[0]
    if isinstance(x, Scalar) and x.width == size and all(w is x for w in lane):
        return x.text
    require(all(type(w) is int for w in lane), "incomplete-scalar-lane")
    raw = b"".join(w.to_bytes(4, "little") for w in lane)
    f, = struct.unpack("<d" if size == 8 else "<f", raw)
    require(math.isfinite(f), "nonfinite-constant")
    return f.hex() + ("f" if size == 4 else "")


def unbias(words, biases):
    lanes = ()
    for i in range(0, 4, 2):
        part, high = words[i:i+2]
        require(isinstance(part, Part) and type(high) is int and biases[i:i+2] == (0, high),
                "inconsistent-vector-bias")
        # In a normal positive finite binary64 there are 52 fraction bits.
        # The variable low word always represents a nonnegative exact delta
        # from the same high word with its low fraction bits cleared.
        exp = high >> 20
        require(0 < exp < 2047 and exp - 1023 - 52 == part.offset,
                "nonintegral-lane-weight")
        lanes += (part, part)
    return lanes


def add_parts(a, b):
    from synthesis.elf_expressions import numeric
    x, y = a[0], b[0]
    require(isinstance(x, Part) and isinstance(y, Part) and a[1] is x and b[1] is y
            and x.base == y.base and {x.offset, y.offset} == {0, 32}, "incomplete-unsigned-conversion")
    return Scalar(f"((double)({numeric(x.base, 8)}))", 8)


_SCALAR = {M.ADDSD: ("+", 8), M.SUBSD: ("-", 8), M.MULSD: ("*", 8), M.DIVSD: ("/", 8),
           M.ADDSS: ("+", 4), M.SUBSS: ("-", 4), M.MULSS: ("*", 4), M.DIVSS: ("/", 4)}


def step(state, ins):
    from synthesis.elf_expressions import numeric
    if ins.op0_kind != OpKind.REGISTER or not RegisterExt.is_xmm(ins.op0_register):
        return False
    target, op = ins.op0_register, ins.mnemonic
    old = state.fp.get(target, (None,) * 4)
    if op == M.MOVQ and ins.op1_kind == OpKind.REGISTER and RegisterExt.is_gpr(ins.op1_register):
        v = state.get(ins.op1_register)
        require(v.width == 8 and v.kind == "number", "unknown-integer-vector")
        result = (Part(v, 0), Part(v, 32), 0, 0)
    elif op in (M.MOVDQA, M.MOVDQU, M.MOVAPD, M.MOVUPD, M.MOVAPS, M.MOVUPS):
        result = operand(state, ins)
    elif op in (M.MOVSD, M.MOVSS):
        n = 2 if op == M.MOVSD else 1
        result = operand(state, ins)[:n] + (old[n:] if ins.op1_kind == OpKind.REGISTER else (0,) * (4 - n))
    elif op in (M.CVTSI2SD, M.CVTSI2SS):
        value = state.read(ins, 1)
        size = 8 if op == M.CVTSI2SD else 4
        require(value.width in (4, 8), "integer-conversion-width")
        typ = "double" if size == 8 else "float"
        result = scalar_words(Scalar(f"(({typ})({numeric(value, value.width, True)}))", size), old)
    elif op in (M.PUNPCKLDQ, M.PUNPCKHDQ, M.UNPCKLPS, M.UNPCKHPS):
        start = 2 if op in (M.PUNPCKHDQ, M.UNPCKHPS) else 0
        rhs = operand(state, ins)
        result = tuple(w for i in range(start, start+2) for w in (old[i], rhs[i]))
    elif op in (M.UNPCKHPD, M.UNPCKLPD, M.PUNPCKHQDQ, M.PUNPCKLQDQ):
        start = 2 if op in (M.UNPCKHPD, M.PUNPCKHQDQ) else 0
        result = old[start:start+2] + operand(state, ins)[start:start+2]
    elif op == M.SUBPD:
        result = unbias(old, operand(state, ins))
    elif op in _SCALAR:
        token, size = _SCALAR[op]
        rhs = operand(state, ins)
        if op == M.ADDSD and isinstance(old[0], Part):
            value = add_parts(old, rhs)
        else:
            value = Scalar(f"({number(old, size)} {token} {number(rhs, size)})", size)
        result = scalar_words(value, old)
    else:
        raise Unsupported("unclassified-vector-expression")
    state.fp[target] = result
    state.zero_vectors = state.zero_vectors - {target}
    return True


def returned(state):
    return number(require(state.fp.get(R.XMM0), "unknown-floating-return"), width(state.fn.result))
