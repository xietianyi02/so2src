"""Recover selected SysV variadic C imports using the actual argument contract.

Parse conversion specifications in a referenced ELF string, never in a
candidate source file. Unknown formats or argument classes stop generation.
"""
from iced_x86 import Register as R

from synthesis import elf_c, elf_layout
from synthesis.elf_types import canonical, is_void, require


def conversions(fmt):
    require(fmt is not None, "nonliteral-format")
    i = 0
    while i < len(fmt):
        if fmt[i] != "%":
            i += 1
            continue
        i += 1
        if fmt[i:i+1] == "%":
            i += 1
            continue
        while i < len(fmt) and fmt[i] in "-+ #0":
            i += 1
        for part in ("", "."):
            if part:
                if fmt[i:i+1] != part:
                    break
                i += 1
            if fmt[i:i+1] == "*":
                yield elf_c.INT
                i += 1
            else:
                while i < len(fmt) and fmt[i].isdigit():
                    i += 1
        length = next((s for s in ("ll", "hh", "h", "l", "z", "t", "j") if fmt.startswith(s, i)), "")
        i += len(length)
        require(i < len(fmt), "incomplete-format")
        code = fmt[i]
        i += 1
        if code == "s" and not length:
            yield elf_c.STRING
        elif code == "p" and not length:
            yield elf_c.POINTER
        elif code == "c" and not length:
            yield elf_c.INT
        else:
            require(code in "diuoxX", "unsupported-conversion")
            signed = code in "di" or length in ("h", "hh")
            long_type = length in ("l", "ll", "z", "t", "j")
            base = "long long" if length == "ll" else "long" if long_type else "int"
            yield dict(elf_c.integer(8 if long_type else 4), name=("" if signed else "unsigned ") + base,
                       encoding=5 if signed else 7)


def string_arg(state, value, *, writable=False, extent=None):
    require(value.kind == "pointer" and value.spec, "unknown-string-argument")
    spec = value.spec
    if record := spec.get("record"):
        # The address of a leading array can be identical to this. Prove
        # its element type and its real bound before passing the field.
        node = state.fn.types.nodes[record]
        member, base = elf_layout.subobject(node, state.fn.types, 0)
        require(not base and member and member["type"].get("array") and not member["byteOffset"]
                and (not writable or extent is not None and extent <= member["size"]), "unknown-byte-array")
        value = state.data.access(state.fn, value, 0, 0, None, 1, True)
        spec = value.spec
    mods = canonical(spec)
    require((mods == ["pointer_type"] or not writable and mods == ["pointer_type", "const_type"])
            and spec.get("encoding") == elf_c.STRING["encoding"] and spec.get("size") == 1
            and spec.get("name") == elf_c.STRING["name"], "not-a-byte-string")
    return value.text


def dispatch(state, symbol, tail):
    from synthesis.elf_calls import emit, operands

    if (symbol not in ("open", "open64", "snprintf", "sprintf", "printf")
            or symbol in state.data.defined or not state.fn.types.cpp):
        return False
    require(state.get(R.AL).constant == 0, "variadic-vector-arguments")
    require(not tail or is_void(state.fn.result) or state.fn.types.width(state.fn.result) == 4,
            "incompatible-variadic-return")
    if symbol in ("open", "open64"):
        path, flags = operands(state, 2)
        require(flags.constant is not None, "unknown-open-flags")
        args = [string_arg(state, path), f"static_cast<int>({flags.text})"]
        # Linux x86-64 O_CREAT and the file-creation bit of O_TMPFILE.
        if flags.constant & (0o100 | 0o20000000):
            mode = operands(state, 3)[2]
            require(mode.kind == "number" and mode.width >= 4, "unknown-open-mode")
            args.append(f"static_cast<mode_t>({mode.text})")
        header, prefix = "fcntl.h", "::"
    else:
        count = {"printf": 1, "sprintf": 2, "snprintf": 3}[symbol]
        fixed = operands(state, count)
        fmt = fixed[-1]
        require(fmt.literal_text is not None, "missing-format-string")
        args = []
        if count == 3:
            bound = fixed[1]
            require(bound.kind == "number" and (bound.width == 8 or bound.zero_upper), "untyped-format-limit")
            args.extend([string_arg(state, fixed[0], writable=True, extent=bound.constant), bound.text])
        elif count == 2:
            args.append(string_arg(state, fixed[0], writable=True))
        args.append(fmt.text)
        specs = list(conversions(fmt.literal_text))
        variable = operands(state, count + len(specs))[count:]
        for arg, spec in zip(variable, specs, strict=True):
            if spec == elf_c.STRING:
                args.append(string_arg(state, arg))
            elif spec == elf_c.POINTER:
                require(arg.kind == "pointer", "nonpointer-format-value")
                args.append(f"static_cast<const void *>({arg.text})")
            else:
                arg = state.bits(arg)
                require(arg.kind == "number" and arg.width >= spec["size"], "unknown-format-value")
                args.append(f'static_cast<{spec["name"]}>({arg.text})')
        header, prefix = "cstdio", "std::"
    state.fn.props.forwards.append(f"#include <{header}>")
    emit(state, f'{prefix}{symbol}({", ".join(args)})', "number", 4, spec=elf_c.INT, tail=tail)
    return True
