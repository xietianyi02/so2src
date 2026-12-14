"""Classify complete incoming SysV MEMORY arguments using DWARF types."""

from synthesis import elf_layout
from synthesis.elf_types import canonical


def ordinary(types, key, seen=(), *, constructing=False):
    node = types.nodes.get(key)
    if (not node or key not in types.names or key in seen or node["tag"] not in elf_layout.RECORDS
            or node["layout"] != "dwarf-exact" or node["callingConvention"] == 4
            or node["virtualMethods"] or not node["size"] or node["size"] > 4096
            or any(not constructing or m["role"] != "constructor" for m in node["specialMembers"])):
        return False
    for base in node["bases"]:
        parent = types.nodes.get(base["type"].get("record"))
        if (base["virtual"] or base["offset"] != 0 or not elf_layout.empty_base(types, parent)
                or parent["specialMembers"]):
            return False
    end = 0
    for member in elf_layout.members(node):
        t = member["type"]
        width = member["size"]
        if (not width or member["byteOffset"] < end or width != types.width(t)
                or not member.get("name") or not set(canonical(t)) <= {"pointer_type", "const_type"}
                or canonical(t)[:1] == ["const_type"] or "array" in t):
            return False
        if types.simple(t):
            if member["byteOffset"] % width:
                return False
        elif not ordinary(types, t.get("record"), (*seen, key)):
            return False
        end = member["byteOffset"] + width
    return end <= node["size"]


def incoming(fn):
    """Only classify homogeneous, large, normally aligned memory arguments.

    An object with vector members or an invisible reference does not satisfy
    this classification. A register-passed scalar prefix is harmless.
    """
    if not fn.types.cpp or not fn.node.get("signature") or not getattr(fn, "args", ()):
        return {}
    offset, registers = 8, 6 - int(bool(fn.receiver))
    slots = {}
    for spec, name in zip(fn.args, fn.variables, strict=True):
        if fn.types.simple(spec):
            if registers:
                registers -= 1
            else:
                offset += 8
            continue
        size = fn.types.width(spec)
        if not (size and size > 16 and not canonical(spec) and ordinary(fn.types, spec.get("record"))):
            return {}
        slots[offset] = (name, spec)
        offset += (size + 7) & -8
    return slots
