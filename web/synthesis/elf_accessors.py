"""DWARF register numbering and canonical formal types for the expression lifter."""
from iced_x86 import Register as R

from dwarf_header_gen import attribute
from forensics import dwarf, graph_types
from synthesis.elf_types import canonical, require


DWARF_GPRS = (R.RAX, R.RDX, R.RCX, R.RBX, R.RSI, R.RDI, R.RBP, R.RSP,
              R.R8, R.R9, R.R10, R.R11, R.R12, R.R13, R.R14, R.R15)


def parameters(data, method):
    cu = data.debug_unit()
    require(method["cu"] == cu.cu_offset, "cross-cu-inline-declaration")
    decl = cu.get_DIE_from_refaddr(method["signatureDie"])
    args = []
    for param in decl.iter_children():
        require(param.tag != "DW_TAG_unspecified_parameters", "variadic-inline")
        if param.tag == "DW_TAG_formal_parameter" and not attribute(param, "artificial"):
            args.append(graph_types.describe(dwarf.target(param)))
    return args


def same_type(a, b):
    return (canonical(a) == canonical(b) and a.get("record") == b.get("record")
            and a.get("typeRef") == b.get("typeRef") and a["name"] == b["name"])
