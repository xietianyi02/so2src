"""Request compiler-defined special members for fully observed value construction.

These are declarations tied to the original type and member DIEs. They cannot
stand in for a function with code or external linkage. In particular an empty
source body is never an alternative to an explicitly defaulted declaration.
"""
from dataclasses import dataclass

from elftools.elf.elffile import ELFFile

from forensics.dwarf import lifetime_symbols
from synthesis.elf_types import require


@dataclass(frozen=True)
class Request:
    record: str
    die: int
    role: str
    arity: int
    source: str


def request(types, key, member):
    record = types.nodes[key]
    method = types.methods.get((member["cu"], member["die"]))
    role = member["role"]
    require(record["layout"] == "dwarf-exact" and not record["virtualMethods"]
            and member in record["specialMembers"] and not member.get("virtuality")
            and not any(member.get(k) for k in ("deleted", "defaulted", "linkage"))
            and (role == "destructor" or role == "constructor"
                 and (not member["parameters"] or member["transferKind"] == "copy"))
            and method and method["status"] == "proposed" and method["role"] == role
            and method["owner"] == record["die"] and method["cu"] == record["cu"]
            and method["signatureDie"] == member["die"] and not method.get("linkage")
            and not method.get("deleted") and not method.get("static") and not method.get("qualifiers"),
            "unavailable-default-member")
    source = f'inline {types.names[key]}::{method["selector"]}({method["parameters"]}) = default;'
    return Request(key, member["die"], role, len(member["parameters"]), source)


def bind(index, requests, graph, manifest, raw, obj):
    """Bind each type request to a single Clang redeclaration at its generated range.

    The user's code is never searched for a matching spelling. A generated
    declaration must still refer to a pre-existing class member. Reject any
    out-of-line entry or reference in either ELF, including base variants.
    """
    if not requests:
        return set()
    if index is None:
        raise ValueError("missing special member declaration index")
    records = {"type:{cu:x}:{die:x}".format(**item) for item in manifest.get("types", ())
               if not item["system"]}
    ordinary = {symbol for n in graph["entities"].values() if n["kind"] == "FuncNode"
                for symbol in (n["name"], *n.get("aliases", ()))}
    with obj.open("rb") as stream:
        table = ELFFile(stream).get_section_by_name(".symtab")
        if not table:
            raise ValueError("missing symbol table for default members")
        ordinary.update(s.name for s in table.iter_symbols())
    matched = set()
    for start, req in requests.items():
        end = start + len(req.source.encode())
        rows = [r for group in index["functions"].values() for r in group if r["span"]
                and start <= r["span"][0] < r["span"][1] <= end]
        if req.record not in records or len(rows) != 1 or raw[start:end] != req.source.encode():
            raise ValueError(f"missing requested type declaration {req.record} at DIE {req.die:x}")
        row, = rows
        kind = "CXXConstructorDecl" if req.role == "constructor" else "CXXDestructorDecl"
        names = lifetime_symbols(row["symbol"], req.role, declaration=True)
        if (row["kind"] != kind or not row["compilerDefault"] or not row["priorDeclaration"]
                or row["arity"] != req.arity or not row["inline"] or row["macro"]
                or row["virtual"] or not names or names & ordinary):
            raise ValueError("unconfirmed or non-elided default member " + row["symbol"])
        ordinary.update(names)
        matched.add(row["span"])
    return matched
