"""Recover a missing project scalar alias from its owning CU, never from the draft spelling."""
from collections import defaultdict
import re

from elftools.elf.elffile import ELFFile

import dwarf_header_gen as types
from forensics import dwarf, header_probe
import project_layout
from source_safety import safe_source


def missing(diagnostic, plan):
    """Accept only qualified, located type diagnostics reported by the target driver."""
    owners = {t["source"]: t for t in plan if t["language"] == "c++" and t.get("cuOffset") is not None}
    requests = defaultdict(set)
    for message in diagnostic["diagnostics"]:
        if "error:" not in message:
            continue
        location = re.fullmatch(r"(.+?):[0-9]+:[0-9]+: (?:fatal )?error: (.*)", message)
        if not location or location[1].removeprefix("./") not in owners:
            return {}
        file = location[1].removeprefix("./")
        text = location[2].replace("‘", "'").replace("’", "'")
        info = (re.match(r"no type named '([^']+)' in namespace '([^']+)'", text) or
                re.match(r"'([^']+)' in namespace '([^']+)' does not name a type", text))
        if not info:
            return {}
        name, namespace = info.groups()
        parts = (*namespace.split("::"), name)
        if (parts[0] == "std" or any(not k.isascii() or not k.isidentifier() or k.startswith("__") for k in parts)):
            return {}
        requests[file].add("::".join(parts))
    return {k: sorted(v) for k, v in requests.items()}


def _alias(die, files):
    declaration = files.declaration(die)
    if (die.tag != "DW_TAG_typedef" or declaration["origin"] != "project"
            or not types.scope(die) or not (base := types._scalar_alias(die))):
        raise ValueError("unconfirmed-project-alias")
    concrete = die
    while concrete.tag == "DW_TAG_typedef":
        concrete = dwarf.target(concrete)
    size = types.attribute(concrete, "byte_size")
    if type(size) is not int or size <= 0:
        raise ValueError("unconfirmed-scalar-width")
    return dict(qualified=dwarf.qualified(die), declaration=dwarf.ref(die), base=dwarf.ref(concrete),
                type=base, size=size, alignment=types.alignment_hint(die), encoding=types.attribute(concrete, "encoding"))


def _declaration(row):
    *namespace, name = row["qualified"].split("::")
    return types.wrapped(namespace, f"typedef {row['type']} {name};").replace("\n", " ")


def recover(original, plan, source, requests, profile):
    """Only append to an unshared registered project header. Do not replace a header set."""
    by_source = {tu["source"]: tu for tu in plan}
    result, evidence = dict(source), []
    with original.open("rb") as stream:
        elf = ELFFile(stream)
        if not elf.has_dwarf_info(strict=True):
            raise ValueError("missing-dwarf")
        debug = elf.get_dwarf_info(follow_links=False)
        files = dwarf.SourceFiles(debug, profile)
        for file, names in requests.items():
            tu = by_source[file]
            header = tu["header"]
            if (not header.startswith("include/") or sum(header in (t["header"], *t.get("extraHeaders", ()))
                                                        for t in plan) != 1):
                raise ValueError("ambiguous-header-ownership")
            cu = debug.get_CU_at(tu["cuOffset"])
            hits = defaultdict(list)
            for die in cu.iter_DIEs():
                if (die.tag in types.RECORDS | {"DW_TAG_typedef", "DW_TAG_enumeration_type"}
                        and (name := dwarf.qualified(die)) in names):
                    hits[name].append(die)
            if any(len(hits[name]) != 1 for name in names):
                raise ValueError("missing-or-ambiguous-type")
            additions = []
            for name in names:
                die, = hits[name]
                proof = _alias(die, files)
                additions.append(_declaration(proof))
                evidence.append(dict(proof, file=file, header=header))
            result[header] += ("\n" + "\n".join(additions) + "\n").encode("ascii")
            safe_source(result[header].decode(), declarations=True, language="c++",
                        **project_layout.source_policy(plan))
    return result, evidence


def probe(profile, evidence):
    declarations = [_declaration(r) for r in evidence]
    specs = [(r["qualified"], r["size"], r["alignment"]) for r in evidence]
    return header_probe.check(dict(profile, language="c++"), (), specs, declarations)
