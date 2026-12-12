"""Resolve source lines for the UI only, independent of the verifier's verdict."""
import re

import clang_frontend
import rebuild
from source_batches import declarator_name, descendants, parse
from verify_boundaries import key


def locations(source, units, profile):
    """Optional navigation only. Proofs always come from a fresh object file."""
    locations = {}
    for tu in rebuild.project_units(source):
        raw = (source / tu["source"]).read_bytes()
        names = {}
        if tu["language"] == "c++":
            roots = clang_frontend.tree(source, tu, profile)
            for name, start, _, _ in clang_frontend.definitions(roots, 0, raw):
                names.setdefault(name, []).append(start)
        else:
            for fn in descendants(parse(raw.decode(), "c"), "function_definition"):
                names.setdefault(declarator_name(fn), []).append(fn.start_byte)
        for u in units:
            if u["address"] not in tu["addresses"]:
                continue
            # Clang reports the complete constructor/destructor for a source
            # definition also emitted as a base or deleting ABI entry point.
            name = u["name"]
            if name not in names and name.startswith("_ZN"):
                name = re.sub(r"D[02]Ev$", "D1Ev", name)
                name = re.sub(r"C2E", "C1E", name)
            starts = names.get(name, [])
            if len(starts) == 1:
                locations[key(u)] = dict(file=tu["source"], line=1 + raw.count(b"\n", 0, starts[0]))
    return locations
