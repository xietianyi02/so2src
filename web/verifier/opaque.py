"""Re-derive opaque storage from the delivered AST and original CU, independent of generation."""

import itertools
from collections import defaultdict

from dwarf_header_gen import QUALIFIERS, attribute, scope, spelling
from elftools.elf.elffile import ELFFile

from verifier import consumers


def _original_array(field):
    seen = set()
    while "DW_AT_type" in field.attributes and field.offset not in seen:
        seen.add(field.offset)
        field = field.get_DIE_from_attribute("DW_AT_type")
        if field.tag not in QUALIFIERS:
            return field.tag == "DW_TAG_array_type"
    return False


def _slots(die, record):
    children = list(die.iter_children())
    members = [c for c in children if c.tag == "DW_TAG_member" and not attribute(c, "declaration")]
    size = attribute(die, "byte_size")
    offsets = [attribute(m, "data_member_location") for m in members] + [size]
    for i, member in enumerate(members):
        private = attribute(member, "accessibility", 3 if die.tag == "DW_TAG_class_type" else 1) == 3
        if not private or _original_array(member):
            continue
        offset, end = offsets[i : i + 2]
        for field in record["fields"]:
            if field["offset"] != offset or not field["byteArray"]:
                continue
            if (
                any(type(v) is not int or v < 0 for v in offsets)
                or any(a >= b for a, b in itertools.pairwise(offsets))
                or any(c.tag == "DW_TAG_inheritance" or attribute(c, "virtuality") for c in children)
                or any(
                    attribute(m, key) is not None
                    for m in members
                    for key in ("bit_size", "bit_offset", "data_bit_offset")
                )
                or record["bases"]
                or record["size"] != size
                or field["size"] != end - offset
                or attribute(die, "alignment", record["align"]) != record["align"]
            ):
                raise ValueError("opaque field boundary is not independently established")
            yield {
                "tu": record["tu"],
                "record": record["id"],
                "cu": die.cu.cu_offset,
                "owner": die.offset,
                "die": member.offset,
                "offset": offset,
                "width": end - offset,
                "size": size,
                "alignment": record["align"],
            }


def audit(original, info, plan, facts):
    """Never let a package omit a slot by deleting its ledger or renaming a field."""
    wanted = defaultdict(list)
    originals = {a: t.get("cuOffset") for t in info.get("translationUnits", ()) for a in t["addresses"]}
    for tu in plan:
        if tu["language"] != "c++":
            continue
        offsets = {originals[a] for a in tu["addresses"] if originals.get(a) is not None}
        for record in facts["records"].values():
            if record["tu"] != tu["source"] or not any(f["byteArray"] for f in record["fields"]):
                continue
            for offset in offsets:
                wanted[offset, record["qualified"]].append(record)
    found = []
    if wanted:
        with original.open("rb") as stream:
            dwarf = ELFFile(stream).get_dwarf_info(follow_links=False)
            for offset in sorted({k[0] for k in wanted}):
                for die in dwarf.get_CU_at(offset).iter_DIEs():
                    if die.tag not in ("DW_TAG_class_type", "DW_TAG_structure_type") or not attribute(
                        die, "byte_size"
                    ):
                        continue
                    names = scope(die, nested=True)
                    if names is None:
                        continue
                    name = "::".join([*names, spelling(die)])
                    for record in wanted.get((offset, name), ()):
                        found.extend(_slots(die, record))
    # Generation evidence can veto an incomplete scan. It can never establish
    # proof or prevent independent discovery in a package with a stripped ledger.
    built = {tu["source"] for tu in plan}
    expected = {
        (tu, s["cu"], s["owner"], s["die"], s["offset"], s["width"])
        for tu, slots in info.get("opaqueSlots", {}).items()
        if tu in built
        for s in slots
    }
    observed = {(s["tu"], s["cu"], s["owner"], s["die"], s["offset"], s["width"]) for s in found}
    if not expected <= observed:
        raise ValueError("unmapped unproven private field")
    if len({s["record"] for s in found}) != len(found):
        raise ValueError("ambiguous opaque storage")
    found.sort(key=lambda s: (s["tu"], s["cu"], s["die"]))
    return found, consumers.opaque_users(facts, found)


def check(original, source, info, spec, claims, expected=None):
    """Run again after isolation, using only the external original and replayed build inputs."""
    import rebuild

    plan = rebuild.project_units(source)
    if not any(
        t["language"] == "c++" and t.get("cuOffset") is not None for t in info.get("translationUnits", ())
    ):
        if expected:
            raise ValueError("opaque field without original CU")
        return []
    if not plan:
        plan = [
            {
                "source": "candidate.c",
                "language": info["language"],
                "object": "candidate.o",
                "addresses": [u["address"] for u in info["units"]],
            }
        ]
    facts = consumers.scan(source, list(spec["inputs"]), spec["profile"], info["units"], plan)
    slots, issues = audit(original, info, plan, facts)
    if expected is not None and slots != expected:
        raise ValueError("opaque field inventory mismatch")
    if slots:
        files = {s["tu"] for s in slots}
        addresses = {a for t in plan if t["source"] in files for a in t["addresses"]}
        relevant = {u.get("key", u["name"]) for u in info["units"] if u["address"] in addresses}
        bound = {k for fn in facts["functions"].values() if fn["tu"] in files for k in fn["keys"]}
        if (relevant & set(claims)) - bound:
            raise ValueError("cannot exclude opaque field consumption in unmapped definition")
    if issues.keys() & set(claims):
        raise ValueError("unproven opaque field consumer")
    return slots
