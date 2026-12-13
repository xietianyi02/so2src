"""Translate precheck layout witnesses into target probes without trusting their old verdicts."""
from verifier import nested


def family(facts, issue):
    root = facts.get("records", {}).get(issue.get("record"))
    if not root or root["qualified"] != issue.get("type") or root["file"] != issue.get("file"):
        return {}
    return nested._closure(root, facts["records"]) or {}


def provider(facts, issue, default):
    if issue["reason"] == "RECORD_LAYOUT_CONFLICT" and "dwarfLayouts" in issue:
        # An access through a containing record and an access through an inner
        # pointer can both identify the very same physical conflict.
        return family(facts, issue).get(issue.get("conflict"))
    return default


def _fields(fields, size):
    offsets, widths = {}, {}
    for name, start, width, encoding in fields:
        if (not isinstance(name, str) or not name.isidentifier() or name in offsets
                or type(start) is not int or type(width) is not int or start < 0 or width <= 0
                or start + width > size or encoding is None):
            raise ValueError("inconsistent nested field")
        offsets[name], widths[name] = start, width
    if not offsets:
        raise ValueError("missing nested fields")
    return offsets, widths


def constraints(job, issue, tu):
    """Match each nested DIE in the precheck CU before probing every user of the physical declaration."""
    try:
        old = family(job.facts, issue)
        debug = issue["dwarfLayouts"]
        if not old or old.keys() != debug.keys() or issue["conflict"] not in old:
            raise ValueError("incomplete nested layout witnesses")
        result = {}
        for q, node in old.items():
            cu, die, (size, align, fields) = debug[q]
            witness = job.graph["entities"].get(f"type:{cu:x}:{die:x}")
            if (not witness or witness.get("tu") != node["tu"] or witness.get("qualified") != q
                    or witness.get("origin") == "system" or witness.get("layout") != "dwarf-exact"
                    or witness.get("size") != size or type(size) is not int or size <= 0):
                raise ValueError("unverified nested DIE")
            instances = [r for r in job.facts["records"].values() if r["tu"] == tu
                         and r["file"] == node["file"] and r["span"] == node["span"] and r["qualified"] == q]
            if len(instances) != 1:
                raise ValueError("ambiguous nested record")
            instance, = instances
            offsets, widths = _fields(fields, size)
            minimum = issue["minimum"] if q == issue["type"] else 1
            if type(minimum) is not int or minimum < 0 or size < minimum:
                raise ValueError("nested access exceeds debug layout")
            result[q] = dict(qualified=q, record=instance["id"], kind=instance["kind"], size=size,
                             alignment=align, minimum=minimum, offsets=offsets, widths=widths)
        return result
    except (KeyError, IndexError, AttributeError, TypeError) as exc:
        raise ValueError("invalid nested layout evidence") from exc


def confirm(facts, issue):
    """Size alone cannot distinguish different scalar encodings or embedded record types."""
    current = family(facts, issue)
    debug = issue["dwarfLayouts"]
    if not current or current.keys() != debug.keys():
        raise ValueError("missing revised nested record")
    for q, node in current.items():
        size, align, fields = debug[q][2]
        actual = [(f["name"], f["offset"], f["size"],
                   facts["records"][f["embedded"]]["qualified"] if f["embedded"] else nested.ENCODING[f["kind"]])
                  for f in node["fields"]]
        if (size != node["size"] or align not in (None, node["align"]) or actual != list(map(tuple, fields))
                or (q == issue["type"] and node["size"] < issue["minimum"])):
            raise ValueError("unresolved nested field layout")
