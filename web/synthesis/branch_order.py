"""Try the opposite branch presentation at compiler-confirmed selection sites.

The search is driven by an observed inverse condition at a matched instruction
offset in the original and a target object. It is only a proposal generator.
No equivalence between the two machine-code sequences is assumed.
"""

import clang_frontend
import project_layout


def site(node, length):
    """Record the three grammatical operands, never inspect block contents."""
    statement = node["kind"] == "IfStmt"
    if statement and (not node.get("hasElse") or node.get("hasInit") or node.get("hasVar")
                      or node.get("isConstexpr") or node.get("isConsteval")):
        return
    try:
        condition, yes, no = node["inner"]
    except (ValueError, KeyError):
        return
    if statement and any(arm.get("kind") != "CompoundStmt" for arm in (yes, no)):
        return
    spans = tuple(clang_frontend.extent(n, 0, length) for n in (condition, yes, no))
    if all(spans) and all(a[1] <= b[0] for a, b in zip(spans, spans[1:])):
        return dict(spans=spans, statement=statement)


def _invert(raw, site):
    cond, yes, no = site["spans"]
    # Use contextual conversion to bool exactly once. Applying ! to a
    # class expression could invoke an unrelated overloaded operator.
    condition = b"((" + raw[slice(*cond)] + b") ? false : true)"
    first, second = raw[slice(*no)], raw[slice(*yes)]
    if not site["statement"]:
        first, second = b"(" + first + b")", b"(" + second + b")"
    return b"".join((raw[:cond[0]], condition, raw[cond[1]:yes[0]], first,
                     raw[yes[1]:no[0]], second, raw[no[1]:]))


def proposals(snapshot, tu, keys, graph):
    """Follow original inlining ranges to the declarations in this very snapshot."""
    if tu["language"] != "c++":
        return
    file = tu["source"]
    index = snapshot.indices.get(file)
    if not index or not index.get("decisions"):
        return
    source = snapshot.files[file]
    interface = snapshot.interfaces.get(file, "").strip().encode()
    start = 0 if source.startswith(interface) else len(project_layout.include(tu))
    end = start + len(interface)
    if not interface or source[start:end] != interface:
        return
    providers = set()
    for key in keys:
        diff = snapshot.checks.get(key, {}).get("difference") or {}
        fn = graph["entities"]["func:" + key]
        pcs = {fn["address"] + offset for offset in diff.get("invertedPredicates", ())}
        if not pcs:
            continue
        for edge in graph["edges"]:
            if (edge["kind"] != "inline" or edge["confidence"] != "confirmed" or edge["to"] != fn["id"]
                    or not any(lo <= pc < hi for lo, hi in edge["evidenceRef"]["ranges"] for pc in pcs)):
                continue
            owner = graph["entities"][edge["from"]]
            if owner["origin"] == "project" and owner.get("linkage"):
                providers.add(owner["linkage"])
    for symbol in sorted(providers):
        for item in index["decisions"].get(symbol, ()):
            if not all(start <= a < b <= end for a, b in item["spans"]):
                continue
            replacement = _invert(source[:end], item)
            yield symbol, replacement[start:].decode()
