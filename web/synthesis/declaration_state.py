"""Reconcile source declarations against original function identities before scheduling bodies."""

from collections import defaultdict

from dwarf_header_gen import wrapped
from forensics.dwarf import lifetime_symbols

from synthesis import abi_probe, declarations


def inventory(graph, keys):
    states = {}
    for key in keys:
        node = graph["entities"]["func:" + key]
        sig = node.get("signature", {})
        states[key] = {
            "file": node["tu"],
            "symbol": node["name"],
            "aliases": node.get("aliases", []),
            "signatureRef": node.get("signatureRef"),
            "declaration": sig.get("declaration"),
            "owner": node.get("memberOf"),
            "linkage": sig.get("linkage"),
            "role": sig.get("role"),
            "virtual": bool(sig.get("virtual")),
            "status": "unresolved",
            "reason": "unverified-declaration" if sig else "no-dwarf-linkage-signature",
            "implementation": "pending",
            "consumers": {},
        }
    return states


def targets(graph, missing):
    """Include caller-side probes even if the caller itself has usable offline evidence."""
    required = defaultdict(set)
    nodes = graph["entities"]
    for key in missing:
        required[nodes["func:" + key]["tu"]].add(key)
    for edge in graph["edges"]:
        if edge["requires"] != "signature" or edge["confidence"] not in ("confirmed", "preemptible"):
            continue
        provider, caller = nodes[edge["from"]], nodes[edge["to"]]
        if provider.get("key") in missing and caller.get("tu"):
            required[caller["tu"]].add(provider["key"])
    return required


def prototypes(graph, keys, manifest, language):
    """Only generate ordinary external declarations with fully renderable target types."""
    cpp = language == "c++"
    result = {}
    for key, name, ret, params in abi_probe.signatures(graph, sorted(keys), manifest.get("types", ()), cpp):
        node = graph["entities"]["func:" + key]
        sig = node["signature"]
        if not sig["external"] or node.get("aliases") or node.get("local"):
            continue
        *names, leaf = name.split("::")
        if names != sig["namespace"] or (not cpp and names):
            continue
        prefix = 'extern "C" ' if cpp and node["name"] == leaf else ""
        result[key] = wrapped(names, f"{prefix}{ret} {leaf}({params});")
    return result


def _identity(node, index):
    signature = node["signature"]
    symbols = {node["name"], *node.get("aliases", ())}
    role, linkage = signature["role"], signature["linkage"]
    variants = lifetime_symbols(linkage, role, declaration=True, virtual=signature.get("virtual", False))
    if not variants and role == "function":
        variants.add(signature["qualified"].split("::")[-1])
    if not symbols <= variants:
        return None, "ambiguous-linkage"
    matches = {
        (r["symbol"], r["type"], r["kind"])
        for rows in index["functions"].values()
        for r in rows
        if symbols <= declarations.source_names(r)
    }
    if len(matches) != 1:
        return None, "ambiguous-linkage" if matches else "missing-prototype"
    ((symbol, typ, kind),) = matches
    return {"symbol": symbol, "type": typ, "kind": kind}, None


def _shape(node):
    return (
        node["size"],
        node["alignment"],
        node["callingConvention"],
        [
            (m["byteOffset"], m["size"], m["bits"], m["type"]["name"], m["type"]["modifiers"])
            for m in node["members"]
        ],
    )


def reconcile(graph, file, manifest, keys, index, probe):
    """Record a proof for this TU only. Never use it as an object or definition."""
    nodes = graph["entities"]
    records = {"type:{cu:x}:{die:x}".format(**r): r for r in manifest.get("types", ())}
    measured = defaultdict(set)
    for item in probe["checks"]:
        if item["ok"]:
            measured[item.get("key", item.get("type"))].add(item["kind"])
    disputed = {c["entity"] for c in graph["conflicts"] if c.get("reason") == "ambiguous-signature"}
    for key in sorted(keys):
        node = nodes["func:" + key]
        state = graph["declarationStates"][key]
        if not node.get("signature"):
            continue
        own = file == node["tu"]
        owner = node.get("memberOf")
        identity, reason = _identity(node, index)
        if node["id"] in disputed:
            reason = "ambiguous-linkage"
        if owner and not reason:
            matches = [
                k
                for k in records
                if k == owner
                or not own
                and nodes[k]["qualified"] == nodes[owner]["qualified"]
                and _shape(nodes[k]) == _shape(nodes[owner])
            ]
            if len(matches) != 1 or not {"sizeof", "alignof"} <= measured[matches[0]]:
                reason = "unverified-owner-layout"
            elif own:
                decl = node["signature"]["declaration"]
                rows = [
                    r
                    for r in manifest.get("memberDeclarations", ())
                    if (r["cu"], r["die"], r["owner"]) == (decl["cu"], decl["die"], nodes[owner]["die"])
                ]
                if len(rows) != 1 or rows[0]["status"] != "proposed" or rows[0]["deleted"]:
                    reason = "unresolved-member-declaration"
                elif node["signature"]["role"] == "method" and "member-abi" not in measured[key]:
                    reason = "unverified-member-abi"
                else:
                    state.update(
                        signatureDie=rows[0]["signatureDie"],
                        opaqueSlot=records[owner].get("opaqueSlot"),
                        revision=rows[0].get("revision"),
                    )
        elif not owner and "function-abi" not in measured[key] and not reason:
            reason = "unverified-function-abi"
        sig = node["signature"]
        for arg in [sig["result"], *sig["parameters"]]:
            if not reason and arg.get("record") and not arg["indirect"]:
                typ = records.get(arg["record"])
                if not typ or typ.get("opaqueSlot"):
                    reason = "unverified-value-layout"
        proof = {
            "status": "unresolved" if reason else "confirmed",
            "reason": reason,
            "identity": identity,
            "version": probe["version"],
            "probeObjectSha256": probe.get("probeObjectSha256"),
        }
        if own:
            state.update(proof)
        else:
            state["consumers"][file] = proof


def confirmed(graph):
    valid = set()
    for key, state in graph["declarationStates"].items():
        if state["status"] != "confirmed":
            continue
        valid.add((key, state["file"]))
        for file, proof in state["consumers"].items():
            if proof["status"] == "confirmed" and proof["identity"] == state["identity"]:
                valid.add((key, file))
    return valid
