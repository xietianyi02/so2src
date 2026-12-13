"""Per-cluster object measurements and strictly snapshot-bound read-only examples."""
from collections import Counter, defaultdict, deque
from hashlib import sha256

from forensics import constraints
from function_repair import fragment
import obj_verify
import run_metrics


def _accesses(data, pc):
    analysis, _ = constraints.analyze(data, pc)
    if analysis["truncated"]:
        return None
    return {(r["argument"], u["offset"], u["width"], u["writes"]): u["pc"]
            for r in analysis["layouts"] for f in r["fields"] if not f["ambiguous"] for u in f["uses"]}


def _gap(old, new, fn, index):
    """Group only matching field declarations within a CU, never just equal displacements."""
    if index is None or old is None or new is None:
        return
    refs = index["members"].get(fn["name"], ())
    expected = old.keys() - new.keys()
    actual = new.keys() - old.keys()
    params = fn.get("signature", {}).get("parameters", [])
    for ref in refs:
        pos = ref["argument"]
        if len({r["declaration"] for r in refs if r["argument"] == pos}) != 1:
            continue
        left = [k for k in expected if k[0] == pos]
        right = [k for k in actual if k[0] == pos]
        if len(left) > 1 or len(right) > 1 or not (left or right):
            continue
        if left and right and left[0][2:] != right[0][2:]:
            continue
        record = params[pos].get("record") if pos < len(params) else None
        owner = ref.get("sharedIdentity") or (fn["tu"], record, ref["owner"], ref["declaration"])
        before = left[0][1:] if left else None
        after = right[0][1:] if right else None
        kind = "shared-member-offset" if before and after else "shared-parameter-abi"
        yield (kind, owner, ref["field"], before, after), dict(
            key=fn["key"], file=fn["tu"], field=ref["field"], type=ref["owner"], record=record,
            declaration=ref["declaration"], fieldOffset=ref["offset"],
            argument=pos, originalPc=old[left[0]] if left else None, objectOffset=new[right[0]] if right else None)


def _ambiguities(images, graph, selected):
    """Cross-TU resolution requires every referenced definition to be present and unambiguous."""
    names = Counter(name for image, _ in images for name, *_ in image.definitions)
    emitted = set()
    for image, addresses in images:
        for key in selected:
            fn = graph["entities"]["func:" + key]
            if (addresses is None or fn["address"] in addresses) and len(image.functions.get(fn["name"], ())) == 1:
                emitted.add(key)
    deferred = defaultdict(set)
    for edge in graph["edges"]:
        if edge["kind"] not in ("call", "tail-jump", "function-address"):
            continue
        caller = graph["entities"][edge["to"]]
        target = graph["entities"][edge["from"]]
        if caller.get("key") not in selected or target.get("external"):
            continue
        if target.get("tu") == caller.get("tu"):
            if target["key"] not in selected:
                deferred[caller["key"]].add(target["key"])
        elif target["key"] not in emitted or names[target["name"]] != 1:
            deferred[caller["key"]].add(target["key"])
    return deferred


def audit(original, directory, graph, units, selected, indices):
    """Compare all generated keys again. Never borrow an old object verdict."""
    path = directory / "candidate.o"
    measured = obj_verify.probe(original, path, units, set(selected))
    observations, gaps, conflicts = {}, defaultdict(dict), []
    with obj_verify.object_images(original, path, units) as (left, images):
        pending = _ambiguities(images, graph, selected)
        owners = {a: image for image, addresses in images for a in addresses}
        for key in sorted(selected):
            fn = graph["entities"]["func:" + key]
            row = measured.get(key)
            result = dict(status="PENDING", key=key, file=fn["tu"])
            observations[key] = result
            if not row:
                result.update(reason="not-uniquely-emitted")
                continue
            result.update({k: row.get(k) for k in ("originalBytes", "objectBytes", "matchedBytes",
                                                   "matchedInstructions", "byteLengthDelta")})
            result["relocationFailures"] = [r for r in row["relocations"] if not r["equal"]][:12]
            result["objectComparisonSha256"] = run_metrics.identity(row)
            if pending[key]:
                result.update(reason="missing-or-ambiguous-provider", providers=sorted(pending[key]))
            elif row["object_exact"]:
                result.update(status="OBJECT_PROVEN")
            else:
                reason = "references" if result["relocationFailures"] else "encoding"
                result.update(status="REPAIR", reason=reason)
                address = fn["address"]
                section, offset = left.locate(address)
                image = owners[address]
                if section is None or len(image.functions[fn["name"]]) != 1:
                    continue
                (idx, start, length), = image.functions[fn["name"]]
                old = _accesses(left.data(section)[offset:offset+fn["size"]], address)
                new = _accesses(image.data(idx)[start:start+length], 0)
                for identity, evidence in _gap(old, new, fn, indices.get(fn["tu"])):
                    gaps[identity][key] = evidence
    for (kind, owner, field, expected, actual), rows in gaps.items():
        if len(rows) >= 2:
            conflicts.append(dict(reason=kind, provider=owner, member=field, expected=expected, actual=actual,
                                  consumers=sorted(rows), evidenceRefs=list(rows.values())))
    return observations, conflicts


def inline_origins(graph):
    """Join concrete entries and abstract instances by unique original CU and declaration DIE."""
    origins = defaultdict(list)
    for node in graph["entities"].values():
        ref = node.get("signature", {}).get("declaration")
        if ref:
            origins["inline:{cu:x}:{die:x}".format(**ref)].append(node["id"])
    return {inline: entries[0] for inline, entries in origins.items()
            if len(entries) == 1 and inline in graph["entities"]}


def dependents(graph, keys, *, declarations=False, implementation_only=False, signatures=()):
    """One shortest witnessed dependency per suspended function, including recursive components."""
    edges = defaultdict(list)
    for edge in graph["edges"]:
        if edge["requires"] == "signature":
            source, target = graph["entities"][edge["from"]], graph["entities"][edge["to"]]
            if implementation_only or (source.get("key"), target.get("tu")) in signatures:
                continue
        # A preemptible call does not prove which implementation will run.
        # Source still needs its uniquely identified link-time declaration.
        needs_name = declarations and edge["requires"] == "signature" and edge["confidence"] == "preemptible"
        if needs_name or edge["confidence"] == "confirmed" and (edge["hard"] or edge["requires"] == "signature"):
            edges[edge["from"]].append(edge)
    if declarations:
        for inline, provider in inline_origins(graph).items():
            edges[provider].append({"to": inline, "kind": "abstract-origin", "confidence": "confirmed",
                                    "evidenceRef": graph["entities"][inline]["evidenceRef"]})
    result = {"func:" + k: dict(root=k) for k in sorted(keys)}
    todo = deque(result)
    while todo:
        current = todo.popleft()
        for edge in edges[current]:
            target = edge["to"]
            if target not in result:
                result[target] = dict(root=result[current]["root"], provider=current, confidence=edge["confidence"],
                                      kind=edge["kind"], evidenceRef=edge["evidenceRef"])
                todo.append(target)
    return {graph["entities"][node]["key"]: why for node, why in result.items() if node.startswith("func:")}


def closure(graph, keys):
    """Suspend actual dependents of a shared deviation, leaving independent work ready."""
    return sorted(dependents(graph, keys))


class Anchors:
    def __init__(self, work, graph):
        self.work = work
        self.graph = graph
        self.version = None
        self.items = {}

    def suspend(self, keys, reason):
        revoked = {k: self.items.pop(k)["proofSha256"] for k in sorted(self.items.keys() & set(keys))}
        if revoked:
            run_metrics.schedule(self.work, "anchors-invalidated", reason=reason, inputVersion=self.version,
                                 proofs=revoked)

    def invalidate(self, reason):
        self.suspend(self.items, reason)
        self.version = None

    def refresh(self, version, observations, mapping, source, interfaces, configuration, objects):
        self.invalidate("new-object-snapshot")
        self.version = version
        for key, result in observations.items():
            ref = mapping.get(key)
            if result["status"] != "OBJECT_PROVEN" or not ref or ref["file"] != result["file"]:
                continue
            body = fragment(source, ref)
            if not body or not body.strip():
                continue
            file = ref["file"]
            item = dict(key=key, file=file, fileSha256=ref["sha256"], span=ref["span"],
                        interfaceSha256=interfaces[file], configurationSha256=configuration,
                        objectSha256=objects[file], inputVersion=version,
                        originalSha256=self.graph["originalSha256"], definitionSha256=sha256(body).hexdigest(),
                        comparisonSha256=result["objectComparisonSha256"], status="OBJECT_PROVEN")
            item["proofSha256"] = run_metrics.identity(item)
            self.items[key] = item
        if self.items:
            run_metrics.schedule(self.work, "anchors-indexed", inputVersion=version, entries=list(self.items.values()))

    def select(self, keys, source, version):
        if version != self.version or any(v["originalSha256"] != self.graph["originalSha256"] for v in self.items.values()):
            self.invalidate("stale-input-version")
            return []
        nodes = self.graph["entities"]
        requested = [nodes["func:" + k] for k in keys]
        direct = {edge["from"] for edge in self.graph["edges"]
                  if edge["to"] in {n["id"] for n in requested} and edge["kind"] in ("call", "tail-jump")
                  and edge["confidence"] == "confirmed"}
        scored = []
        for key, item in self.items.items():
            if key in keys:
                continue
            node = nodes["func:" + key]
            same = any(node.get("memberOf") and node["memberOf"] == n.get("memberOf") for n in requested)
            local = any(node["tu"] == n["tu"] for n in requested)
            callee = node["id"] in direct
            if not (same or local and callee):
                continue
            ref = dict(file=item["file"], span=item["span"], sha256=item["fileSha256"])
            try:
                body = fragment(source, ref)
            except ValueError:
                self.invalidate("stale-file-version")
                return []
            if sha256(body).hexdigest() != item["definitionSha256"]:
                self.invalidate("stale-definition")
                return []
            excerpt = body.decode()[:1200]
            sample = dict(item, readOnly=True, source=excerpt, truncated=len(excerpt.encode()) != len(body))
            scored.append(((not callee, not same, len(body), key), sample))
        return [item for _, item in sorted(scored)[:3]]
