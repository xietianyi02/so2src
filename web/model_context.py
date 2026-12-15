"""Reduce only the model's view of generated evidence. Build inputs stay intact."""

import json
import re

import source_batches


# Only match the guarded records emitted by dwarf_header_gen.LayoutTypes.publish.
_RECORD = re.compile(
    r"^#ifndef (SO2SRC_TYPE_[0-9a-f]{24})\n#define \1\n(.*?)^#endif\n", re.M | re.S
)
_INLINE_TYPES = 32_000


def select_types(header, evidence):
    """Prioritize direct references, then follow field, method and base types."""
    records = {}
    index = {}
    for match in _RECORD.finditer(header):
        body = match[2]
        declarations = list(source_batches.guarded_records(source_batches.parse(body, "c++")))
        if len(declarations) == 1:
            _, path, _ = declarations[0]
            qualified = "::".join(path)
            index.setdefault(qualified, []).append(match.start())
            records[match.start()] = (path[-1], body)

    selected = set()
    remaining = _INLINE_TYPES
    while evidence:
        identifiers = set(re.findall(r"[A-Za-z_]\w*", evidence))
        # Itanium source names (including class names) have a length prefix.
        dependencies = []
        for offset, (name, body) in records.items():
            if offset in selected or len(body) > remaining:
                continue
            if name in identifiers or f"{len(name)}{name}" in evidence:
                selected.add(offset)
                remaining -= len(body)
                dependencies.append(body)
        evidence = "\n".join(dependencies)

    def keep(match):
        offset = match.start()
        if offset not in records:
            return match[0]
        return match[2] if offset in selected else ""

    return _RECORD.sub(keep, header), index


def prepare(request, lookup, *, overhead=0):
    """Expose omitted content as read-only Atlas text tables for this request."""
    request = dict(request)
    functions = request.get("functions", [])
    if request.get("phase") == "definitions" and "instructionTargets" in request:
        addresses = {u["address"] for u in functions if "address" in u}
        request["instructionTargets"] = {
            k: v for k, v in request["instructionTargets"].items() if k in addresses
        }

    texts = {}
    if request.get("phase") == "cluster":
        texts.update(request.pop("clusterTables", {}))
    if request.get("fullInterface"):
        texts["full-interface"] = request.pop("fullInterface")
        request["interfaceTable"] = "full-interface"
    if request.get("graphVersion") and request.get("phase") == "interface":
        # Store the original rows before the per-function previews below.
        # Initializer ordering and shared declaration requirements stay inline.
        for field in ("inlineConstraints", "globalInitializers"):
            if rows := request.pop(field, None):
                table = "full-" + field
                texts[table] = compact_json(rows)
                request[field + "Table"] = table
                request[field + "Count"] = len(rows)
    for field in ("functions", "globalInitializers"):
        if field not in request:
            continue
        units = []
        for unit in request[field]:
            unit = dict(unit)
            if unit.get("callEvidence"):
                evidence = unit["callEvidence"]
                raw = json.dumps(evidence, ensure_ascii=False, separators=(",", ":"))
                if len(raw) > 4096:
                    key = unit["address"] + "-calls"
                    texts[key] = raw
                    locations = {}
                    for row in evidence["calls"]:
                        if row.get("file") and row.get("line"):
                            location = f"{row['file']}:{row['line']}"
                            sites = locations.setdefault(row["target"], {})
                            sites[location] = sites.get(location, 0) + 1
                    split = {name: sites for name, sites in locations.items() if len(sites) > 1}
                    unit = dict(unit, callEvidence=dict(table=key, callCount=len(evidence["calls"]),
                                                        distinctLines=dict(list(split.items())[:10]),
                                                        landingPads={k: v["calls"][:8] for k, v in
                                                                     list(evidence.get("landingPads", {}).items())[:8]},
                                                        scopeNodes=len(evidence.get("scopeTree", {}).get("nodes", []))))
            if unit.get("typeEvidence"):
                facts = unit["typeEvidence"]
                raw = json.dumps(facts, ensure_ascii=False, separators=(",", ":"))
                if len(raw) > 4096:
                    key = unit["address"] + "-constraints"
                    texts[key] = raw
                    ir = facts.get("independentIR", {})
                    unit = dict(unit, typeEvidence=dict(
                        table=key, hypothesis=True, triggers=facts["triggers"],
                        arguments=[dict(register=row["register"], minBytes=row["minBytes"],
                                        offsets=[f["offset"] for f in row["fields"][:16]])
                                   for row in facts["layouts"]],
                        possibleVtableSlots=facts["possibleVtableSlots"][:12],
                        independentIR={k: ir[k] for k in ("backend", "complete", "fieldChecks") if k in ir},
                        unconfirmedWidths=ir.get("unconfirmedWidths", [])[:8]))
            if unit.get("variables"):
                variables = json.dumps(unit["variables"], ensure_ascii=False, separators=(",", ":"))
                if len(variables) > 4096:
                    key = unit["address"] + "-variables"
                    texts[key] = variables
                    unit = dict(unit, variablesTable=key)
                    del unit["variables"]
            units.append(unit)
        request[field] = units

    owner = request.get("translationUnit", request)
    header = owner.get("typeDeclarations", "")
    if len(header) > _INLINE_TYPES:
        evidence = json.dumps([request.get(k) for k in (
            "functions", "globalInitializers", "interface", "previous", "instructionTargets",
            "initializationLedger", "expected", "observed", "feedback", "remainingObjects",
            "sharedInlineDefinitions",
        )], ensure_ascii=False)
        reduced, offsets = select_types(header, evidence)
        if offsets:
            texts["type-declarations"] = header
            fields = dict(typeDeclarations=reduced, typeOffsets=offsets)
            if owner is request:
                request.update(fields)
            else:
                request["translationUnit"] = dict(owner, **fields)

    if request.get("graphVersion"):
        _budget(request, texts, overhead)
    if not texts:
        return request, lookup
    tables = dict(request.get("tables", {}))
    tables.update({k: dict(name=k, characters=len(v)) for k, v in texts.items()})
    request["tables"] = tables

    def read(table, offset, limit):
        if table not in texts:
            if lookup is None:
                raise ValueError("未知取证表")
            return lookup(table, offset, limit)
        if type(offset) is not int or offset < 0 or type(limit) is not int or limit < 1:
            raise ValueError("无效的文本偏移或记录数")
        text = texts[table]
        end = offset + min(limit, 12) * 512
        return dict(text=text[offset:end], next=end if end < len(text) else None)

    return request, read


def graph_slice(graph, keys, *, input_version, anchors=()):
    """Ground a request in direct providers, value types and actual inline instances."""
    targets = {"func:" + key for key in keys}
    entities = graph["entities"]
    signatures, records, calls, expansions = {}, {}, [], {}
    incoming = {}
    for edge in graph["edges"]:
        incoming.setdefault(edge["to"], []).append(edge)
    for target in sorted(targets):
        fn = entities[target]
        if "signature" in fn:
            signatures[fn["key"]] = fn["signature"]
        for edge in incoming.get(target, ()):
            provider = entities[edge["from"]]
            if provider["kind"] == "FuncNode":
                calls.append(dict(symbol=provider["name"], key=provider.get("key"), caller=fn["key"],
                                  certainty=edge["confidence"], **{k: edge["evidenceRef"][k]
                                  for k in ("pc", "encoding") if k in edge["evidenceRef"]}))
            if provider["kind"] != "InlineNode" or edge["kind"] == "initializer-effect":
                continue
            item = expansions.setdefault(provider["id"], {
                k: provider[k] for k in ("id", "qualified", "role", "origin", "linkage",
                                         "templateArguments", "file", "line", "targetHeader")
            })
            site = edge["evidenceRef"]
            item.setdefault("instances", []).append(dict(caller=fn["key"], **{k: site[k] for k in
                    ("ranges", "instance", "callChain", "lsda", "scopeTree", "landingPads", "constantArguments")
                    if k in site}))
    queue = [*sorted(targets), *sorted(expansions)]
    while queue:
        for edge in incoming.get(queue.pop(), ()):
            node = entities[edge["from"]]
            if node["kind"] != "TypeNode" or node["id"] in records:
                continue
            records[node["id"]] = {k: node[k] for k in ("qualified", "layout", "size", "alignment",
                                    "callingConvention", "minBytes", "unknownIntervals") if k in node}
            if edge["hard"]:
                queue.append(node["id"])
    return dict(graphVersion=graph["version"], graphRevision=graph["revision"],
                originalSha256=graph["originalSha256"], inputVersion=input_version,
                signatures=signatures, requiredTypes=records, callSites=calls,
                inlineConstraints=list(expansions.values()), provenIdiomAnchors=list(anchors))


def compact_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _budget(request, texts, overhead):
    """Page evidence without altering the source or inflating a token receipt.

    Count the actual table handles in every estimate. The payload envelope
    includes lookup counters and a response instruction added by model_agent.
    """
    interface = request.get("phase") == "interface"
    joint = request.get("phase") == "definitions" and len(request.get("functions", ())) > 1
    if not (interface or joint) and (request.get("phase") not in ("definitions", "repair", "subtree")
                          or len(request.get("functions", ())) != 1):
        return
    limit = 21000 if interface or joint else 5000
    paged = []
    budget = request["budget"] = dict(method="estimated-utf8-bytes/3", estimatedInputTokens=limit,
                                      target=[2000, limit], paged=paged, overLimitReason=None)

    def estimate():
        tables = dict(request.get("tables", {}))
        tables.update({k: dict(name=k, characters=len(v)) for k, v in texts.items()})
        packet = dict(request, tables=tables)
        size = overhead + len(compact_json(packet).encode()) + 200
        return (size + 2) // 3

    def page(owner, key, keep=0):
        value = owner.get(key)
        if not value:
            return
        raw = value if isinstance(value, str) else compact_json(value)
        name = "full-" + key
        if isinstance(value, (list, str)):
            if len(value) <= keep:
                return
            if joint and key == "functions":
                owner[key] = [{k: row[k] for k in ("name", "key", "address") if k in row} for row in value]
            else:
                owner[key] = value[:keep]
        elif key == "feedback" and isinstance(value, dict) and keep:
            if len(raw) <= keep:
                return
            preview = {k: value[k] for k in ("attempt", "baseline", "primary") if k in value}
            if value.get("rejectedAttempts"):
                preview["lastRejection"] = value["rejectedAttempts"][-1]
            if isinstance(value.get("comparison"), dict):
                item = value["comparison"]
                preview["comparison"] = {k: item[k] for k in ("classification", "mismatches", "address",
                         "matchedInstructions", "originalInstructions", "firstDifference") if k in item}
            owner[key] = preview if len(compact_json(preview)) <= keep else dict(attempt=value.get("attempt"))
        else:
            owner[key] = {}
        if name not in texts:
            texts[name] = raw
        if key not in paged:
            paged.append(key)
        owner[key + "Table"] = name

    tu = {}
    if "translationUnit" in request:
        tu = request["translationUnit"] = dict(request["translationUnit"])
    if interface or joint:
        # Prefer identifiers and the locked declarations to raw evidence.
        # Large TUs can still retrieve every field, including diagnostic history.
        for owner, fields in (
            (request, ("instructionTargets", "providerTypeEvidence", "contract", "callSites", "requiredTypes")),
            (tu, ("otherFunctions", "typeOffsets")),
            (request, ("recordEvidence", "tables", "previous", "feedback", "initializationLedger")),
            (tu, ("typeDeclarations",)),
            (request, ("signatures", "lockedInterface", "measuredPreamble", "sharedInlineDefinitions",
                       "inlineConstraints", "interface", "functions")),
        ):
            for field in fields:
                if estimate() <= limit:
                    break
                if len(compact_json(owner.get(field))) > 1024:
                    page(owner, field)
        budget["estimatedInputTokens"] = estimate()
        if budget["estimatedInputTokens"] > limit:
            budget["overLimitReason"] = "required-context"
        return
    unit = request["functions"][0]
    anchors = request["provenIdiomAnchors"] = list(request.get("provenIdiomAnchors", ()))
    if request.get("phase") == "subtree":
        for key, keep in (("candidateWindow", 8), ("previous", 900), ("visibleDeclarations", 8),
                          ("liveVariables", 8), ("cleanupConstraints", 0), ("callDifferences", 0)):
            if estimate() > limit:
                page(request, key, keep)
        if estimate() > limit:
            page(unit, "asm", 1300)
    # Atlas has the full catalogue. Remove unrelated sections before the
    # relevant proof. Lowest-ranked examples leave the packet first.
    if estimate() > limit and len(request.get("tables", {})) > 4:
        page(request, "tables")
    if estimate() > limit:
        for key in ("otherFunctions", "typeOffsets"):
            page(tu, key)
        for key in ("contract", "providerTypeEvidence", "instructionTargets"):
            page(request, key)
    if estimate() > limit:
        page(tu, "typeDeclarations", 1300)
        page(request, "feedback", 900)
        for key in ("signatures", "requiredTypes", "callSites"):
            page(request, key, 4)
    if estimate() > limit:
        for key in ("typeEvidence", "callEvidence", "variables", "types"):
            page(unit, key)
        page(request, "inlineConstraints", 2)
        page(request, "interface", 1400)
    while anchors and estimate() > limit:
        removed = anchors.pop()
        texts["anchor-" + removed["proofSha256"]] = compact_json(removed)
    if estimate() > limit:
        for key in ("asm", "code"):
            page(unit, key, 1300)
        for key in ("previous", "feedback"):
            page(request, key, 900)
    # A single nested inline scope tree or a diagnostic can be larger than
    # the entire packet. Keep the full tree addressable, even after trimming.
    for owner, key, keep in ((request, "inlineConstraints", 0), (request, "callSites", 0),
                             (request, "validationError", 400), (tu, "typeDeclarations", 400),
                             (unit, "asm", 512), (unit, "code", 512), (request, "previous", 512),
                             (request, "interface", 512), (request, "feedback", 256),
                             (request, "tables", 0)):
        if estimate() <= limit:
            break
        page(owner, key, keep)
    if estimate() > limit:
        if request.get("phase") == "subtree":
            for key in ("visibleDeclarations", "liveVariables", "candidateWindow", "callDifferences",
                        "requiredTypes", "signatures", "locks", "adjacentAnchors"):
                if estimate() > limit:
                    page(request, key)
    if estimate() > limit:
        budget["overLimitReason"] = "required-context"
    budget["estimatedInputTokens"] = estimate()
