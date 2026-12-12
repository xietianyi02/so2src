"""Reduce only the model's view of generated evidence. Build inputs stay intact."""

import json
import re


# Only match the guarded records emitted by dwarf_header_gen.LayoutTypes.publish.
_RECORD = re.compile(
    r"^#ifndef (SO2SRC_TYPE_[0-9a-f]{24})\n#define \1\n(.*?)^#endif\n", re.M | re.S
)
_NAME = re.compile(
    r"^(?:struct|union|enum(?: class)?)(?: __attribute__\(\(packed, aligned\(\d+\)\)\))? (\w+)",
    re.M,
)
_INLINE_TYPES = 32_000


def select_types(header, evidence):
    """Prioritize direct references, then follow field, method and base types."""
    records = {}
    index = {}
    for match in _RECORD.finditer(header):
        body = match[2]
        name = _NAME.search(body)
        if name:
            scope = re.findall(r"^namespace (\w+) \{", body[:name.start()], re.M)
            qualified = "::".join([*scope, name[1]])
            index.setdefault(qualified, []).append(match.start())
            records[match.start()] = (name[1], body)
    if not records:
        return header, {}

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


def prepare(request, lookup):
    """Expose omitted content as read-only Atlas text tables for this request."""
    request = dict(request)
    functions = request.get("functions", [])
    if request.get("phase") == "definitions" and "instructionTargets" in request:
        addresses = {u["address"] for u in functions}
        request["instructionTargets"] = {
            k: v for k, v in request["instructionTargets"].items() if k in addresses
        }

    texts = {}
    for field in ("functions", "globalInitializers"):
        if field not in request:
            continue
        units = []
        for unit in request[field]:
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
            "initializationLedger", "expected", "observed", "feedback",
        )], ensure_ascii=False)
        reduced, offsets = select_types(header, evidence)
        if offsets:
            texts["type-declarations"] = header
            fields = dict(typeDeclarations=reduced, typeOffsets=offsets)
            if owner is request:
                request.update(fields)
            else:
                request["translationUnit"] = dict(owner, **fields)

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
