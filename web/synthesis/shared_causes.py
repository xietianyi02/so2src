"""Join target object deviations to canonical definitions in the current source tree."""
from collections import defaultdict

import dependency_graph
import run_metrics
from synthesis import declarations, graph_objects, shared_layout
from verifier import consumers


def identity(record):
    return (record["file"], *record["span"], record["qualified"])


def _owner(facts, source, owner, field, offset):
    """Both Clang readers must select the same declaration, including its physical field token."""
    if offset is None:
        return
    matches = [r for r in facts["records"].values() if r["tu"] == source and r["qualified"] == owner and r["span"]
               and any(f["name"] == field and f["span"] and f["span"][0] <= offset < f["span"][1]
                       for f in r["fields"])]
    if len(matches) == 1:
        return matches[0]


def indices(job, folder, source, facts):
    parsed = {}
    for tu in job.project:
        file = tu["source"]
        index = declarations.index(folder, source, tu, job.built)
        if not index:
            continue
        for rows in index["members"].values():
            for ref in rows:
                record = _owner(facts, file, ref["owner"], ref["field"], ref["offset"])
                if record:
                    ref["sharedIdentity"] = (*identity(record), ref["offset"])
        parsed[file] = index
    return parsed


def _type(job, record):
    choices = [node for node in job.graph["entities"].values() if node["kind"] == "TypeNode"
               and node.get("tu") == record["tu"] and node.get("layout") == "dwarf-exact"
               and node.get("qualified") == record["qualified"] and node.get("origin") != "system"]
    if len(choices) == 1:
        return choices[0]


def _member_abi(job, record, users):
    """A soft vtable edge alone cannot establish a source or ABI defect."""
    node = _type(job, record)
    if not node:
        return
    for role, group in (("special-member-abi", "specialMembers"), ("virtual-member-abi", "virtualMethods")):
        symbols = {n["linkage"] for n in node[group] if n.get("linkage")}
        if not symbols:
            continue
        witnesses = defaultdict(dict)
        for key in sorted(users - job.frozen):
            for rel in job.rows[key].get("object", {}).get("relocations", ()):
                target = rel.get("original")
                if (not rel["equal"] and target and len(target) > 1 and target[1] in symbols
                        and rel["symbol"] != target[1]):
                    witnesses[target[1]][key] = dict(key=key, relocation=rel, type=node["id"])
        for name, paths in witnesses.items():
            if len(paths) > 1:
                yield dict(reason=role, record=record["id"], type=record["qualified"], member=name,
                           consumers=sorted(paths), evidenceRefs=list(paths.values()))


def uses(facts, record):
    """Include real layout consumers, nested records and inlined uses across TUs."""
    paths = {}
    for uid, node in facts["records"].items():
        if node["span"] and identity(node) == identity(record):
            paths.update(consumers.users(facts, uid, calls="inline", writes=True))
    return paths


def discover(job):
    """An object difference is only actionable with an unambiguous project definition."""
    if not job.facts.get("records"):
        return []
    job.requests.confirm()
    parsed = indices(job, job.prior, job.raw, job.facts)
    checks, conflicts = graph_objects.audit(job.original, job.prior, job.graph, job.units,
                                             job.receipt["selected"], parsed)
    result = []
    for conflict in conflicts:
        records = [_owner(job.facts, ref["file"], ref["type"], ref["field"], ref["fieldOffset"])
                   for ref in conflict["evidenceRefs"]]
        if all(records) and len({identity(r) for r in records}) == 1:
            result.append(dict(conflict, record=records[0]["id"], type=records[0]["qualified"]))
    for record in job.facts["records"].values():
        if record["span"] and record["methods"]:
            result.extend(_member_abi(job, record, set(uses(job.facts, record))))
    if result:
        ref = dict(artifact="verify.json", turn=job.state["turn"], comparisonSha256=run_metrics.identity(checks))
        dependency_graph.observe(job.graph, "shared-deviation", evidence=ref, conflicts=result,
                                 inputVersion=job.requests.version, deviations=result)
        dependency_graph.save(job.work, job.graph)
    job.requests.confirm()
    return result


def aggregate(job, issues):
    groups = {}
    for issue in issues:
        if issue["reason"] not in ("shared-member-offset", "shared-parameter-abi", "RECORD_LAYOUT_CONFLICT",
                                   "special-member-abi", "virtual-member-abi"):
            continue
        root = job.facts.get("records", {}).get(issue.get("record"))
        record = shared_layout.provider(job.facts, issue, root)
        if not record or not record["span"] or record["file"] not in job.raw:
            continue
        provider = identity(record)
        group = groups.setdefault(provider, dict(record=record, uses=uses(job.facts, record), evidence=[]))
        if issue["reason"] == "RECORD_LAYOUT_CONFLICT":
            # Only accept the exact tuple collected by Clang from this version.
            slots = {(k, n, g) for k, n, g in job.facts["groups"] if g in root.get("groups", ())}
            for key, path in issue["uses"].items():
                if any(e.get("kind") == "original-access" and (key, e["argument"], e["scope"]) in slots
                       and e["evidence"] for e in path):
                    group["uses"].setdefault(key, path)
        group["evidence"].append(issue)
    ready = []
    for provider, group in groups.items():
        targets = sorted({k for item in group["evidence"] for k in item["consumers"] if k in job.rows})
        shared = set(group["uses"]) & job.rows.keys()
        if len(targets) < 2 or not set(targets) <= shared:
            continue
        root = run_metrics.identity(provider)
        group.update(targets=targets, closure=sorted(shared), root=root, provider=provider,
                     reason=group["evidence"][0]["reason"])
        ready.append(group)
    return sorted(ready, key=lambda g: (-len(g["targets"]), -len(g["closure"]), g["root"]))


def requirements(job, group, record):
    """Target constants/ABI probes derive only from original measurements and unique declarations."""
    node = _type(job, record)
    constraint = dict(qualified=record["qualified"], kind=record["kind"], record=record["id"],
                      minimum=1, offsets={}, widths={})
    concrete, nested = [], {}
    if node:
        constraint.update(size=node["size"], alignment=node.get("alignment"))
        if node["specialMembers"] or node["virtualMethods"] or node.get("callingConvention") is not None:
            name = record["qualified"] if job.info["language"] == "c++" else "struct " + record["qualified"]
            concrete.append(dict(name=name, system=False, cu=node["cu"], die=node["die"]))
    for issue in group["evidence"]:
        reason = issue["reason"]
        if reason == "shared-member-offset":
            offset, width, _ = issue["expected"]
            field = issue["member"]
            prior = constraint["offsets"].setdefault(field, offset)
            if prior != offset or width <= 0:
                raise ValueError("contradictory field evidence")
            constraint["minimum"] = max(constraint["minimum"], offset + width)
            constraint["widths"][field] = width
        elif reason == "RECORD_LAYOUT_CONFLICT":
            if "dwarfLayouts" in issue:
                for q, fact in shared_layout.constraints(job, issue, record["tu"]).items():
                    existing = nested.setdefault(q, fact)
                    if any(existing[k] != fact[k] for k in fact if k != "minimum"):
                        raise ValueError("inconsistent nested views")
                    existing["minimum"] = max(existing["minimum"], fact["minimum"])
                continue
            size = issue.get("dwarfSize")
            if (type(size) is not int or type(issue.get("minimum")) is not int
                    or not isinstance(issue.get("dwarfOffsets"), dict) or size < issue["minimum"]
                    or constraint.get("size", size) != size):
                raise ValueError("inconsistent layout witnesses")
            constraint.update(size=size, minimum=max(constraint["minimum"], issue["minimum"]))
            for field, offset in issue["dwarfOffsets"].items():
                if constraint["offsets"].setdefault(field, offset) != offset:
                    raise ValueError("inconsistent DWARF offset")
        elif not node:
            raise ValueError("no concrete ABI witness")
    if nested:
        owner = nested.get(record["qualified"])
        if (not owner or owner["size"] < constraint["minimum"]
                or any(constraint.get(k) not in (None, owner[k]) for k in ("size", "alignment"))
                or any(not constraint[k].items() <= owner[k].items() for k in ("offsets", "widths"))):
            raise ValueError("contradictory nested layout witnesses")
        return list(nested.values()), concrete
    return [constraint], concrete
