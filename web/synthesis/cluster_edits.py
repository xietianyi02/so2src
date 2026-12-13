"""Bound cluster edits to Clang-owned bodies or static initializer expressions."""
from collections import defaultdict

import clang_frontend
from permuter.ast_edits import apply, canonical, children, nodes, only
import project_layout
import run_metrics
from source_safety import safe_source
import source_batches
from stage_runtime import read_json
from synthesis import declarations
from verifier import consumers


def _bounds(node, file, source):
    start, end = (node.get("range", {}).get(k, {}) for k in ("begin", "end"))
    if "offset" not in start or "offset" not in end:
        return
    a, b = start["offset"], end["offset"] + end["tokLen"]
    if 0 <= a < b <= len(source[file]):
        return a, b


def _owned(tu, shared):
    return {tu["source"], tu["header"], *tu.get("editableHeaders", ()), *shared.values()}


def _definitions(job, source, tu, shared):
    roots = job.tree(tu, source)
    clang_frontend.check_policy(roots)
    for node, file in clang_frontend.declaration_files(roots, declarations.FUNCTIONS | {"VarDecl"}):
        name = node.get("mangledName")
        if (file not in source or file not in _owned(tu, shared) or not name or node.get("isImplicit")
                or (file != tu["source"]) != ("includedFrom" in node["loc"])):
            continue
        if node["kind"] == "VarDecl":
            if not node.get("init"):
                continue
            body = only([n for n in children(node) if not n.get("kind", "").endswith("Attr")])
            kind = "initializer"
        else:
            body = only([n for n in children(node) if n.get("kind") == "CompoundStmt"])
            kind = "body"
        if not body or not (bounds := _bounds(body, file, source)) or not (outer := _bounds(node, file, source)):
            continue
        lo, hi = bounds
        if not outer[0] <= node["loc"]["offset"] < lo < hi == outer[1]:
            continue
        if any("expansionLoc" in loc or "spellingLoc" in loc for n in nodes([body])
               for loc in n.get("range", {}).values()):
            continue
        yield dict(file=file, kind=kind, symbol=name, byteSpan=[lo, hi], tu=tu["source"],
                   declaration=source[file][outer[0]:lo].decode(), type=canonical(node),
                   position=node["loc"]["offset"], inline=bool(node.get("inline")))


def _functions(job, definitions, tu, waiting):
    """A call must resolve to this source provider, or to this TU's exact DWARF inline instance."""
    evidence = defaultdict(list)
    for edge in job.graph["edges"]:
        if edge["kind"] not in ("inline", "cleanup") or not edge["hard"]:
            continue
        provider = job.graph["entities"][edge["from"]]
        fn = job.graph["entities"][edge["to"]]
        if (provider["origin"] == "project" and fn["tu"] == tu["source"] and provider.get("linkage")
                and fn.get("key") in waiting):
            evidence[provider["linkage"]].append((fn["key"], edge))
    candidates = defaultdict(list)
    for uid, fn in job.facts.get("functions", {}).items():
        if fn["tu"] == tu["source"] and fn["span"]:
            candidates[fn["file"], fn["name"], fn["offset"]].append(uid)
    bodies = defaultdict(list)
    for edit in definitions:
        if edit["kind"] == "body":
            bodies[edit["symbol"]].append(edit)
    for name, rows in bodies.items():
        if len(rows) != 1:
            continue
        edit, = rows
        owners = candidates[edit["file"], name, edit["position"]]
        if len(owners) > 1:
            continue
        users, witnesses = set(), []
        for key, edge in evidence[name]:
            users.add(key)
            witnesses.append(edge)
        if owners:
            uid, = owners
            provider = job.facts["functions"][uid]
            # A call to an independently emitted definition does not establish inlining.
            if not provider["keys"]:
                paths = consumers.users(job.facts, uid, calls="inline", writes=True)
                for key in sorted(paths.keys() & waiting):
                    users.add(key)
                    witnesses.extend(paths[key])
        if users:
            yield edit, users, witnesses


def _storage(job, definitions, waiting):
    """Join initializer-body -> write -> storage -> unique Clang variable in this TU."""
    owners = {}
    for edge in job.graph["edges"]:
        if edge["kind"] == "initializer-body":
            key = job.graph["entities"][edge["to"]]["key"]
            if key in waiting and source_batches.compiler_init(job.rows[key]["name"]):
                owners[edge["from"]] = key
    for edge in job.graph["edges"]:
        if edge["kind"] != "initialization-write" or edge["to"] not in owners:
            continue
        node = job.graph["entities"][edge["from"]]
        key = owners[edge["to"]]
        symbols = node.get("symbols", ())
        variables = [n for n in job.facts.get("globals", {}).values()
                     if n["name"] in symbols and n["dynamic"] and not n["threadLocal"]
                     and n["tu"] == job.graph["entities"]["func:" + key]["tu"]]
        if len(variables) != 1:
            continue
        var, = variables
        edits = [e for e in definitions if e["kind"] == "initializer" and e["symbol"] == var["name"]
                 and (e["file"], e["position"]) == (var["file"], var["offset"])]
        if len(edits) == 1:
            paths = consumers.users(job.facts, var["id"], calls="inline", writes=True)
            yield key, edits[0], dict(storage=node["id"], variable=var["id"], edge=edge, uses=paths)


def _cluster(job, kind, targets, edits, evidence):
    items = {}
    for edit in edits:
        path = edit["file"]
        binding = dict(file=path, fileSha256=job.mapping["files"][path], byteSpan=edit["byteSpan"], kind=edit["kind"])
        uid = run_metrics.identity([job.requests.version, binding])
        linked = items.setdefault(uid, dict(**binding, id=uid, declaration=edit["declaration"], owners=[]))
        owner = {k: edit[k] for k in ("tu", "symbol", "type")}
        if owner not in linked["owners"]:
            linked["owners"].append(owner)
    return dict(kind=kind, targets=sorted(targets), definitions=list(items.values()), witnesses=evidence)


def discover(job, queue):
    waiting = {k for cluster in queue for k in cluster} - job.blocked_interfaces - job.frozen
    if not waiting:
        return
    job.requests.confirm()
    manifest = read_json(job.work / "declaration-plan.json")["units"]
    shared, statics, ordinary = {}, defaultdict(list), defaultdict(list)
    for tu in job.project:
        file = tu["source"]
        if not any(job.graph["entities"]["func:" + k]["tu"] == file for k in waiting):
            continue
        links = manifest.get(file, {}).get("sharedInlines", {})
        rows = list(_definitions(job, job.raw, tu, links))
        for edit, callers, evidence in _functions(job, rows, tu, waiting):
            ident = edit["file"], *edit["byteSpan"]
            entries, targets, witnesses = shared.setdefault(ident, ([], set(), []))
            entries.append(edit)
            targets.update(callers)
            witnesses.extend(evidence)
        for key, edit, witness in _storage(job, rows, waiting):
            statics[key].append((edit, witness))
        for edit in rows:
            if edit["kind"] == "body" and edit["file"] == file:
                ordinary[file, edit["symbol"]].append(edit)
    # A physical template body can have several instantiations. It has one write set.
    for entries, targets, witnesses in sorted(shared.values(), key=lambda group: -len(group[1])):
        if len(targets) >= 2:
            # A shared implementation and a particular initializer may need
            # to move together. Require the original instance and a source call
            # path to the very storage object written by that initializer.
            coupled, effects = [], []
            for key in sorted(statics.keys() & targets):
                for item, effect in statics[key]:
                    for uid, fn in job.facts["functions"].items():
                        if not any((fn["tu"], fn["name"], fn["offset"]) ==
                                   (e["tu"], e["symbol"], e["position"]) for e in entries):
                            continue
                        paths = consumers.paths(job.facts, uid, calls="inline", stop_at_globals=True)
                        if path := paths.get(effect["variable"]):
                            coupled.append(item)
                            effects.append(dict(effect, sourceCalls=path))
                            break
            if coupled:
                yield _cluster(job, "shared-initialization", targets, entries + coupled, witnesses + effects)
            yield _cluster(job, "shared-implementation", targets, entries, witnesses)
    for key, group in statics.items():
        yield _cluster(job, "static-initialization", [key], [e for e, _ in group], [w for _, w in group])
    # Keep genuinely dependent groups together, including a shared relocation
    # discrepancy when the shared body itself cannot be located.
    calls = job.previous.get("differenceGroups", {}).get("sharedCalls", {}).get("differences", {})
    groups = [(set(q), dict(scc=q)) for q in queue if len(q) > 1]
    groups += [({v["key"] for v in sites}, dict(target=k, sites=sites)) for k, sites in calls.items()
               if any("target-or-binding" in s["issues"] or "object-relocation" in s["issues"] for s in sites)]
    for keys, reason in groups:
        if len(keys) < 2 or not keys <= waiting:
            continue
        edits = [only(ordinary[job.graph["entities"]["func:" + k]["tu"], job.rows[k]["name"]])
                 for k in sorted(keys)]
        if all(edits):
            yield _cluster(job, "implementation-group", keys, edits, [reason])


def replace(job, plan, reply):
    """Only an entire expression or compound body may change. Re-index every edited TU."""
    bindings = {e["id"]: e for e in plan["definitions"]}
    if len(reply) != len(bindings) or {e["id"] for e in reply} != bindings.keys():
        raise ValueError("missing-duplicate-or-unbound-edit")
    proposed = {e["id"]: e["source"].strip().encode() for e in reply}
    changes, expected = defaultdict(list), defaultdict(list)
    for key, item in bindings.items():
        edit, file = proposed[key], item["file"]
        if (not edit or b"#" in edit or run_metrics.identity([job.requests.version,
                {k: item[k] for k in ("file", "fileSha256", "byteSpan", "kind")}]) != key):
            raise ValueError("invalid-or-obsolete-cluster-edit")
        changes[file].append((*item["byteSpan"], edit, item))
    source = dict(job.raw)
    for file, changeset in changes.items():
        source[file] = apply(job.raw[file], [c[:3] for c in changeset])
        if not source[file]:
            raise ValueError("overlapping-cluster-edits")
        delta = 0
        for start, end, raw, item in sorted(changeset):
            for owner in item["owners"]:
                expected[owner["tu"]].append(dict(owner, file=file, byteSpan=[start+delta, start+delta+len(raw)],
                                                kind=item["kind"], declaration=item["declaration"]))
            delta += len(raw) - (end-start)
    if source == job.raw:
        raise ValueError("unchanged-implementation")
    manifest = read_json(job.work / "declaration-plan.json")["units"]
    policy = project_layout.source_policy(job.project)
    for tu in job.project:
        file = tu["source"]
        shared = manifest.get(file, {}).get("sharedInlines", {})
        touched = changes.keys() & _owned(tu, shared)
        if not touched:
            continue
        for path in touched:
            safe_source(source[path].decode(), declarations=path != file, language=tu["language"], **policy)
        rows = list(_definitions(job, source, tu, shared))
        if not rows:
            raise ValueError("unverified-cluster-tu")
        for need in expected[file]:
            if not only([v for v in rows if all(v[k] == x for k, x in need.items())]):
                raise ValueError("changed-cluster-scope-or-signature")
    return source
