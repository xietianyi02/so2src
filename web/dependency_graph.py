"""Versioned, job-local provider -> consumer facts, with a hard-dependency DAG.

Evidence can be used to order a trial, never to certify it. Original edges
are immutable; a new compiler observation has its own revision and origin.
"""

from collections import defaultdict
from hashlib import sha256
import heapq
import json
import os
from pathlib import Path

from elftools.common.exceptions import ELFError, DWARFError
from elftools.elf.elffile import ELFFile

from forensics import ir, streaming, tables
import function_evidence
import init_evidence
import project_layout
from rebuild import digest
import run_metrics
import toolchains


SCHEMA = 1
VERSION = 1
HARD = frozenset({"complete-layout", "by-value-abi", "inline-definition", "template-definition",
                  "cleanup-definition", "joint-layout"})
ORDERING = HARD | {"signature"}
ENTITIES = {"TypeNode", "FuncNode", "InlineNode", "GlobalInitNode", "BuildInputNode"}


def scheduler(*, default="graph"):
    value = os.environ.get("SO2SRC_SCHEDULER", default)
    if value not in ("legacy", "graph"):
        raise ValueError("SO2SRC_SCHEDULER 只接受 legacy 或 graph")
    return value


def function(key):
    return "func:" + key


def source_ref(artifact, **position):
    return dict(source="original", artifact=artifact, **position)


def edge(provider, consumer, kind, requires, evidence, *, confidence="confirmed", revision=1, satisfied=False):
    hard = requires in HARD and confidence == "confirmed"
    return {"from": provider, "to": consumer, "kind": kind, "requires": requires,
            "evidenceRef": evidence, "confidence": confidence, "revision": revision,
            "hard": hard, "satisfied": satisfied}


class Facts:
    def __init__(self, value, info):
        self.value = value
        self.nodes = value["entities"]
        self.units = info["units"]
        self.plan = info["translationUnits"]
        self.owners = {a: t for t in self.plan for a in t["addresses"]}
        self.by_address = {u["address"]: function(u.get("key", u["name"])) for u in self.units}
        self.by_cu = {t["cuOffset"]: t["source"] for t in self.plan if t.get("cuOffset") is not None}

    def node(self, identifier, kind, reference, *, confidence="confirmed", **fields):
        if kind not in ENTITIES or identifier in self.nodes:
            raise ValueError("重复或未知的事实图实体 " + identifier)
        self.nodes[identifier] = dict(id=identifier, kind=kind, confidence=confidence, revision=1,
                                      evidenceRef=reference, **fields)
        return identifier

    def relate(self, provider, consumer, kind, requires, reference, **options):
        if provider not in self.nodes or consumer not in self.nodes:
            self.unresolved(consumer, kind, reference, provider=provider)
            return
        self.value["edges"].append(edge(provider, consumer, kind, requires, reference, **options))

    def unresolved(self, owner, reason, reference, **details):
        self.value["unresolved"].append(dict(entity=owner, reason=reason, evidenceRef=reference,
                                              revision=1, **details))

    def conflict(self, owner, reason, refs, **details):
        self.value["conflicts"].append(dict(entity=owner, reason=reason, evidenceRefs=refs,
                                             revision=1, **details))


def tarjan(nodes, adjacency):
    """Iterative Tarjan, so a long chain cannot exhaust Python's call stack."""
    index, low, stack, active, groups = {}, {}, [], set(), []

    def enter(v):
        low[v] = index[v] = len(index)
        stack.append(v)
        active.add(v)
        return v, iter(sorted(adjacency.get(v, ())))

    for root in sorted(nodes):
        if root in index:
            continue
        visiting = [enter(root)]
        while visiting:
            v, children = visiting[-1]
            w = next(children, None)
            if w is not None:
                if w not in index:
                    visiting.append(enter(w))
                elif w in active:
                    low[v] = min(low[v], index[w])
                continue
            visiting.pop()
            if visiting:
                parent = visiting[-1][0]
                low[parent] = min(low[parent], low[v])
            if low[v] == index[v]:
                component = []
                while True:
                    item = stack.pop()
                    component.append(item)
                    active.remove(item)
                    if item == v:
                        break
                groups.append(sorted(component))
    return sorted(groups)


def condense(nodes, edges, *, satisfied=(), blocked=(), waiting=None):
    """Only unsatisfied, independently located definition/layout requirements bind a cluster."""
    complete, unavailable = set(satisfied), set(blocked)
    waiting = waiting or {}
    active = nodes.keys() - complete
    hard, providers, consumers = defaultdict(set), defaultdict(set), defaultdict(set)
    for e in edges:
        a, b = e["from"], e["to"]
        if a not in active or b not in active or e.get("satisfied"):
            continue
        if e.get("confidence") != "confirmed":
            continue
        if e.get("hard", True) and e["requires"] in HARD:
            hard[a].add(b)
        if e["requires"] in ORDERING and a != b:
            consumers[a].add(b)
            providers[b].add(a)
    groups = tarjan(active, hard)
    # Stable IDs survive re-condensation when unrelated facts arrive.
    member = {v: group[0] for group in groups for v in group}
    incoming, outgoing = defaultdict(set), defaultdict(set)
    for provider, users in hard.items():
        for user in users:
            a, b = member[provider], member[user]
            if a != b:
                incoming[b].add(a)
                outgoing[a].add(b)
    rows, pending = {}, {}
    for group in groups:
        key = group[0]
        members = set(group)
        calls = set().union(*(providers.get(v, ()) for v in group)) - members
        dependents = set().union(*(consumers.get(v, ()) for v in group)) - members
        needs, releases = incoming.get(key, ()), outgoing.get(key, ())
        cost = sum(nodes[v].get("estimatedCost", 0) for v in group)
        confidence = sum(nodes[v].get("confidence") == "confirmed" for v in group)
        age = max(waiting.get(v, 0) for v in group)
        reasons = dict(unblocks=len(releases), consumers=len(dependents), pendingProviders=len(calls),
                       confirmed=confidence, estimatedCost=cost, waited=age, stableKey=key)
        rank = [-len(releases), int(bool(calls)), -len(dependents), -confidence, cost, -age, key]
        rows[key] = dict(id=key, members=group, needs=sorted(needs), releases=sorted(releases),
                         priority=rank, reasons=reasons, blocked=bool(unavailable.intersection(group)))
        pending[key] = len(needs)
    ready = [k for k in rows if not pending[k] and not rows[k]["blocked"]]
    ready.sort(key=lambda k: rows[k]["priority"])
    queue = [rows[k]["priority"] for k in ready]
    order = []
    while queue:
        key = heapq.heappop(queue)[-1]
        order.append(key)
        for child in outgoing.get(key, ()):
            pending[child] -= 1
            if not pending[child] and not rows[child]["blocked"]:
                heapq.heappush(queue, rows[child]["priority"])
    return dict(sccs=list(rows.values()), readyQueue=ready, topologicalOrder=order,
                blocked=sorted(rows.keys() - set(order)))


def refresh(graph, *, satisfied=(), blocked=(), waiting=None):
    graph["frontier"] = dict(satisfied=sorted(satisfied), withheld=sorted(blocked))
    graph.update(condense(graph["entities"], graph["edges"], satisfied=satisfied,
                          blocked=blocked, waiting=waiting))
    return graph


def observe(graph, kind, *, evidence, conflicts=(), **values):
    """Append candidate measurements without altering the original fact table."""
    revision = graph["revision"] + 1
    graph["observations"].append(dict(kind=kind, revision=revision, evidenceRef=evidence, **values))
    for conflict in conflicts:
        graph["conflicts"].append(dict(conflict, revision=revision))
    graph["revision"] = revision
    return revision


def _facts_digest(graph):
    original = {k: graph[k] for k in ("schema", "version", "originalSha256", "sources", "entities",
                                    "edges", "unresolved")}
    original["conflicts"] = [item for item in graph["conflicts"] if item["revision"] == 1]
    return tables.identity(original)


def save(work, graph):
    return tables.write(Path(work) / "dependency-graph.json", graph)


def _build_inputs(facts, profile, providers):
    settings = {k: profile[k] for k in ("kind", "name", "compiler", "linker", "cflags", "ldflags", "macros",
                "flagsKnown", "includes", "cxxIncludes", "compilerVersion", "image", "cc", "ld", "imageId") if k in profile}
    if profile.get("kind") == "host":
        settings.update(toolchains.host_versions())
    roots = {k: profile[k] for k in ("root", "sysroot", "targetIncludeRoots") if k in profile}
    reference = source_ref("index.json", field="translationUnits")
    headers = project_layout.headers(facts.plan)
    root_digest = run_metrics.identity(roots)
    for path, data in sorted(headers.items()):
        facts.node("header:" + path, "BuildInputNode", reference, role="header",
                   path=path, sha256=sha256(data).hexdigest())
    for order, tu in enumerate(facts.plan):
        name = tu["source"]
        flags = tu.get("flags", ())
        build = facts.node("tu:" + name, "BuildInputNode", reference, role="translation-unit", tu=name,
                           language=tu["language"], object=tu["object"], linkOrder=order,
                           flags=flags, toolchain=settings, sysrootIdentity=root_digest,
                           macroOptions=[f for f in (*settings.get("cflags", ()), *flags) if f.startswith(("-D", "-U"))],
                           emissionOrder=[facts.by_address[a] for a in tu["addresses"] if a in facts.by_address])
        for path in [tu["header"], *tu.get("extraHeaders", ())]:
            facts.relate("header:" + path, build, "include", "build-input", reference)
        for a in tu["addresses"]:
            if a in facts.by_address:
                facts.relate(build, facts.by_address[a], "compiled-in", "build-input", reference)
    if providers:
        facts.node("providers", "BuildInputNode", source_ref("provider-types.json"),
                   role="dependency-types", sha256=facts.value["sources"]["provider-types.json"]["contentSha256"])
        for tu in facts.plan:
            facts.relate("providers", "tu:" + tu["source"], "external-type-candidates", "evidence",
                         source_ref("provider-types.json"), confidence="inferred")


def build(path, info=None, *, profile=None, evidence=None, analysis=None, initialization=None, providers=None,
          declarations=None, recovered=None, pending_includes=None, progress=streaming.quiet, index=None):
    """Build from an original ELF. Optional inputs are the job's existing evidence ledgers."""
    from elf_verify import inspect
    from forensics import graph_elf, graph_types

    path = Path(path)
    info = info or inspect(path)
    actual = digest(path)
    if info.get("sha256", actual) != actual:
        raise ValueError("原库摘要与取证索引不符")
    profile = profile or {}
    if evidence is None:
        evidence = function_evidence.collect(path, info["units"], profile=profile)
    if initialization is None:
        initialization = init_evidence.collect(path, info["units"])
    if analysis is None:
        analysis = ir.collect(path, info, [dict(address=hex(u["address"]), code="") for u in info["units"]])
    graph = dict(schema=SCHEMA, version=VERSION, revision=1, originalSha256=actual,
                 sources=dict(original=dict(sha256=actual, file="original.so")),
                 entities={}, edges=[], conflicts=[], unresolved=[], observations=[])
    for filename, data in (("function-evidence.json", evidence),
                           ("init-evidence.json", initialization), ("analysis-evidence.json", analysis),
                           ("provider-types.json", providers or None), ("evidence.json", recovered)):
        if data is not None:
            content = index.source_digest(filename, data) if index is not None else tables.identity(data)
            graph["sources"][filename] = dict(contentSha256=content)
    graph["sources"]["profile"] = dict(contentSha256=run_metrics.identity(profile))
    facts = Facts(graph, info)
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        graph_elf.collect(facts, elf, evidence, initialization, analysis, progress=progress, passes=index)
        if index is not None:
            index.release_elf()
        if pending_includes:
            project_layout.complete_headers(facts.plan, pending_includes, declarations, graph)
        graph["sources"]["index.json"] = {"contentSha256": tables.identity(info)}
        if declarations is not None:
            graph["sources"]["declaration-plan.json"] = {
                "member": "units", "contentSha256": tables.identity(declarations)}
        progress("归集依赖图输入")
        _build_inputs(facts, profile, providers)
        if elf.has_dwarf_info(strict=True):
            try:
                projected = index if index is not None and index.complete else None
                dwarf = None if projected is not None else elf.get_dwarf_info(follow_links=False)
                graph_types.collect(facts, dwarf, profile, progress=progress, index=projected)
            except (ELFError, DWARFError, KeyError, IndexError, TypeError, ValueError,
                    AssertionError, NotImplementedError) as exc:
                facts.unresolved(None, "dwarf-incomplete", source_ref("original.so"), error=str(exc)[:180])
    progress("合并类型观察与冲突")
    graph_types.observations(facts, analysis)
    for file, manifest in (declarations or {}).items():
        for item in manifest.get("unprovenSystemTypes", ()):
            owner = "type:{cu:x}:{die:x}".format(**item)
            facts.unresolved(owner if owner in facts.nodes else None, "unproven-system-type",
                             source_ref("declaration-plan.json", file=file, cu=item["cu"], die=item["die"]),
                             qualified=item["qualified"], classification=item["reason"])
    # Consumers can bind a cached decision to the input and the complete immutable facts.
    progress("计算依赖图摘要")
    graph["factsSha256"] = _facts_digest(graph)
    progress("计算依赖顺序")
    return refresh(graph)


def read(work):
    path = Path(work)
    graph = json.loads((path / "dependency-graph.json").read_text())
    if (graph.get("schema") != SCHEMA or graph.get("version") != VERSION
            or graph.get("originalSha256") != digest(path / "original.so")
            or graph.get("factsSha256") != _facts_digest(graph)):
        raise ValueError("过期的事实图或原库摘要不符")
    return graph
