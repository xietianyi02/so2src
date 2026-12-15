"""Explicit, job-local source grants. Only compiler-committed source crosses slices."""

from functools import lru_cache
import json
import os

import dependency_graph as graph
import run_metrics
import source_batches
from stage_runtime import read_json
from synthesis import cold_start, model_budget

FILE = "source-slice.json"


class Pause(RuntimeError):
    """Leave the current LangGraph node pending, without publishing a partial result."""


@lru_cache(maxsize=2)
def catalog(path, stamp):
    info = read_json(path)
    files = {tu["source"]: tu["addresses"] for tu in info["translationUnits"]}
    keys = {u["address"]: u.get("key", u["name"]) for u in reversed(info["units"])}
    return {file: [keys[a] for a in addresses] for file, addresses in files.items()}


def choices(work):
    path = work / "index.json"
    return catalog(path, path.stat().st_mtime_ns)


def available(work):
    budget = model_budget.summary(work)
    if not budget or budget.get("stop") not in model_budget.REFILLABLE | {None}:
        raise ValueError("模型预算不可续用 · " + ((budget or {}).get("stop") or "缺少预算记录"))
    caps = budget.get("jobLimits", budget)
    return {k: min(v, caps[k]) for k, v in model_budget.limits().items()}, budget


def describe(work, previous, file):
    limits, budget = available(work)
    files = choices(work)
    result = dict(files={name: len(keys) for name, keys in files.items()}, previous=previous,
                  limits=limits, budget=budget,
                  functions=files.get(file, []))
    if previous and previous["mode"] == "function":
        result["previousFile"] = next((f for f, keys in files.items() if previous["target"] in keys), None)
    status = work / "slice-progress.json"
    if status.exists():
        result["progress"] = read_json(status)
    return result


def options(work, fields):
    if not isinstance(fields, dict):
        raise ValueError("分片参数无效")
    mode = fields.get("mode")
    target = fields.get("target", "")
    result = {}
    limits, _ = available(work)
    for k, upper in dict(limits, maxFunctions=1_000_000, sequence=2**31-1).items():
        value = fields.get(k)
        if type(value) is not int or not 1 <= value <= upper:
            raise ValueError(f"{k} 必须在 1 到 {upper} 之间")
        result[k] = value
    if not isinstance(target, str):
        raise ValueError("目标无效")
    if mode in ("directory", "tu", "function"):
        files = choices(work)
        if not any(matches(mode, target, f, keys) for f, keys in files.items()):
            raise ValueError("该作业没有对应的目录、翻译单元或函数")
    elif mode not in ("auto", "finish") or target or mode == "finish" and result["sequence"] == 1:
        raise ValueError("分片模式无效")
    return dict(result, mode=mode, target=target)


def matches(mode, target, file, keys):
    if mode == "directory":
        return file.startswith(target + "/")
    if mode == "tu":
        return file == target
    if mode == "function":
        return target in keys
    return mode == "auto"


def atomic(path, value):
    tmp = path.with_suffix(".new")
    with tmp.open("w") as stream:
        json.dump(value, stream, ensure_ascii=False, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(path)


class Slice:
    def __init__(self, g, grant):
        self.grant = grant
        self.path = g.work / FILE
        self.finish = grant["mode"] == "finish"
        self.sequence = grant["sequence"]
        self.prior = set()
        self.initialized = set()
        self.skipped = set()
        self.selected = set()
        self.binding = dict(schema=1, job=g.state["job"], configuration=g.compiler.config)
        self.saved = None
        self.initial_revision = g.graph["revision"]
        if self.path.exists():
            row = read_json(self.path)
            if (row["binding"] != self.binding or row["digest"] != run_metrics.identity(row["data"])
                    or row["data"]["sequence"] not in (self.sequence - 1, self.sequence)):
                raise ValueError("分片断点与当前作业、输入或工具链不符")
            self.saved = row["data"]
            if self.saved["sequence"] == self.sequence and self.saved.get("pause"):
                # The worker may have exited between the atomic cut and the queue update.
                raise Pause(self.saved["pause"])
        elif self.sequence != 1:
            raise ValueError("分片源码断点缺失")

    def restore(self, g):
        data = self.saved
        if not data:
            return
        c, snap = g.compiler, g.current
        for name in ("observations", "conflicts"):
            g.graph[name].extend(r for r in data[name] if r["revision"] > self.initial_revision)
        g.graph["revision"] = max(g.graph["revision"], data["revision"])
        g.graph["declarationStates"].update(data["declarations"])
        g.ready = set(data["active"])
        g.activated = {f: set(keys) for f, keys in data["active"].items()}
        snap.interfaces = data["interfaces"]
        snap.definitions = data["definitions"]
        snap.shared = {f: text.encode() for f, text in data["shared"].items()}
        snap.inline_headers = data["inlineHeaders"]
        g.requests.calls = data["calls"]
        g.requests.generated = data["generated"]
        self.skipped = set(data["skipped"])
        self.initialized = set(data["initialized"])
        for file in self.initialized:
            g.held.difference_update(g.startups[file])
            c.pending.difference_update(g.startups[file])
        # No serialized compiler indices, object proofs or model reply cache.
        # Rebuild all retained TUs together, including their current header closure.
        c.inputs.check(data["included"])
        if g.ready:
            owners = {f: [k for k in c.ordered[f] if k in snap.definitions] for f in c.tus if f in g.ready}
            c.build(snap, next(iter(owners)), joint=owners, action="resume-slice")
            if g.version() != data["version"]:
                raise ValueError("分片重编结果或包含依赖改变，停止沿用旧断点")
            g.repair_queue = {k for k, row in snap.checks.items() if row["status"] != "OBJECT_PROVEN"}
            g.anchors.refresh(g.version(), snap.checks, snap.spans, snap.files, snap.interface_digests(),
                              c.config, snap.object_digests())
        self.prior = set(data["prior"]) if data["sequence"] == self.sequence else set(c.selected(snap))
        g.log("slice-restored", sequence=self.sequence, files=len(g.ready), definitions=len(snap.definitions))

    def plan(self, g):
        c = g.compiler
        mode, target = self.grant["mode"], self.grant["target"]
        done = c.selected(g.current)
        if self.saved and self.saved["sequence"] == self.sequence:
            self.selected = set(self.saved["selected"])
        elif not self.finish:
            roots = {k for f, keys in c.ordered.items() if matches(mode, target, f, keys) for k in keys
                     if mode != "function" or k == target} - done - g.held
            if mode == "auto":
                roots -= self.skipped
            nodes = {graph.function(k): g.nodes[graph.function(k)] for k in c.names.keys() - done - g.held}
            edges = [*g.graph["edges"], *g.joint_edges, *cold_start.joint_recursion(g.graph)]
            for keys in c.ordered.values():
                if len(keys) > 1 and all(source_batches.compiler_init(c.names[k]) for k in keys):
                    for provider, user in zip(keys, keys[1:] + keys[:1]):
                        edges.append(graph.edge(graph.function(provider), graph.function(user),
                                                "initializer-group", "joint-layout", graph.source_ref("index.json")))
            for e in g.graph["edges"]:
                if e["hard"] and (provider := g.requests.emitted.get(e["from"])):
                    edges.append(graph.edge(graph.function(provider), e["to"], "emitted-inline",
                                            e["requires"], e["evidenceRef"]))
            blocked = {graph.function(k) for k in self.skipped} if mode == "auto" else set()
            dag = graph.condense(nodes, edges, blocked=blocked)
            groups = {r["id"]: r for r in dag["sccs"]}
            needed = {i for i, r in groups.items() if any(nodes[n]["key"] in roots for n in r["members"])}
            # Traverse in reverse dependency order, then admit whole SCCs provider first.
            for i in reversed(dag["topologicalOrder"]):
                if i in needed:
                    needed.update(groups[i]["needs"])
            admitted = set()
            for i in dag["topologicalOrder"]:
                if i not in needed or not admitted.issuperset(groups[i]["needs"]):
                    continue
                keys = {nodes[n]["key"] for n in groups[i]["members"]}
                if len(self.selected) + len(keys) > self.grant["maxFunctions"]:
                    continue
                admitted.add(i)
                self.selected.update(keys)
                if len(self.selected) == self.grant["maxFunctions"]:
                    break
            if not self.selected and needed.intersection(dag["topologicalOrder"]):
                self.reason = "依赖簇超出函数上限，请提高上限"
            else:
                self.reason = "当前范围没有可调度的新定义，可指定目标重试或收尾"
        self.outside = c.names.keys() - self.selected - done
        g.held.update(self.outside)
        self.files = {g.nodes[graph.function(k)]["tu"] for k in self.selected}
        g.log("slice-plan", sequence=self.sequence, mode=mode, target=target,
              functions=sorted(self.selected), files=sorted(self.files),
              maxFunctions=self.grant["maxFunctions"], limits={k: self.grant[k] for k in model_budget.CEILINGS})
        self.save(g)
        self.saved = None
        if not self.selected and not self.finish:
            self.pause(g)

    def save(self, g, pause=None):
        snap = g.current
        done = g.compiler.selected(snap)
        states = g.graph["declarationStates"]
        declarations = {k: v for k, v in states.items() if v.get("version") or v["consumers"]}
        data = dict(sequence=self.sequence, initialized=sorted(self.initialized), declarations=declarations,
                    selected=sorted(self.selected), prior=sorted(self.prior),
                    skipped=sorted(self.skipped - done), active={f: sorted(v) for f, v in g.activated.items()},
                    interfaces=snap.interfaces, definitions=snap.definitions, inlineHeaders=snap.inline_headers,
                    shared={f: raw.decode() for f, raw in snap.shared.items()}, included=snap.included,
                    version=g.version(), generated=g.requests.generated, calls=g.requests.calls)
        data["revision"] = g.graph["revision"]
        data["pause"] = pause
        for name in ("observations", "conflicts"):
            data[name] = [r for r in g.graph[name] if r["revision"] > self.initial_revision]
        atomic(self.path, dict(binding=self.binding, data=data, digest=run_metrics.identity(data)))
        atomic(g.work / "slice-progress.json", dict(sequence=self.sequence, planned=len(self.selected),
               added=len(done - self.prior), total=len(g.compiler.names), generated=len(done),
               skipped=len(self.skipped - done), finish=self.finish))

    def pause(self, g, reason=None):
        done = g.compiler.selected(g.current)
        if not reason:
            self.skipped.update(self.selected - done)
            reason = ("分片结束" if self.selected else getattr(self, "reason", "分片结束"))
            if g.reasons:
                reason += " · " + g.reasons[-1]
        elif not self.finish:
            # A transport stop is raised before the in-progress group is marked held.
            self.skipped.update((self.selected & g.held) - done)
        message = f"{reason} · 本片新增 {len(done - self.prior)}，累计已生成 {len(done)}/{len(g.compiler.names)}，待验收"
        self.save(g, pause=message)
        graph.save(g.work, g.graph)
        raise Pause(message)
