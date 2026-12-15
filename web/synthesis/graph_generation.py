"""Serial graph-mode definition generation. Every accepted cluster has fresh target objects."""
from collections import defaultdict
import os

import dependency_graph as graph
import model_agent
import project_layout
import run_metrics
import source_batches
from stage_runtime import read_json, write_json
from synthesis import cluster, cold_start, compiler_helpers, declaration_state, declarations, graph_objects, model_budget
from synthesis.graph_requests import Requests
from synthesis import slices


def _diagnostic(error, keys):
    if isinstance(error, cluster.Rejected):
        return error.diagnostic
    if isinstance(error, declarations.MissingDeclarations):
        return dict(primary=dict(reason="interface-identity", message=str(error)[:1000]),
                    affected=error.missing, missingDeclarations=error.missing)
    return dict(primary=dict(reason="interface-identity", message=str(error)[:1000]), affected=sorted(keys))


def _proven(snapshot):
    return {k for k, row in snapshot.checks.items() if row["status"] == "OBJECT_PROVEN"}


class Generation:
    def __init__(self, runner, state, work, info, units):
        self.runner, self.state, self.work = runner, state, work
        self.graph = graph.read(work)
        plan = read_json(work / "declaration-plan.json")
        if (plan["originalSha256"] != info["sha256"] or plan["factsSha256"] != self.graph["factsSha256"]
                or run_metrics.identity(info) != self.graph["sources"]["index.json"]["contentSha256"]):
            raise ValueError("stale declaration plan")
        self.compiler = cluster.Compiler(runner, work, info, self.graph, state["profile"], plan["units"])
        self.offline = os.environ.get("SO2SRC_SOURCE_MODE") == "evidence"
        self.requests = Requests(self.compiler, units)
        grant = runner.store.latest_slice(state["job"])
        self.slice = slices.Slice(self, grant) if grant else None
        self.requests.sliced = bool(self.slice)
        self.nodes = self.graph["entities"]
        self.ready = set()
        self.held = set()
        self.attempted = set()
        self.isolated = set()
        self.batch = False
        self.waiting = defaultdict(int)
        self.deviations = set()
        self.repair_queue = set()
        self.reasons = []
        self.current = cluster.Snapshot()
        self.current.render(self.compiler.plan, self.compiler.ordered)
        self.anchors = graph_objects.Anchors(work, self.graph)
        self.ledger = self.work / "cluster-ledger.jsonl"
        self.sequence = sum(1 for _ in run_metrics._rows(self.ledger))
        self.cross = cold_start.cross_declarations(self.graph, self.compiler)
        self.failures = set()
        self.graph["pendingFunctions"] = {}
        if not self.slice or not self.slice.saved or "declarationStates" not in self.graph:
            self.graph["declarationStates"] = declaration_state.inventory(self.graph, self.compiler.names)
        self.joint_edges = list(cold_start.linked_entries(self.graph))
        self.signatures = set()
        self.activated = {}
        self.startups = {}
        self.graph.setdefault("initialDAG", {k: self.graph[k] for k in ("sccs", "readyQueue", "topologicalOrder")})

    def action(self, kind, file, keys, evidence=None):
        from scheduler import generating
        return generating(self, kind, file, keys, evidence)

    def log(self, event, **fields):
        run_metrics.schedule(self.work, event, revision=self.graph["revision"], **fields)

    def version(self):
        return self.current.version(self.compiler.config)

    def obstacle(self, keys, reason, *, pending=False, diagnostic=None):
        affected = sorted(keys)
        self.anchors.suspend(affected, reason)
        if not pending:
            self.held.update(affected)
        self.reasons.append(reason)
        self.log("blocked", reason=reason, functions=affected, temporary=pending, diagnostic=diagnostic)
        run_metrics.milestone(self.work, "firstBlocker", stage="source", reason=reason, functions=affected)

    def defer(self, causes, diagnostic=None, *, reason="missing-declaration"):
        """Reserve only unsupported nodes and their confirmed reverse dependency closure."""
        pending = self.graph["pendingFunctions"]
        nodes = {}
        for key, origin in graph_objects.dependents(self.graph, causes, declarations=True,
                                                     signatures=self.signatures).items():
            identifier = graph.function(key)
            if identifier in pending:
                continue
            node = self.nodes[identifier]
            nodes[identifier] = dict(status="PENDING", file=node["tu"], key=key, reason=reason,
                                     detail=causes[key] if key in causes else "pending-provider",
                                     signatureRef=node.get("signatureRef"), **origin)
        if not nodes:
            return
        pending.update(nodes)
        keys = {n["key"] for n in nodes.values()}
        self.compiler.pending.update(keys)
        self.repair_queue.difference_update(keys)
        for cause in sorted({n["reason"] for n in nodes.values()}):
            affected = {i: n for i, n in nodes.items() if n["reason"] == cause}
            self.log("pending", reason=cause, nodes=affected)
            self.obstacle([n["key"] for n in affected.values()], cause, diagnostic=diagnostic)

    def commit(self, trial, file, keys, action):
        previous, current = self.current, self.version()
        owners = sorted({file, *(self.nodes[graph.function(k)]["tu"] for k in keys)})
        if any(owner in previous.objects for owner in owners):
            self.anchors.invalidate(action)
        self.current = trial
        if os.environ.get("SO2SRC_KEEP_OBJECTS") == "1" and action not in (
                "interface", "initializers", "shared-inline", "headers-only"):
            # Retain the latest compiler output for manual offset/register
            # diagnosis. Nothing in generation, delivery or validation reads
            # from this optional work directory.
            for index, tu in enumerate(self.compiler.plan):
                source = tu["source"]
                if source not in owners or source not in trial.objects:
                    continue
                if not any(trial.checks.get(k, {}).get("status") in ("PENDING", "REPAIR")
                           for k in self.compiler.ordered[source]):
                    continue
                root = self.work / "compiler-differences"
                root.mkdir(exist_ok=True)
                (root / f"unit_{index:02d}.o").write_bytes(trial.objects[source])
                (root / f"unit_{index:02d}.source").write_bytes(trial.files[source])
        if file in trial.declaration_probes:
            functions, probe = trial.declaration_probes[file]
            declaration_state.reconcile(self.graph, file, self.compiler.manifest.get(file, {}), functions,
                                        trial.indices[file], probe)
        version = self.version()
        self.sequence += 1
        objects = trial.object_digests()
        interfaces = trial.interface_digests()
        proofs = sorted(_proven(trial))
        losses = sorted(_proven(previous) - set(proofs))
        record = dict(sequence=self.sequence, action=action, file=file, translationUnits=owners, functions=sorted(keys),
                      priorVersion=current, inputVersion=version, configuration=self.compiler.config,
                      objectSha256=objects[file], objects=objects, files=project_layout.versions(trial.files),
                      interfaces=interfaces, sourceRanges=trial.spans, observations=trial.checks,
                      includedHeaders=trial.included[file], declaration=declarations.digest_interface(
                          trial.indices[file], trial.files, self.compiler.tus[file], trial.ends[file],
                          {self.compiler.names[k] for k in self.compiler.ordered[file]}),
                      conflicts=trial.conflicts, lost=losses, proven=proofs, placeholders=[])
        run_metrics.append(self.ledger, record)
        evidence = dict(source="candidate", artifact=self.ledger.name, sequence=self.sequence,
                        sha256=run_metrics.identity(record), inputVersion=version)
        graph.observe(self.graph, action, evidence=evidence, conflicts=trial.conflicts,
                      file=file, functions=sorted(keys), objectSha256=objects[file],
                      statuses={k: v["status"] for k, v in trial.checks.items()})
        self.log("object-check", action=action, file=file, functions=sorted(keys), inputVersion=version,
                 evidenceRef=evidence, objects=objects, lost=losses, proven=proofs,
                 statuses={k: v["status"] for k, v in trial.checks.items()})
        for owner in owners:
            if self.complete_file(trial, owner):
                run_metrics.milestone(self.work, "firstFullTU", file=owner, sequence=self.sequence)
        if proofs:
            run_metrics.milestone(self.work, "firstObjectProven", functions=proofs, sequence=self.sequence)
        self.repair_queue = {k for k, row in trial.checks.items() if row["status"] != "OBJECT_PROVEN"}
        eligible = {k: row for k, row in trial.checks.items() if k not in self.held}
        self.anchors.refresh(version, eligible, trial.spans, trial.files, interfaces,
                             self.compiler.config, objects)
        if not self.slice:
            graph.save(self.work, self.graph)

    def absent(self, snapshot):
        """A compiler-emitted symbol is present only when the target actually emits it."""
        keys = self.compiler.names.keys()
        selected = self.compiler.selected(snapshot)
        invisible = {k for k in selected if snapshot.checks.get(k, {}).get("reason") == "not-uniquely-emitted"}
        return (keys - selected) | invisible | self.held

    def complete_file(self, snapshot, file):
        return not self.absent(snapshot).intersection(self.compiler.ordered[file])

    def measure_headers(self, file, required):
        """Compile the frozen header, preserving a separate declaration proof for each TU."""
        manifest = self.compiler.manifest.get(file, {})
        if not manifest.get("types") and not manifest.get("headers"):
            return
        trial = self.current.edit(file, interface="")
        keys = sorted(k for k in required if self.nodes[graph.function(k)].get("memberOf"))
        try:
            with self.action("headers-only", file, (), manifest.get("headers", [])):
                probe = self.compiler.build(trial, file, skeleton=True, action="headers-only",
                                            withheld=self.compiler.ordered[file], declaration_keys=keys)
        except ValueError as exc:
            self.log("header-measurement", file=file, ok=False, diagnostic=_diagnostic(exc, ()))
            return
        declaration_state.reconcile(self.graph, file, manifest, keys, trial.indices[file], probe)
        self.log("header-measurement", file=file, ok=True, types=len(manifest.get("types", ())),
                 declarationVersion=probe["version"])

    def local_interface(self, file, active, excluded=(), *, header=None):
        action = "reduced-interface" if header is not None else "evidence-interface"
        if header is None:
            header, _ = self.drafts[file].render(self.compiler.tus[file], active, ())
        with self.action(action, file, active):
            trial = self.current.edit(file, interface=header)
            self.compiler.build(trial, file, skeleton=True, action=action,
                                withheld=set(self.compiler.ordered[file]) - active,
                                declaration_keys=self.cross.get(file, ()))
            if excluded:
                self.defer(dict.fromkeys(excluded, "unresolved-interface"), reason="unresolved-interface")
            self.commit(trial, file, (), action)
            self.ready.add(file)
            self.activated[file] = set(active)

    def recover_interface(self, file, active, supported, reduced):
        """Rebuild a strictly smaller declaration cut before committing any exclusion."""
        active = set(active)
        choices = [(header, active - usable) for header, usable in reduced]
        choices.append((None, active - supported))
        for header, excluded in sorted(choices, key=lambda pair: len(pair[1])):
            while True:
                blocked = graph_objects.dependents(self.graph, excluded, declarations=True,
                                                   signatures=self.signatures)
                usable = active - blocked.keys()
                if not usable:
                    break
                try:
                    self.local_interface(file, usable, excluded, header=header)
                    return True
                except ValueError as error:
                    self.log("reduced-interface-rejected", file=file, diagnostic=_diagnostic(error, usable))
                    if not isinstance(error, declarations.MissingDeclarations) or not usable.intersection(error.missing):
                        break
                    excluded.update(usable.intersection(error.missing))
        return False

    def stop_requests(self, error):
        reason = error.reason if isinstance(error, model_budget.Stop) else "provider-unavailable"
        if self.slice:
            self.slice.pause(self, reason if isinstance(error, model_budget.Stop) else str(error)[:300] or reason)
        self.requests.stopped = reason
        self.log("generation-stopped", reason=reason, inputVersion=self.version())
        return reason

    def extend_slice(self, file):
        """Probe newly admitted declarations with the frozen prefix and all prior bodies."""
        active = self.activated[file]
        new = set(self.compiler.ordered[file]) - self.held - active
        if not new:
            return
        withheld = set(self.compiler.ordered[file]) - active - new
        prefix = self.current.interfaces[file]
        draft = self.drafts[file]
        # Existing declarations (e.g. a class header) can already cover the next group.
        proposals = [prefix]
        if new <= draft.prototypes.keys():
            proposals.append("\n".join([prefix, *(draft.prototypes[k] for k in sorted(new))]))
        feedback = None
        for proposal in [*proposals, None]:
            try:
                with self.action("extend-interface", file, new, feedback):
                    if proposal is None:
                        extra = self.requests.interface(self.current, file, active=new, feedback=feedback)
                        proposal = prefix.rstrip() + "\n" + extra
                    trial = self.current.edit(file, interface=proposal)
                    self.check_extension(trial, file, withheld, "shared-inline")
                    self.commit(trial, file, (), "extend-interface")
                    active.update(new)
                    return
            except ValueError as exc:
                feedback = _diagnostic(exc, new)
        self.obstacle(new, "interface-extension-rejected", diagnostic=feedback)

    def skeleton(self, file):
        keys = self.compiler.ordered[file]
        if self.slice:
            keys = [k for k in keys if k in self.slice.selected]
        previous, feedback = "", None
        reduced = []
        supported = set()
        shared = self.cross.get(file, {})
        draft = self.drafts[file]
        # A closed record is immutable here. A missing method cannot
        # be added in the implementation file. Keep unrelated work.
        manifest = self.compiler.manifest.get(file, {})
        emitted = {"type:{cu:x}:{die:x}".format(**r) for r in manifest.get("types", ()) if not r["system"]}
        unsupported = {k for k in keys if self.nodes[graph.function(k)].get("memberOf") in emitted
                       and (k, file) not in self.signatures}
        if unsupported:
            reason = "unverified-closed-record-member"
            self.defer(dict.fromkeys(unsupported, reason), reason=reason)
        active = set(keys) - self.held
        # If all declarations are available, try the actual shared
        # skeleton before asking for another interface.
        supported = {k for k in active if k in draft.prototypes or (k, file) in self.signatures}
        if self.requests.stopped:
            if active and not self.recover_interface(file, active, supported, reduced):
                self.defer(dict.fromkeys(active, self.requests.stopped), reason=self.requests.stopped)
            return
        if active and supported == active:
            try:
                self.local_interface(file, active)
                return
            except ValueError as exc:
                feedback = _diagnostic(exc, active)
                supported.difference_update(feedback.get("missingDeclarations", ()))
                self.log("evidence-interface-rejected", file=file, diagnostic=feedback)
        # One model correction against the real target diagnostics.
        for attempt in range(2):
            active = sorted(set(keys) - self.held)
            if not active:
                return
            action = "repair-interface" if attempt else "interface"
            self.log(action, file=file, inputVersion=self.version(), functions=active, feedback=feedback)
            trial = None
            try:
                with self.action(action, file, active, feedback):
                    previous = self.requests.interface(self.current, file, previous=previous,
                                                       feedback=feedback, active=active)
                    if shared:
                        previous = "\n".join([*shared.values(), previous])
                    trial = self.current.edit(file, interface=previous)
                    checked = sorted({k for k, owner in self.signatures if owner == file} | shared.keys())
                    self.compiler.build(trial, file, skeleton=True, action=action, withheld=self.held,
                                        declaration_keys=checked)
                    self.commit(trial, file, (), action)
                    self.ready.add(file)
                    self.activated[file] = set(active)
                    if attempt:
                        self.log("resumed", file=file, reason="declarations-and-abi-confirmed", functions=active)
                    return
            except (model_budget.Stop, model_agent.ModelUnavailable) as exc:
                if not self.slice and isinstance(exc, model_budget.Stop):
                    # No bodies can be requested after an interface budget stop.
                    # Let run() preserve the committed snapshot and report all gaps.
                    raise
                reason = self.stop_requests(exc)
                if not self.recover_interface(file, active, supported, reduced):
                    self.defer(dict.fromkeys(active, reason), reason=reason)
                return
            except ValueError as exc:
                feedback = _diagnostic(exc, active)
                reason = feedback["primary"]["reason"]
                run_metrics.milestone(self.work, "firstInterfaceDeviation", generatedConsumers=0,
                                      file=file, reason=reason, stage="skeleton")
                self.log("skeleton-rejected", action=action, file=file, diagnostic=feedback)
                if isinstance(exc, declarations.MissingDeclarations):
                    reduced.append((previous, set(active) - set(exc.missing)))
                if attempt or self.requests.stopped:
                    if not self.recover_interface(file, active, supported, reduced):
                        self.defer(dict.fromkeys(active, reason), feedback, reason=reason)
                    return
                self.obstacle(active, reason, pending=True, diagnostic=feedback)
                run_metrics.record(self.work, "fallback", phase="interface", reason=reason)

    def target_header(self, node, file, snapshot=None):
        """Match the actual target depfile to the declaration witness and public include."""
        witness = node.get("targetHeader")
        plan = self.compiler.manifest.get(file, {})
        if node["kind"] == "TypeNode":
            # A checked nested type can inherit its declaration file from
            # the enclosing class. Merely including the right file cannot
            # rescue a failed accessibility or layout measurement.
            identity = node["cu"], node["die"]
            if any((r["cu"], r["die"]) == identity for r in plan.get("unprovenSystemTypes", ())):
                return None
            witness = next((r["declarationHeader"] for r in plan.get("systemTypes", ())
                            if (r["cu"], r["die"]) == identity), witness)
        if not witness:
            return None
        included = set((snapshot or self.current).included.get(file, {}).values())
        headers = plan.get("headers", ())
        return next((h for h in headers if h["declarationHeader"] == witness
                     and {h["sha256"], witness["sha256"]} <= included), None)

    def inlines(self):
        """Materialize a shared project implementation once, outside declaration-only probes."""
        missing = set()
        consumers = defaultdict(set)
        for edge in self.graph["edges"]:
            header_effect = (edge["kind"] == "initializer-effect"
                             and self.nodes[edge["from"]]["origin"] in ("system", "standard-library"))
            if header_effect or edge["kind"] in ("inline", "cleanup") and edge["hard"]:
                if provider := self.requests.emitted.get(edge["from"]):
                    self.joint_edges.append(graph.edge(graph.function(provider), edge["to"],
                        "emitted-inline", edge["requires"], edge["evidenceRef"]))
                    continue
                consumers[edge["from"]].add(self.nodes[edge["to"]]["key"])
        for identifier, users in sorted(consumers.items()):
            node = self.nodes[identifier]
            files = {self.nodes[graph.function(k)]["tu"] for k in users}
            for file in sorted(files & self.ready):
                own = sorted(users.intersection(self.compiler.ordered[file]) - self.held)
                if not own:
                    continue
                index = self.current.indices[file]
                if node["origin"] in ("system", "standard-library"):
                    if header := self.target_header(node, file):
                        self.log("target-header", provider=identifier, file=file, functions=own, header=header)
                        continue
                elif declarations.inline_present(index, node):
                    self.log("inline-visible", provider=identifier, functions=own, file=file)
                    continue
                if node["origin"] != "project" or self.requests.stopped:
                    missing.add(identifier)
                    self.obstacle(own, "unresolved-inline-provider")
                    continue
                self.inline_queue[file, identifier] = set(own)
        return missing

    def materialize(self, file, identifier, own):
        node = self.nodes[identifier]
        try:
            with self.action("shared-inline", file, own, identifier):
                header = self.compiler.manifest.get(file, {}).get("sharedInlines", {}).get(identifier)
                reuse = header in self.current.shared
                body = None if reuse else self.requests.bodies(self.current, file, own, (), inline=node)
                if header:
                    trial = self.current.edit(file)
                    trial.bind_inline(file, header, body)
                else:
                    text = self.current.interfaces[file].rstrip() + "\n\n" + body
                    trial = self.current.edit(file, interface=text)
                # Recheck all declarations already accepted with this
                # interface. A consumer can be blocked by a *different*
                # inline without withdrawing its prior definitions.
                withheld = set(self.compiler.ordered[file]) - self.activated[file]
                self.check_extension(trial, file, withheld, "shared-inline")
                if not declarations.inline_present(trial.indices[file], node, shared=bool(header)):
                    raise ValueError("inline definition does not resolve to its declaration")
                self.commit(trial, file, (), "shared-inline")
                if header:
                    self.log("inline-header", provider=identifier, file=file, functions=own, reused=reuse,
                             header=header, sha256=project_layout.versions(trial.shared)[header])
            return True
        except (model_budget.Stop, model_agent.ModelUnavailable) as exc:
            self.obstacle(own, self.stop_requests(exc))
        except ValueError as exc:
            self.obstacle(own, "unresolved-inline-provider", diagnostic=_diagnostic(exc, own))
        return False

    def next_inline(self):
        """Open one project implementation on demand, never an unrelated closure."""
        consumers = defaultdict(set)
        for provider, keys in self.inline_queue.items():
            for key in keys - self.held:
                consumers[key].add(provider)
        if not consumers:
            return False
        # Prefer the smallest remaining implementation closure. For ties
        # use input code size and share the highest fan-out provider first.
        key = min(consumers, key=lambda k: (len(consumers[k]), self.nodes[graph.function(k)]["size"], k))
        pair = min(consumers[key], key=lambda p: (-len(self.inline_queue[p] - self.held), p))
        own = sorted(self.inline_queue.pop(pair) - self.held)
        file, identifier = pair
        if self.requests.stopped:
            self.obstacle(own, self.requests.stopped)
        elif not declarations.inline_present(self.current.indices[file], self.nodes[identifier]):
            self.materialize(file, identifier, own)
        return True

    def refresh(self):
        generated = self.compiler.selected(self.current)
        # Only an actual compiler-indexed body with an emitted object can supply an
        # inline use. A selected key or an implicit ABI marker alone does not suffice.
        for identifier, key in self.requests.emitted.items():
            if key not in generated or key in self.held:
                continue
            file = self.nodes[graph.function(key)]["tu"]
            if (not self.current.checks.get(key, {}).get("objectComparisonSha256")
                    or not declarations.inline_present(self.current.indices[file], self.nodes[identifier])):
                self.obstacle([key], "missing-emitted-inline")
        waiting = {k for keys in self.inline_queue.values() for k in keys}
        if self.slice:
            # Keep the complete library graph immutable during per-cluster scheduling.
            # Any omitted function with a hard edge into this scope must block the consumer.
            active = self.slice.selected - generated
            nodes = {graph.function(k): self.nodes[graph.function(k)] for k in active}
            blocked = {graph.function(k) for k in active & (self.held | waiting)}
            for edge in self.slice_edges:
                if edge["from"] not in nodes and edge["hard"] and not edge["satisfied"]:
                    provider = self.nodes[edge["from"]]
                    if (edge["from"] in self.unavailable or
                            provider.get("key") in self.held and provider["kind"] == "FuncNode"):
                        blocked.add(edge["to"])
            frontier = graph.condense(nodes, self.slice_edges, blocked=blocked, waiting=self.waiting)
        else:
            done = self.facts_ready | {graph.function(k) for k in generated - self.held}
            blocked = self.unavailable | {graph.function(k) for k in self.held | waiting}
            frontier = dict(self.graph, edges=[*self.graph["edges"], *self.joint_edges])
            graph.refresh(frontier, satisfied=done, blocked=blocked, waiting=self.waiting)
            for key in ("frontier", "sccs", "readyQueue", "topologicalOrder", "blocked"):
                self.graph[key] = frontier[key]
            graph.save(self.work, self.graph)
        groups = {s["id"]: s for s in frontier["sccs"]}
        ready = [k for k in frontier["readyQueue"] if k.startswith("func:")]
        self.log("ready", queue=ready, blocked=frontier["blocked"], inputVersion=self.version(),
                 reason=groups[ready[0]]["reasons"] if ready else None)
        if not ready:
            return []
        for key in ready:
            self.waiting[key] += 1
        keys = [self.nodes[n]["key"] for n in groups[ready[0]]["members"]]
        file = self.nodes[graph.function(keys[0])]["tu"]
        if len(keys) == 1:
            single = {self.nodes[n]["key"] for n in ready if len(groups[n]["members"]) == 1}
            for family, table in self.requests.virtual_entries:
                if keys[0] not in family:
                    continue
                active = single.intersection(family)
                proposed = active - self.isolated
                roles = {k: self.nodes[graph.function(k)].get("signature", {}).get("role") for k in active}
                if {"method", "destructor"} <= {roles[k] for k in proposed}:
                    keys = sorted(proposed)
                    self.batch = True
                    self.log("virtual-emission", table=table["table"], functions=keys, file=file)
                    return keys
                # The separate retry of a non-emitted inline destructor
                # needs the key method already present in the same TU.
                if roles[keys[0]] == "destructor":
                    if methods := sorted(k for k in active if roles[k] == "method"):
                        keys = methods[:1]
                        break
        self.batch = False
        return keys

    def separate(self, keys, reason, *, owner=None):
        """Leave the snapshot intact and retry failed independent components individually."""
        self.log("separate-definitions", functions=keys, reason=reason, inputVersion=self.version())
        # Retry just the affected definition alone if the target
        # diagnostic identifies an exact source range. Siblings can
        # still compile in a single, smaller batch.
        self.isolated.update([owner] if owner in keys else keys)
        self.attempted.difference_update(keys)

    def prepare_helpers(self):
        for file, possible in compiler_helpers.candidates(self.graph, self.compiler.tus).items():
            matched = compiler_helpers.classify(self.compiler, file, possible)
            self.log("implicit-eh-candidates", file=file, functions=sorted(matched))
            self.requests.compiler_helpers.update(matched)
            self.held.update(matched)

    def finish_helpers(self):
        """Only a new build of the real, unmodified TU can discharge a deferred helper."""
        for key, callers in sorted(self.requests.compiler_helpers.items()):
            file = self.nodes[graph.function(key)]["tu"]
            index = self.current.indices.get(file)
            measured = any(k not in self.held and self.current.checks.get(k, {}).get("objectComparisonSha256")
                           for k in callers)
            if not measured or not index or self.compiler.names[key] in index["functions"]:
                self.obstacle([key], "missing-implicit-provider")
                continue
            try:
                with self.action("compiler-helper-recheck", file, [key]):
                    trial = self.current.edit(file, bodies={key: None})
                    self.compiler.build(trial, file, changed=[key], action="compiler-helper-recheck")
                    if (trial.files != self.current.files or key in trial.spans
                            or self.compiler.names[key] in trial.indices[file]["functions"]
                            or not (_proven(self.current) | {key}) <= _proven(trial)):
                        raise ValueError("implicit entry or existing proofs not reproduced in actual TU")
                    self.held.remove(key)
                    self.commit(trial, file, [key], "compiler-helper-recheck")
            except ValueError as exc:
                self.obstacle([key], "missing-implicit-provider", diagnostic=_diagnostic(exc, [key]))
        if self.requests.compiler_helpers:
            self.record_skeleton()

    def prepare(self):
        from synthesis import elf_expressions

        self.prepare_helpers()
        deferred = {self.nodes[e["to"]]["key"] for e in self.graph["edges"]
                    if e["kind"] == "initializer-effect"}
        for file, keys in self.compiler.ordered.items():
            starts = deferred.intersection(keys)
            if self.slice:
                starts.update(k for k in keys if source_batches.compiler_init(self.compiler.names[k]))
            if starts and any(not source_batches.compiler_init(self.compiler.names[k]) for k in keys):
                self.startups[file] = starts
                self.held.update(starts)
                self.compiler.pending.update(starts)
                self.log("initializers-deferred", file=file, functions=sorted(starts))
        files = self.compiler.tus
        hints = self.requests.units
        if self.slice:
            self.slice.restore(self)
            self.slice.plan(self)
            self.signatures = declaration_state.confirmed(self.graph)
            files = [f for f in self.compiler.tus if f in self.slice.files]
            hints = {k: hints[k] for k in self.slice.selected if k in hints}
            if self.slice.finish:
                self.drafts = {f: cluster.OfflineInterface() for f in self.ready}
                self.resolve_providers()
                return
        # This pass supplies optional model context only. Gaps in the lifter
        # do not make a function unavailable to the online generator.
        try:
            self.requests.hints, declined = elf_expressions.expression_hints(self.compiler, hints)
        except (ValueError, KeyError, IndexError, OverflowError) as exc:
            self.log("expression-evidence-unavailable", reason=str(exc)[:256])
        else:
            self.log("expression-evidence", functions=sorted(self.requests.hints), unavailable=declined)
        groups = [[hints[k] for k in self.compiler.ordered[tu["source"]] if k in hints]
                  for tu in self.compiler.plan]
        self.drafts = cluster.evidence_interfaces(self.work, self.compiler.plan, groups, self.graph)
        targets = {f: {k for k in keys if self.nodes[graph.function(k)].get("memberOf")}
                   for f, keys in self.compiler.ordered.items() if f in files}
        for file, required in sorted(targets.items()):
            if required and file not in self.ready:
                self.measure_headers(file, required - self.held if self.slice else required)
        self.signatures = declaration_state.confirmed(self.graph)
        for file, proposals in self.cross.items():
            draft = self.drafts[file]
            draft.preamble.extend(text for text in proposals.values() if text not in draft.preamble)
        if not self.slice:
            graph.save(self.work, self.graph)
        for file in files:
            if file in self.ready:
                self.extend_slice(file)
            else:
                self.skeleton(file)
            if self.slice:
                self.slice.save(self)
        # A later TU may disprove a prototype referenced by a previously
        # measured sibling. Rebuild its reduced interface before generating
        # any definitions. Each iteration removes at least one active key.
        while True:
            rejected = self.held - self.slice.outside if self.slice else self.held
            stale = [f for f in sorted(self.ready) if self.activated[f] & rejected]
            if not stale:
                break
            if self.slice:
                # An already compiled TU cannot be withdrawn under frozen bodies.
                # Withhold those consumers until the next full revalidation instead.
                for file in stale:
                    self.obstacle(self.activated[file] - self.slice.outside, "withdrawn-declaration")
                break
            for file in stale:
                self.ready.remove(file)
                trial = self.current.edit(file, interface="")
                for table in (trial.objects, trial.indices, trial.included):
                    table.pop(file, None)
                trial.render(self.compiler.plan, self.compiler.ordered)
                self.current = trial
                self.log("interface-withdrawn", file=file, functions=sorted(self.activated[file] & self.held))
                self.skeleton(file)
        self.resolve_providers()

    def resolve_providers(self):
        self.joint_edges = list(cold_start.linked_entries(self.graph))
        self.inline_queue = {}
        missing = self.inlines()
        self.joint_edges.extend(cold_start.joint_recursion(self.graph))
        self.graph["generationEdges"] = self.joint_edges
        self.unavailable = set(missing)
        if self.slice:
            admitted = {graph.function(k) for k in self.slice.selected}
            self.slice_edges = [e for edges in (self.graph["edges"], self.joint_edges) for e in edges
                                if e["to"] in admitted]
        self.layout_needs = defaultdict(set)
        for edge in self.graph["edges"]:
            if edge["hard"] and not edge["satisfied"]:
                self.layout_needs[edge["to"]].add(edge["from"])
        self.visible_types = {"type:{cu:x}:{die:x}".format(**r) for f in self.ready
                              for r in self.compiler.manifest.get(f, {}).get("types", ())}
        self.opaque_types = {"type:{cu:x}:{die:x}".format(**r) for f in self.ready
                             for r in self.compiler.manifest.get(f, {}).get("types", ()) if r.get("opaqueSlot")}
        for key in sorted(self.compiler.names.keys() - self.held):
            if missing := self.layout_gaps(key, self.current):
                self.unavailable.update(missing)
                self.obstacle([key], "unresolved-hard-layout", diagnostic={"providers": sorted(missing)})
        self.facts_ready = {n for n, value in self.nodes.items()
                            if value["kind"] != "FuncNode" or value.get("external")} - self.unavailable
        self.record_skeleton()

    def record_skeleton(self):
        if (len(self.ready) == len(self.compiler.plan) and not self.held
                and not self.unavailable and not self.inline_queue):
            run_metrics.milestone(self.work, "skeletonPassed", files=sorted(self.ready))
            self.log("skeleton-passed", files=sorted(self.ready), inputVersion=self.version(), placeholders=[])

    def check_extension(self, trial, file, withheld, action):
        """Check declarations without bodies, then recompile every retained body."""
        existing = sorted(set(self.compiler.ordered[file]).intersection(trial.definitions))
        skeleton = trial.edit(file) if existing else trial
        for key in existing:
            del skeleton.definitions[key]
        self.compiler.build(skeleton, file, skeleton=True, action=action,
                            withheld=withheld, declaration_keys=self.cross.get(file, ()))
        if existing:
            self.compiler.build(trial, file, changed=existing, action=action)
            trial.declaration_probes.update(skeleton.declaration_probes)
        if lost := _proven(self.current) - _proven(trial):
            raise ValueError("interface loses measured objects " + ", ".join(sorted(lost)))

    def layout_gaps(self, key, snapshot):
        visible, opaque = self.visible_types, self.opaque_types
        needs = self.layout_needs
        target = graph.function(key)
        pending = list(needs[target])
        checked, missing = set(), set()
        while pending:
            identifier = pending.pop()
            if identifier in checked:
                continue
            checked.add(identifier)
            node = self.nodes[identifier]
            if node["kind"] == "FuncNode":
                continue
            if node["kind"] == "TypeNode":
                system = node.get("origin") in ("standard-library", "system")
                file = self.nodes[target]["tu"]
                if (node["layout"] != "dwarf-exact" or
                        system and not self.target_header(node, file, snapshot) or
                        not system and identifier not in visible or identifier in opaque):
                    missing.add(identifier)
            pending.extend(needs[identifier] - checked)
        return missing

    def correct(self, file, keys, diagnostic, *, proposal=None):
        """One reversible interface-only correction. No edits to a frozen body."""
        root = run_metrics.identity([file, diagnostic, self.version(), self.compiler.config])
        affected = graph_objects.closure(self.graph, keys)
        run_metrics.milestone(self.work, "firstInterfaceDeviation", file=file,
                              reason=diagnostic["primary"]["reason"], stage="definitions",
                              generatedConsumers=len(set(affected) & self.current.definitions.keys()))
        self.obstacle(affected, diagnostic["primary"]["reason"], pending=True, diagnostic=diagnostic)
        self.log("repair-interface", file=file, root=root, functions=affected, inputVersion=self.version(),
                 generatedConsumers=len(set(affected) & self.current.definitions.keys()))
        if root in self.deviations:
            self.obstacle(affected, "interface-correction-unavailable")
            return False
        self.deviations.add(root)
        previous = self.current.interfaces[file]
        try:
            with self.action("repair-interface", file, affected, diagnostic):
                active = set(self.compiler.ordered[file]) - self.held
                revised = self.requests.interface(self.current, file, previous=previous, feedback=diagnostic,
                                                   active=active)
                if revised.strip() == previous.strip():
                    raise ValueError("unchanged shared interface")
                # Probe the corrected declarations alone. Keep sibling objects and
                # every real definition isolated from the temporary probe objects.
                skeleton = self.current.edit(file, interface=revised)
                skeleton.definitions = {k: v for k, v in skeleton.definitions.items() if k not in self.compiler.ordered[file]}
                self.compiler.build(skeleton, file, skeleton=True, action="repair-interface",
                                    withheld=self.held, declaration_keys=self.cross.get(file, ()),
                                    conflict=diagnostic.get("conflict"))
                trial = self.current.edit(file, interface=revised, bodies=proposal)
                self.compiler.build(trial, file, changed=keys, action="repair-interface")
                lost = _proven(self.current) - _proven(trial)
                if lost:
                    raise ValueError("lost object proof " + ", ".join(sorted(lost)))
                if not proposal and not set(keys) <= _proven(trial):
                    raise ValueError("shared deviations remain unproved")
                if any(set(issue["consumers"]).intersection(keys) for issue in trial.conflicts):
                    raise ValueError("unresolved shared interface deviation")
                trial.declaration_probes.update(skeleton.declaration_probes)
                self.commit(trial, file, keys, "repair-interface")
                self.log("resumed", file=file, root=root, reason="recompiled-and-reproved",
                         inputVersion=self.version(), functions=affected)
                return True
        except ValueError as exc:
            self.log("rollback", file=file, root=root, inputVersion=self.version(), reason=str(exc)[:600])
            run_metrics.record(self.work, "fallback", phase="interface", reason="repair-interface-rejected")
            self.obstacle(affected, "interface-correction-rejected", diagnostic=_diagnostic(exc, keys))
            return False

    def propose(self, file, keys, anchors):
        """Only a provider response may supply ordinary function definitions."""
        if set(keys) - self.requests.units.keys():
            raise ValueError("missing original function evidence")
        return self.requests.bodies(self.current, file, keys, anchors)

    def require_emission(self, trial, keys, *, no_body=False):
        """Give the originating definition one compiler counterexample, never invent an ABI entry."""
        for key in keys:
            if not no_body and trial.checks.get(key, {}).get("reason") != "not-uniquely-emitted":
                continue
            owner = self.nodes[graph.function(key)]["tu"]
            symbol = self.compiler.names[key]
            index = trial.indices.get(owner)
            if not index:
                continue
            if not trial.definitions.get(key) and any(
                    row["body"] and symbol in declarations.source_names(row)
                    for rows in index["functions"].values() for row in rows):
                continue
            reason = ("No source definition backs this compiler-emitted marker." if no_body else
                      "The target object has no unique entry for this definition.")
            primary = {
                "reason": "definition-emission", "file": owner, "definition": key,
                "targetObject": trial.checks.get(key, {}).get("emission"),
                "message": reason + " Supply the real out-of-line definition once. Check linkage and "
                           "inline semantics. Do not add attributes to force emission.",
            }
            raise cluster.Rejected({"primary": primary, "affected": [key]})

    def compile_group(self, by_file, bodies, version, anchors):
        """Compile all members of a hard SCC before publishing any part of it."""
        file = next(iter(by_file))
        keys = sorted(bodies)
        attempted = set()
        while True:
            if self.version() != version:
                raise ValueError("obsolete cluster proposal")
            digest = run_metrics.identity(bodies)
            if digest in attempted:
                self.obstacle(keys, "repeated-definition")
                return None
            attempted.add(digest)
            trial = self.current.edit(file, bodies=bodies)
            try:
                if not any(trial.definitions.values()):
                    self.require_emission(trial, keys, no_body=True)
                self.compiler.build(trial, file, changed=keys, joint=by_file,
                                    action="joint-definitions" if len(by_file) > 1 else "definitions")
                self.require_emission(trial, keys)
                return trial
            except cluster.Rejected as exc:
                diagnostic = exc.diagnostic
            primary = diagnostic["primary"]
            reason = primary["reason"]
            owner = primary.get("file", file)
            key = primary.get("definition") if reason in ("definition-identity", "definition-emission") else None
            if owner in by_file and reason in ("compile-error", "unresolved-identifier", "declaration-conflict"):
                lang = self.compiler.tus[owner]["language"]
                key = cold_start.attribute(trial, diagnostic, by_file[owner], owner, lang)
            self.log("cluster-rejected", file=owner, functions=keys, diagnostic=diagnostic,
                     proposalSha256=digest, inputVersion=version)
            if self.batch:
                self.separate(keys, reason, owner=key)
                return None
            if (reason in ("missing-import", "missing-data-definition", "layout-assertion")
                    or "sharedDeclaration" in diagnostic):
                if len(by_file) == 1:
                    self.correct(file, keys, diagnostic, proposal=bodies)
                else:
                    self.obstacle(keys, "joint-interface-conflict", diagnostic=diagnostic)
                return None
            # Only one owned definition may be re-requested. Show the
            # failing expression, related declarations and actual prior text.
            if not key:
                if reason == "declaration-conflict" and len(by_file) == 1:
                    self.correct(file, keys, diagnostic, proposal=bodies)
                else:
                    self.obstacle(keys, "definition-compile", diagnostic=diagnostic)
                return None
            failure = cold_start.failure_key(version, diagnostic)
            if failure in self.failures or len(attempted) > len(keys) + 1:
                self.obstacle(keys, "definition-compile", diagnostic=diagnostic)
                return None
            self.failures.add(failure)
            self.obstacle([key], "definition-compile", pending=True, diagnostic=diagnostic)
            self.log("retry-definition", file=owner, functions=[key], locked=sorted(set(keys) - {key}),
                     inputVersion=version, counterexample=failure)
            updated = self.requests.bodies(self.current, owner, [key], anchors, feedback=diagnostic,
                                          previous=bodies[key] or "")
            bodies.update(updated)

    def generate(self, keys):
        groups = defaultdict(list)
        for key in keys:
            groups[self.nodes[graph.function(key)]["tu"]].append(key)
        by_file = {file: groups[file] for file in self.compiler.tus if file in groups}
        file = next(iter(by_file))
        version = self.version()
        anchors = self.anchors.select(keys, self.current.files, version)
        self.log("cluster-start", file=file, functions=keys, inputVersion=version,
                 translationUnits=list(by_file), eligibleAnchors=[a["key"] for a in anchors])
        action = "joint-definitions" if len(by_file) > 1 else "definitions"
        try:
            with self.action(action, file, keys, dict(anchors=[a["proofSha256"] for a in anchors])):
                proposals = {}
                for owner, group in by_file.items():
                    proposals.update(self.propose(owner, group, anchors))
                trial = self.compile_group(by_file, proposals, version, anchors)
                if trial is None:
                    return
                if lost := _proven(self.current) - _proven(trial):
                    if self.batch:
                        self.separate(keys, "lost-object-proof")
                        return
                    self.obstacle(keys, "lost-object-proof", diagnostic=dict(lost=sorted(lost)))
                    return
                self.commit(trial, file, keys, action)
        except (model_budget.Stop, model_agent.ModelUnavailable) as exc:
            self.obstacle(keys, self.stop_requests(exc))
            return
        except ValueError as exc:
            if self.batch:
                self.separate(keys, "invalid-definition")
                return
            self.obstacle(keys, "invalid-definition", diagnostic=_diagnostic(exc, keys))
            return
        for issue in trial.conflicts:
            if set(keys).intersection(issue["consumers"]):
                users = issue["consumers"]
                if _proven(trial):
                    # The permanent loss budget needs a complete linked
                    # denominator. Only finish the unmodified baseline here.
                    self.anchors.invalidate("shared-deviation")
                    self.log("deferred-interface", file=file, issue=issue, inputVersion=self.version(),
                             reason="requires-linked-baseline", frozen=sorted(_proven(trial)))
                    run_metrics.milestone(self.work, "firstInterfaceDeviation", file=file,
                                          reason=issue["reason"], stage="definitions", generatedConsumers=len(users))
                    break
                self.correct(file, users, dict(primary=dict(reason=issue["reason"],
                             message="Shared ABI or field-offset discrepancy"), conflict=issue, affected=users))
                break

    def finish_initializers(self):
        """Recompile a complete TU before publishing any deferred startup.

        Keep the old snapshot and the withheld keys intact on rejection or
        cutoff. Neither a successful compiler exit nor a model's proposed
        initializer is enough to prove that an ELF entry was emitted.
        """
        for file, starts in self.startups.items():
            if self.slice and file in self.slice.initialized:
                continue
            if file not in self.ready or self.requests.stopped:
                continue
            keys = sorted(starts)
            feedback, previous = None, ""
            for attempt in range(2):
                try:
                    with self.action("initializers", file, keys, feedback):
                        previous = self.requests.interface(self.current, file, active=starts, startup=True,
                                                           previous=previous, feedback=feedback)
                        header = self.requests.startup_preamble(self.current, file, keys) + "\n" + previous
                        skeleton = self.current.edit(file, interface=header)
                        ordinary = set(self.compiler.ordered[file]) - starts
                        for k in ordinary:
                            skeleton.definitions.pop(k, None)
                        self.compiler.build(skeleton, file, skeleton=True, action="initializers",
                                            withheld=self.held - starts, declaration_keys=self.cross.get(file, ()))
                        gaps = set().union(*(self.layout_gaps(k, skeleton) for k in keys))
                        gaps.update(self.inline_gaps(file, starts, skeleton, self.current))
                        if gaps:
                            raise cluster.Rejected({
                                "primary": {"reason": "unresolved-startup-provider",
                                            "message": "Missing target layout, header or inline definition"},
                                "affected": keys, "providers": sorted(gaps),
                            })
                        trial = self.current.edit(file, interface=header)
                        self.compiler.pending.difference_update(starts)
                        try:
                            self.compiler.build(trial, file, changed=keys, action="initializers")
                            if any(self.inline_gaps(file, starts, trial, trial)):
                                raise ValueError("initializer lost a required inline definition")
                            if any(trial.checks.get(k, {}).get("reason") == "not-uniquely-emitted"
                                   or k not in trial.checks for k in keys):
                                raise ValueError("missing target initializer entry")
                            if _proven(self.current) - _proven(trial):
                                raise ValueError("initializer changes a proved object")
                        finally:
                            self.compiler.pending.update(starts)
                        trial.declaration_probes.update(skeleton.declaration_probes)
                        self.compiler.pending.difference_update(starts)
                        self.held.difference_update(starts)
                        self.commit(trial, file, keys, "initializers")
                        if self.slice:
                            self.slice.initialized.add(file)
                            self.slice.save(self)
                        self.log("initializers-committed", file=file, functions=keys, inputVersion=self.version())
                        break
                except ValueError as exc:
                    feedback = _diagnostic(exc, keys)
                    self.log("initializers-rejected", file=file, diagnostic=feedback)
                    self.obstacle(keys, "initializer-rejected", pending=not attempt, diagnostic=feedback)
                    if feedback["primary"]["reason"] == "unresolved-startup-provider":
                        break
        if self.startups:
            self.record_skeleton()

    def inline_gaps(self, file, keys, snapshot, definitions):
        targets = {graph.function(k) for k in keys}
        for edge in self.graph["edges"]:
            if edge["to"] not in targets:
                continue
            node = self.nodes[edge["from"]]
            system = node.get("origin") in ("system", "standard-library")
            if edge["kind"] == "initializer-effect" and system:
                if not self.target_header(node, file, snapshot):
                    yield node["id"]
            elif edge["kind"] in ("inline", "cleanup") and edge["hard"]:
                if provider := self.requests.emitted.get(edge["from"]):
                    if (provider in self.held
                            or not definitions.checks.get(provider, {}).get("objectComparisonSha256")
                            or not declarations.inline_present(definitions.indices[file], node)):
                        yield node["id"]
                elif not (self.target_header(node, file, snapshot) if system else
                          declarations.inline_present(snapshot.indices[file], node)):
                    yield node["id"]

    def partial_keys(self, snapshot, *, exclude=()):
        selected = self.compiler.selected(snapshot).difference(self.absent(snapshot))
        selected.difference_update(exclude)
        measured = {k for k in selected if snapshot.checks.get(k, {}).get("objectComparisonSha256")
                    and snapshot.checks[k]["status"] in ("OBJECT_PROVEN", "REPAIR")}
        frontier = dict(self.graph, edges=[*self.graph["edges"], *self.joint_edges])
        proven = _proven(snapshot)
        while measured:
            withheld = self.compiler.names.keys() - measured
            measured -= graph_objects.dependents(frontier, withheld, declarations=True).keys()
            names = {self.compiler.names[k] for k in measured & proven}
            coupled = {k: sorted(set(snapshot.checks[k].get("associatedEntries", ())) - names)
                       for k in measured if snapshot.checks[k].get("associatedEntries")}
            extra = {k: v for k, v in coupled.items() if v}
            # A key method can regenerate unclaimed entries when its
            # vtable is actually defined in the same object. A slot in
            # the input alone does not imply that the candidate defines
            # the table (in particular, for inherited virtual methods).
            for group, table in self.requests.virtual_entries:
                if not group <= measured & proven and any(
                        table["table"] in snapshot.checks.get(k, {}).get("definedVtables", ()) for k in group):
                    for k in group & measured:
                        extra.setdefault(k, [table["table"]])
            if not extra:
                break
            self.log("coupled-emission-withheld", functions=sorted(extra), unclaimed=extra)
            measured.difference_update(extra)
        return measured

    def publish_subset(self, snapshot, subset, out):
        partial = snapshot.edit(None)
        partial.definitions = {k: v for k, v in partial.definitions.items() if k in subset}
        partial.render(self.compiler.plan, self.compiler.ordered)
        return self.compiler.publish_source(partial, out, subset=subset)

    def ordinary_proposal(self, snapshot):
        """Keep this invocation's independently compiled ordinary component.

        A partial delivery can lose an entire TU if one of its startup
        definitions cannot be separated. Retain the original source graph
        at this cut, without slicing the complete source or reusing objects.
        """
        if not snapshot or not self.startups or snapshot is self.current:
            return
        starts = set().union(*self.startups.values())
        subset = self.partial_keys(snapshot, exclude=starts)
        if not subset.intersection(_proven(snapshot)) or subset.intersection(starts):
            return
        folder = self.work / "ordinary-proposal"
        folder.mkdir(exist_ok=True)
        plan = self.publish_subset(snapshot, subset, folder)
        self.log("ordinary-proposal", functions=sorted(subset), deferred=sorted(starts))
        return dict(files=[t["source"] for t in plan], missing=sorted(self.compiler.names.keys() - subset),
                    pending=self.graph["pendingFunctions"], reason="完整候选未能隔离交付")

    def run(self, out):
        if self.offline:
            return dict(status="blocked", halt=True, reason="还原必须通过工作台实际调用在线模型"), {}
        # An interrupted first pass has no committed definitions to deliver.
        # Do not replay every interface when dispatch is already closed.
        if not self.slice:
            budget = model_budget.summary(self.work)
            if budget and budget.get("stop"):
                return dict(status="blocked", halt=True, reason=budget["stop"]), dict(modelBudget=budget)
        self.log("configuration", configuration=self.compiler.config, flags=self.compiler.flags,
                 toolchain=self.compiler.profile["name"], ordered=self.compiler.ordered,
                 target=self.compiler.inputs.target)
        from scheduler import populate
        ordinary = None
        try:
            populate(self)
            if self.slice and not self.slice.finish:
                self.slice.pause(self)
            if self.repair_queue and any(t["language"] == "c++" for t in self.compiler.plan):
                from synthesis import object_search
                object_search.improve(self, "c++")
            ordinary = self.current
            self.finish_initializers()
        except (model_budget.Stop, model_agent.ModelUnavailable) as exc:
            # No more requests. Keep only the last atomically committed
            # snapshot, then recompile and independently isolate survivors.
            self.obstacle(self.absent(self.current), self.stop_requests(exc))
        self.finish_helpers()
        if self.repair_queue and any(t["language"] == "c" for t in self.compiler.plan):
            from synthesis import object_search
            object_search.improve(self)
        missing = sorted(self.absent(self.current))
        selected = self.compiler.selected(self.current).difference(missing)
        for key, state in self.graph["declarationStates"].items():
            if key in selected:
                state["implementation"] = "generated"
        if self.slice:
            slices.atomic(self.work / "slice-progress.json", dict(sequence=self.slice.sequence, finish=True,
                          total=len(self.compiler.names), generated=len(selected),
                          added=len(selected - self.slice.prior), skipped=len(missing), planned=0))
        graph.save(self.work, self.graph)
        self.log("generation-complete", functions=sorted(selected), missing=missing,
                 repairQueue=sorted(self.repair_queue), inputVersion=self.version())
        payload = dict(agent="graph", functions=sorted(selected), missing=missing,
                       modelCall=self.requests.summary())
        if not self.requests.generated:
            return dict(status="blocked", halt=True,
                        reason=self.requests.stopped or "未取得在线模型的有效源码生成回复"), payload
        if missing:
            if unresolved := set(missing) - self.held:
                self.obstacle(unresolved, "unsatisfied-dependencies")
            reason = self.reasons[0] if self.reasons else "unsatisfied-dependencies"
            # Only try a partial build when an independent component has an
            # actual measurement. No unverified placeholders or candidate.zip.
            # Declarations suffice when compiling a caller. A partial link
            # still cannot depend on a withheld definition, even via PLT.
            subset = self.partial_keys(self.current)
            if not subset:
                return dict(status="blocked", halt=True, reason="未完成共享接口或定义 · " + reason), payload
            plan = self.publish_subset(self.current, subset, out)
            files = [tu["source"] for tu in plan]
            withheld = sorted(self.compiler.names.keys() - subset)
            self.anchors.invalidate("partial-build-revalidation")
            self.log("partial-build", functions=sorted(subset), withheld=withheld, files=files)
            run_metrics.record(self.work, "fallback", phase="definitions", reason="independent-clusters")
            return dict(turn=1, opt="-O2", diagnosis={}, language=self.compiler.info["language"],
                        framePointer=False, status="running", reason="仅复验无阻塞且已有对象证据的定义",
                        partialGraph=dict(files=files, missing=withheld, reason=reason, beforeExpansion=None,
                                          stopped=self.requests.stopped,
                                          pending=self.graph["pendingFunctions"])), payload
        self.compiler.publish_source(self.current, out)
        try:
            reserve = self.ordinary_proposal(ordinary)
        except (ValueError, OSError) as exc:
            self.log("ordinary-proposal-rejected", reason=str(exc)[:400])
            reserve = None
        self.anchors.invalidate("full-build-revalidation")
        info = self.compiler.info
        payload.update(sha256=project_layout.fingerprint(self.current.files), configuration=self.compiler.config)
        return dict(turn=1, opt="-O2", diagnosis={}, language=info["language"], framePointer=False,
                    ordinaryProposal=reserve,
                    status="running", reason="共享接口和逐簇目标文件对账完成"), payload


def generate(runner, state, work, out, info, units):
    try:
        return Generation(runner, state, work, info, units).run(out)
    except model_agent.ModelUnavailable as exc:
        return dict(status="blocked", halt=True, reason=str(exc)), dict(error=str(exc), requests=exc.requests)
