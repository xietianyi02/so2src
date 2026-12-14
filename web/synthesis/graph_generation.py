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
        self.expand_pending = False
        self.requests = Requests(self.compiler, units)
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
        self.groups = [[self.requests.units[k] for k in self.compiler.ordered[tu["source"]]
                       if k in self.requests.units] for tu in self.compiler.plan]
        self.drafts = cluster.evidence_interfaces(work, self.compiler.plan, self.groups, self.graph)
        self.cross = cold_start.cross_declarations(self.graph, self.compiler)
        self.failures = set()
        self.graph["pendingFunctions"] = {}
        self.graph["declarationStates"] = declaration_state.inventory(self.graph, self.compiler.names)
        self.joint_edges = list(cold_start.linked_entries(self.graph))
        self.signatures = set()
        self.activated = {}
        self.startups = {}
        self.before_expansion = None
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

    def defer(self, causes, diagnostic=None, *, reason="missing-offline-declaration"):
        """Reserve only unsupported nodes and their confirmed reverse dependency closure."""
        pending = self.graph["pendingFunctions"]
        nodes = {}
        trial_calls = {(callee, caller) for draft in self.drafts.values()
                       for caller, props in draft.dependencies.items() for callee in props.c_declarations}
        for key, origin in graph_objects.dependents(self.graph, causes, declarations=True, signatures=self.signatures,
                                                     trial_calls=trial_calls).items():
            identifier = graph.function(key)
            if identifier in pending:
                continue
            node = self.nodes[identifier]
            body_only = causes.get(key) == "offline-body-unavailable" and (key, node["tu"]) in self.signatures
            nodes[identifier] = dict(status="PENDING", file=node["tu"], key=key,
                                     reason="offline-body-unavailable" if body_only else reason,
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
        tu = self.compiler.tus[file]
        ordinary = declaration_state.prototypes(self.graph, required, manifest, tu["language"]) if self.offline else {}
        if not ordinary and not manifest.get("types") and not manifest.get("headers"):
            return
        # Declarations can fail without invalidating unrelated declarations from the header.
        for proposals in ([ordinary, {}] if ordinary else [{}]):
            trial = self.current.edit(file, interface="\n".join(proposals.values()))
            keys = sorted(k for k in required if k in proposals or self.nodes[graph.function(k)].get("memberOf"))
            try:
                with self.action("headers-only", file, (), manifest.get("headers", [])):
                    probe = self.compiler.build(trial, file, skeleton=True, action="headers-only",
                                                withheld=self.compiler.ordered[file], declaration_keys=keys)
            except ValueError as exc:
                self.log("header-measurement", file=file, ok=False, diagnostic=_diagnostic(exc, ()))
                continue
            declaration_state.reconcile(self.graph, file, manifest, keys, trial.indices[file], probe)
            if proposals:
                self.drafts[file].preamble.extend(proposals.values())
            self.log("header-measurement", file=file, ok=True, types=len(manifest.get("types", ())),
                     declarationVersion=probe["version"])
            return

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
        self.requests.stopped = reason
        self.log("generation-stopped", reason=reason, inputVersion=self.version())
        return reason

    def skeleton(self, file):
        keys = self.compiler.ordered[file]
        previous, feedback = "", None
        reduced = []
        supported = set()
        applied = set()
        shared = self.cross.get(file, {})
        draft = self.drafts[file]
        if not self.offline:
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
            supported = {k for k in active if k in draft.bodies or (k, file) in self.signatures}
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
        # One model correction. Offline, each removal must shrink the set,
        # and the target may suggest a system include only once.
        for attempt in range(len(keys) + 2 if self.offline else 2):
            active = sorted(set(keys) - self.held)
            if not active:
                return
            action = "repair-interface" if attempt else "interface"
            self.log(action, file=file, inputVersion=self.version(), functions=active, feedback=feedback)
            trial = None
            try:
                with self.action(action, file, active, feedback):
                    if self.offline:
                        previous, spans = self.drafts[file].render(self.compiler.tus[file], set(active), applied)
                    else:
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
                if not self.offline and isinstance(exc, declarations.MissingDeclarations):
                    reduced.append((previous, set(active) - set(exc.missing)))
                if self.offline and trial and file in trial.files:
                    if not applied and feedback.get("includeFixes"):
                        applied.update(feedback["includeFixes"])
                        self.obstacle(active, reason, pending=True, diagnostic=feedback)
                    else:
                        retired = self.drafts[file].rejected(file, trial.files[file], previous, spans, feedback)
                        if not retired:
                            self.obstacle(active, reason, diagnostic=feedback)
                            return
                        self.defer({k: reason for k in retired}, feedback)
                else:
                    retry = not self.offline and not attempt and not self.requests.stopped
                    if not retry and not self.offline:
                        if not self.recover_interface(file, active, supported, reduced):
                            self.defer(dict.fromkeys(active, reason), feedback, reason=reason)
                        return
                    self.obstacle(active, reason, pending=retry, diagnostic=feedback)
                    if not retry:
                        return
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
        local_bodies = defaultdict(list)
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
                definitions = {v.inlines[identifier] for k, v in self.drafts[file].dependencies.items()
                               if k in own and identifier in v.inlines}
                local = next(iter(definitions)) if len(definitions) == 1 else None
                if node["origin"] != "project" or not local and (self.offline or self.requests.stopped):
                    missing.add(identifier)
                    self.obstacle(own, "unresolved-inline-provider")
                    continue
                if local:
                    if identifier not in self.compiler.manifest.get(file, {}).get("sharedInlines", {}):
                        local_bodies[file].append((identifier, own, local))
                        continue
                    if not self.materialize(file, identifier, own, local):
                        missing.add(identifier)
                else:
                    # Schedule the user's ordinary component as soon as
                    # all of *its* inline providers have been measured.
                    self.inline_queue[file, identifier] = set(own)
        for file, items in local_bodies.items():
            missing.update(self.materialize_locals(file, items))
        return missing

    def materialize_locals(self, file, items):
        """Measure local providers together, splitting on any compilation or identity failure."""
        if len(items) == 1:
            identifier, own, local = items[0]
            return set() if self.materialize(file, identifier, own, local) else {identifier}
        providers = [provider for provider, _, _ in items]
        users = sorted({key for _, keys, _ in items for key in keys})
        bodies = dict.fromkeys(body for _, _, body in items)
        try:
            with self.action("shared-inline", file, users, providers):
                text = self.drafts[file].extend(self.current.interfaces[file], bodies)
                trial = self.current.edit(file, interface=text)
                withheld = set(self.compiler.ordered[file]) - self.activated[file]
                self.check_extension(trial, file, withheld, "shared-inline")
                if not all(declarations.inline_present(trial.indices[file], self.nodes[provider])
                           for provider in providers):
                    raise ValueError("inline definition does not resolve to its declaration")
                self.commit(trial, file, (), "shared-inline")
            return set()
        except ValueError:
            split = len(items) // 2
            return (self.materialize_locals(file, items[:split]) |
                    self.materialize_locals(file, items[split:]))

    def materialize(self, file, identifier, own, local=None):
        node = self.nodes[identifier]
        try:
            with self.action("shared-inline", file, own, identifier):
                header = self.compiler.manifest.get(file, {}).get("sharedInlines", {}).get(identifier)
                reuse = header in self.current.shared
                body = None if reuse else local or self.requests.bodies(self.current, file, own, (), inline=node)
                if header:
                    trial = self.current.edit(file)
                    trial.bind_inline(file, header, body)
                else:
                    text = self.drafts[file].extend(self.current.interfaces[file], [body])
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
        for key, providers in self.inline_layout_trials.items():
            if key in self.held or key in generated or not providers <= generated:
                continue
            if not providers <= _proven(self.current):
                self.obstacle([key], "unproved-inline-implementation")
        done = self.facts_ready | {graph.function(k) for k in generated - self.held}
        waiting = {k for keys in self.inline_queue.values() for k in keys}
        blocked = self.unavailable | {graph.function(k) for k in self.held | waiting}
        frontier = dict(self.graph, edges=[*self.graph["edges"], *self.joint_edges])
        graph.refresh(frontier, satisfied=done, blocked=blocked, waiting=self.waiting)
        for key in ("frontier", "sccs", "readyQueue", "topologicalOrder", "blocked"):
            self.graph[key] = frontier[key]
        groups = {s["id"]: s for s in self.graph["sccs"]}
        ready = [k for k in self.graph["readyQueue"] if k.startswith("func:")]
        self.log("ready", queue=ready, blocked=self.graph["blocked"], inputVersion=self.version(),
                 reason=groups[ready[0]]["reasons"] if ready else None)
        graph.save(self.work, self.graph)
        if not ready:
            return []
        for key in ready:
            self.waiting[key] += 1
        keys = [self.nodes[n]["key"] for n in groups[ready[0]]["members"]]
        file = self.nodes[graph.function(keys[0])]["tu"]
        # Independent, already synthesized singleton components of one TU
        # can share a target invocation. Never split a hard component or
        # solicit a model response against a stale proof index.
        available = self.drafts[file].dependencies.keys() - self.isolated
        if not self.offline and len(keys) == 1:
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
        if len(keys) == 1 and keys[0] in available:
            for identifier in ready[1:]:
                component = groups[identifier]["members"]
                if (len(component) == 1 and self.nodes[component[0]]["key"] in available
                        and self.nodes[component[0]]["key"] not in keys):
                    keys.append(self.nodes[component[0]]["key"])
            self.batch = len(keys) > 1
        else:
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
        from synthesis import elf_expressions, elf_initializers

        self.prepare_helpers()
        lifted, declined = elf_expressions.recover(self.compiler, self.requests.units, self.drafts)
        self.log("elf-expressions", functions=lifted, unavailable=declined,
                 stops={k: v for draft in self.drafts.values() for k, v in draft.lift_stops.items()})
        # Compiler-generated startups must follow their ordered storage
        # definitions. They are never written as explicit functions.
        recovered = elf_initializers.recover(self.compiler, self.requests.units)
        for key, prefix in recovered.items():
            self.log("initializer-source", function=key, consumed=prefix.consumed,
                     events=prefix.events, through=prefix.through, reason=prefix.reason)
        self.requests.prefixes = {k: p for k, p in recovered.items() if p.consumed}
        deferred = set(self.requests.prefixes)
        if not self.offline:
            deferred.update(self.nodes[e["to"]]["key"] for e in self.graph["edges"]
                            if e["kind"] == "initializer-effect")
        for file, keys in self.compiler.ordered.items():
            starts = deferred.intersection(keys)
            if len(starts) == 1 and (prefix := self.requests.prefixes.get(key := next(iter(starts)))):
                self.drafts[file].startup_storage.update(prefix.storage)
                self.requests.startup_versions[key] = self.drafts[file].startup_versions
            if starts and any(not source_batches.compiler_init(self.compiler.names[k]) for k in keys):
                self.startups[file] = starts
                self.held.update(starts)
                self.compiler.pending.update(starts)
                self.log("initializers-deferred", file=file, functions=sorted(starts))
        if not self.offline:
            # First acquire real object anchors from this input. An outage or
            # rejected expansion must not cost an already measured definition.
            self.expand_pending = bool(lifted)
            self.offline = self.expand_pending
        if self.offline:
            # Establish the cross-TU cut before probing even the first caller.
            missing = {k: self.drafts[file].failures.get(k, "no-offline-evidence")
                       for file, keys in self.compiler.ordered.items()
                       for k in keys if k not in self.drafts[file].bodies and k not in self.held}
            targets = declaration_state.targets(self.graph, missing)
        else:
            targets = {f: {k for k in keys if self.nodes[graph.function(k)].get("memberOf")}
                       for f, keys in self.compiler.ordered.items()}
        for file, required in sorted(targets.items()):
            if required:
                self.measure_headers(file, required)
        self.signatures = declaration_state.confirmed(self.graph)
        for file, proposals in self.cross.items():
            draft = self.drafts[file]
            draft.preamble.extend(text for text in proposals.values() if text not in draft.preamble)
        for key, state in self.graph["declarationStates"].items():
            file = state["file"]
            if (not self.expand_pending and state["owner"] and (key, file) in self.signatures and key in self.requests.units
                    and key not in self.drafts[file].dependencies):
                signature = self.nodes[graph.function(key)].get("signature")
                if candidate := cold_start.member_candidate(self.requests.units[key], signature):
                    self.drafts[file].bodies[key] = candidate
                    if self.offline:
                        missing.pop(key, None)
        if self.offline and missing:
            for key in missing:
                if (key, self.graph["declarationStates"][key]["file"]) in self.signatures:
                    missing[key] = "offline-body-unavailable"
            self.defer(missing)
        graph.save(self.work, self.graph)
        for file in self.compiler.tus:
            self.skeleton(file)
        # A later TU may disprove a prototype referenced by a previously
        # measured sibling. Rebuild its reduced interface before generating
        # any definitions. Each iteration removes at least one active key.
        while stale := [f for f in sorted(self.ready) if self.activated[f] & self.held]:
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
        self.inline_layout_trials = {}
        for key in sorted(self.compiler.names.keys() - self.held):
            if missing := self.layout_gaps(key, self.current):
                # An already emitted same-CU method can be the actual
                # implementation of an inline use. Its measured body, with
                # receiver extent and field assertions, is required before
                # scheduling its consumer. This never supplies by-value
                # evidence or promotes a conjectured base to a known type.
                providers = set()
                if not self.layout_gaps(key, self.current, emitted=providers) and providers:
                    self.inline_layout_trials[key] = providers
                    self.log("inline-layout-trial", functions=[key], requiredObjects=sorted(providers),
                             unresolvedLayouts=sorted(missing))
                    continue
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

    def extend_file(self, file, candidates):
        """Open new declarations only if the same TU still proves its old objects."""
        ordered = set(self.compiler.ordered[file])
        retained = ordered.intersection(self.compiler.selected(self.current)) - self.held
        active = retained | candidates
        previous = self.current.interfaces.get(file, "")
        feedback = None
        # A measured member declaration may already be sufficient. In that
        # case skip the interface request but still measure newly active ABIs.
        local = bool(self.current.indices.get(file))
        fallback = set()
        if local:
            try:
                declarations.check_interface(self.current.indices[file], self.graph, active,
                                             language=self.compiler.tus[file]["language"])
            except declarations.MissingDeclarations as exc:
                fallback = candidates - set(exc.missing)
                local = False
            except ValueError:
                local = False
        for attempt in range(3):
            if not candidates or self.requests.stopped:
                break
            keys = sorted(retained | candidates)
            try:
                with self.action("extend-interface", file, keys, feedback):
                    if not local:
                        previous = self.requests.interface(self.current, file, active=keys,
                                                           previous=previous, feedback=feedback,
                                                           retained=sorted(retained))
                    trial = self.current.edit(file, interface=previous)
                    self.check_extension(trial, file, ordered - set(keys), "repair-interface")
                    self.commit(trial, file, (), "extend-interface")
                    self.activated[file] = set(keys)
                    self.ready.add(file)
                    self.log("extension-accepted", file=file, functions=sorted(candidates),
                             retained=sorted(retained), inputVersion=self.version())
                    return candidates
            except ValueError as exc:
                feedback = _diagnostic(exc, keys)
                self.log("extension-rejected", file=file, diagnostic=feedback, functions=keys)
                if attempt and fallback and not local:
                    previous = self.current.interfaces[file]
                    candidates = fallback
                    local = True
                elif attempt and isinstance(exc, declarations.MissingDeclarations):
                    candidates = candidates - set(exc.missing)
                    local = True
                else:
                    local = False
        return set()

    def expand(self):
        """Continue a cold job with the configured provider, at most once."""
        if not self.expand_pending:
            return False
        # Keep the original evidence-only snapshot for this same job. A
        # later target link can expose dependencies absent from the .o
        # comparison, notably entries reached through a generated vtable.
        if _proven(self.current):
            subset = self.partial_keys(self.current)
            if subset:
                self.before_expansion = (self.current, subset, dict(self.graph["pendingFunctions"]))
        self.expand_pending = self.offline = False
        self.signatures = declaration_state.confirmed(self.graph)
        absent = self.absent(self.current) - self.requests.compiler_helpers.keys()
        self.log("model-expansion", functions=sorted(absent), retained=sorted(_proven(self.current)))
        resumed = set()
        for file, ordered in self.compiler.ordered.items():
            keys = absent.intersection(ordered) - self.startups.get(file, set())
            emitted = {"type:{cu:x}:{die:x}".format(**r)
                       for r in self.compiler.manifest.get(file, {}).get("types", ()) if not r["system"]}
            keys = {k for k in keys if self.nodes[graph.function(k)].get("memberOf") not in emitted
                    or (k, file) in self.signatures}
            if not keys:
                continue
            try:
                active = self.extend_file(file, keys)
            except (model_budget.Stop, model_agent.ModelUnavailable) as exc:
                self.stop_requests(exc)
                break
            # Commit the newly active set before the next file or inline
            # request takes its version. Never present an in-memory graph
            # with pending nodes removed against an older on-disk graph.
            self.compiler.inputs.check(self.current.included)
            for k in active:
                self.graph["pendingFunctions"].pop(graph.function(k), None)
                if k in self.attempted:
                    self.drafts[file].bodies.pop(k, None)
                    self.isolated.add(k)
            resumed.update(active)
            if active:
                graph.save(self.work, self.graph)
        self.compiler.pending.difference_update(resumed)
        self.attempted.difference_update(resumed)
        self.held.difference_update(resumed)
        if resumed:
            self.signatures = declaration_state.confirmed(self.graph)
            self.resolve_providers()
            graph.save(self.work, self.graph)
        return bool(resumed)

    def layout_gaps(self, key, snapshot, *, emitted=None):
        visible = {"type:{cu:x}:{die:x}".format(**r) for f in self.ready
                   for r in self.compiler.manifest.get(f, {}).get("types", ())}
        opaque = {"type:{cu:x}:{die:x}".format(**r) for f in self.ready
                  for r in self.compiler.manifest.get(f, {}).get("types", ()) if r.get("opaqueSlot")}
        # A successful probe of an outer size cannot substitute for a
        # missing by-value provider. Follow only confirmed hard dependencies.
        needs = defaultdict(set)
        for edge in self.graph["edges"]:
            if edge["hard"] and not edge["satisfied"]:
                needs[edge["to"]].add(edge["from"])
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
            if node["kind"] == "InlineNode" and node["role"] == "method":
                # A zero-adjustment forwarding method uses the declaration
                # and the primary base relation, not the base member layout.
                # Require the actual indexed definition and a transfer proof
                # for every instance in this consumer. The owner stays
                # incomplete for all field accesses and by-value uses.
                file = self.nodes[target]["tu"]
                owner = self.nodes[target].get("memberOf")
                proposal = self.drafts[file].dependencies.get(key)
                if (proposal and owner and identifier in proposal.receiver_uses
                        and needs[identifier] == {owner} and self.nodes[owner]["layout"] == "unknown"):
                    # Only this inlined method's actual pointer reads are
                    # covered. The owner remains unavailable to every other
                    # edge, including by-value and construction dependencies.
                    from synthesis import elf_receiver
                    refs = [e for e in self.graph["edges"] if e["to"] == target and e["from"] == identifier]
                    instances = {e["evidenceRef"].get("instance") for e in refs}
                    fact = self.compiler.receiver_constraints.get(key)
                    if (instances == proposal.receiver_uses[identifier] and None not in instances
                            and all(e["kind"] == "inline" and e["confidence"] == "confirmed" for e in refs)
                            and declarations.inline_present(snapshot.indices[file], node)
                            and elf_receiver.measured(fact, proposal, snapshot, file, key)):
                        self.log("receiver-access-trial", functions=[key], provider=identifier,
                                 observations=fact, reads=sorted(proposal.receiver_reads), owner=owner)
                        continue
                if proposal and owner and identifier in proposal.forwarded_receivers and needs[identifier] == {owner}:
                    instances = {e["evidenceRef"].get("instance") for e in self.graph["edges"]
                                 if e["to"] == target and e["from"] == identifier and e["kind"] == "inline"}
                    record = self.nodes[owner]
                    path = tuple(record["qualified"].split("::"))
                    layout = proposal.layouts.get(path, {})
                    if (instances == proposal.forwarded_receivers[identifier] and None not in instances
                            and record["layout"] == "dwarf-exact" and layout.get("checks")
                            and layout.get("parent") in proposal.layouts
                            and declarations.inline_present(snapshot.indices[file], node)):
                        continue
            if emitted is not None and identifier in self.requests.emitted:
                provider = self.requests.emitted[identifier]
                file = self.nodes[target]["tu"]
                fn = self.nodes[graph.function(provider)]
                proposal = self.drafts[file].dependencies.get(provider)
                owner = fn.get("memberOf")
                if (provider != key and fn.get("tu") == file and proposal and owner
                        and provider in self.compiler.method_abis and node["role"] == "method"
                        and needs[identifier] == {owner} and self.nodes[owner]["layout"] == "dwarf-exact"):
                    path = tuple(self.nodes[owner]["qualified"].split("::"))
                    if proposal.layouts.get(path, {}).get("checks"):
                        emitted.add(provider)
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
        if self.offline or root in self.deviations:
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
        """Prefer independently parsable definitions. The target still has to accept their ABI."""
        draft = self.drafts[file]
        language = self.compiler.tus[file]["language"]
        bodies = {}
        for key in keys:
            if key not in draft.bodies:
                continue
            try:
                text = self.requests.check(draft.bodies[key], language=language)
                bodies[key] = source_batches.definition(text, self.compiler.names[key], language, set())
            except ValueError:
                if self.offline:
                    raise
        if bodies:
            self.log("evidence-definitions", file=file, functions=sorted(bodies), inputVersion=self.version())
        remaining = [k for k in keys if k not in bodies]
        if remaining:
            if self.offline or set(remaining) - self.requests.units.keys():
                raise ValueError("missing original function evidence")
            bodies.update(self.requests.bodies(self.current, file, remaining, anchors))
        return bodies

    def require_emission(self, trial, keys, *, no_body=False):
        """Give the originating definition one compiler counterexample, never invent an ABI entry."""
        if self.offline:
            return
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
            if self.offline:
                if reason in ("declaration-conflict", "missing-import", "unresolved-identifier"):
                    self.defer({k: reason for k in keys}, diagnostic)
                else:
                    self.obstacle(keys, "definition-compile", diagnostic=diagnostic)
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

    def measure_prefix(self, file, keys):
        """Measure a draft prefix in the real TU, never select or publish that snapshot."""
        if len(keys) != 1 or not (prefix := self.requests.prefixes.get(keys[0])):
            return False
        key, = keys
        candidate = dict(file=file, events=prefix.events, consumed=prefix.consumed,
                         through=hex(prefix.through), remaining=prefix.reason, source=prefix.source,
                         tables=sorted(prefix.tables), inlines=sorted(prefix.inlines), ranges=prefix.ranges,
                         status="partial")
        try:
            with self.action("initializer-prefix", file, keys):
                defaults = {}
                preamble = self.requests.startup_preamble(self.current, file, keys, defaults=defaults)
                candidate["typeDeclarations"] = [vars(r) for r in defaults.values()]
                self.requests.check(preamble, declarations=True, language=self.compiler.tus[file]["language"])
                trial = self.current.edit(file, interface=preamble)
                trial.type_defaults[file] = defaults
                self.compiler.pending.remove(key)
                try:
                    self.compiler.build(trial, file, changed=keys, action="initializer-prefix")
                finally:
                    self.compiler.pending.add(key)
                row = trial.checks.get(key, {})
                if lost := _proven(self.current) - _proven(trial):
                    candidate["changedObjects"] = {k: trial.checks.get(k) for k in sorted(lost)}
                    candidate["rejectedObject"] = row
                    raise ValueError("initializer prefix changes a proved object")
                if not row.get("objectComparisonSha256"):
                    raise ValueError("prefix did not emit a unique initializer")
                candidate["object"] = row
        except ValueError as exc:
            candidate["diagnostic"] = _diagnostic(exc, keys)
            del self.requests.prefixes[key]
        path = self.work / "initializer-candidates.json"
        previous = read_json(path) if path.is_file() else {}
        write_json(path, {**previous, key: candidate})
        self.log("initializer-prefix", function=key, **{k: v for k, v in candidate.items() if k != "source"})
        return "object" in candidate and prefix.consumed == prefix.events

    def startup_object(self, file, starts, keys, header):
        """Every variant goes through both an interface and a fresh definition build."""
        skeleton = self.current.edit(file, interface=header)
        defaults = {}
        preamble = self.requests.startup_preamble(self.current, file, keys, defaults=defaults)
        skeleton.type_defaults[file] = defaults
        ordinary = set(self.compiler.ordered[file]) - starts
        for k in ordinary:
            skeleton.definitions.pop(k, None)
        # Previously indexed inline bodies can belong to
        # consumers still waiting for a layout or a body.
        # Recheck their declarations with this extension.
        declared = self.activated.get(file, set()) | starts
        self.compiler.build(skeleton, file, skeleton=True, action="initializers",
                            withheld=set(self.compiler.ordered[file]) - declared,
                            declaration_keys=self.cross.get(file, ()))
        gaps = set().union(*(self.layout_gaps(k, skeleton) for k in keys))
        gaps.update(self.inline_gaps(file, starts, skeleton, self.current))
        if gaps:
            raise cluster.Rejected({
                "primary": {"reason": "unresolved-startup-provider",
                            "message": "Missing target layout, header or inline definition"},
                "affected": keys, "providers": sorted(gaps),
            })
        trial = self.current.edit(file, interface=header)
        trial.type_defaults[file] = defaults
        early = self.compiler.early_definitions.get(file, set()) & trial.definitions.keys() - starts
        if (early and not trial.inline_headers.get(file) and len(keys) == 1
                and (prefix := self.requests.prefixes.get(keys[0])) and prefix.source
                and header.startswith(preamble)):
            # The split is the boundary owned by the initializer renderer,
            # after its defaulted member declarations. Do not discover it
            # by looking for a particular C++ token in the generated TU.
            cut = len(preamble.encode()) - len(prefix.source.encode())
            trial.early_definitions[file] = (cut, early)
        self.compiler.pending.difference_update(starts)
        try:
            self.compiler.build(trial, file, changed=keys, action="initializers")
            if any(self.inline_gaps(file, starts, trial, trial)):
                raise ValueError("initializer lost a required inline definition")
            if any(trial.checks.get(k, {}).get("reason") == "not-uniquely-emitted"
                   or k not in trial.checks for k in keys):
                raise ValueError("missing target initializer entry")
            if lost := _proven(self.current) - _proven(trial):
                raise cluster.Rejected(dict(
                    primary=dict(reason="initializer-conflict",
                                 message="initializer changes a proved object"),
                    affected=sorted(lost), changedObjects={k: trial.checks.get(k) for k in sorted(lost)},
                    initializerObjects={k: trial.checks.get(k) for k in keys}))
        finally:
            self.compiler.pending.update(starts)
        return trial, skeleton

    def order_selections(self, file, starts, keys, trial, skeleton):
        from synthesis import branch_order

        def score(snapshot):
            rows = [snapshot.checks[k] for k in keys]
            return (len(_proven(snapshot) & starts),
                    sum(r.get("matchedBytes") or 0 for r in rows),
                    -sum(abs(r.get("byteLengthDelta") or 0) for r in rows))

        if starts <= _proven(trial):
            return trial, skeleton
        tu = self.compiler.tus[file]
        for symbol, interface in branch_order.proposals(trial, tu, keys, self.graph):
            try:
                variant, declarations = self.startup_object(file, starts, keys, interface)
            except ValueError as exc:
                self.log("branch-order-rejected", symbol=symbol, diagnostic=_diagnostic(exc, keys))
                continue
            better = not (_proven(trial) - _proven(variant)) and score(variant) > score(trial)
            self.log("branch-order", symbol=symbol, previous=score(trial), candidate=score(variant),
                     selected=better, functions=keys)
            if better:
                trial, skeleton = variant, declarations
            if starts <= _proven(trial):
                break
        return trial, skeleton

    def finish_initializers(self):
        """Recompile a complete TU before publishing any deferred startup.

        Keep the old snapshot and the withheld keys intact on rejection or
        cutoff. Neither a successful compiler exit nor a model's proposed
        initializer is enough to prove that an ELF entry was emitted.
        """
        for file, starts in self.startups.items():
            if file not in self.ready:
                continue
            keys = sorted(starts)
            complete = self.measure_prefix(file, keys)
            model = not self.offline and not self.requests.stopped
            if not complete and not model:
                continue
            feedback, previous = None, ""
            for attempt in range((2 if model else 0) + int(complete)):
                try:
                    with self.action("initializers", file, keys, feedback):
                        if not complete or attempt:
                            previous = self.requests.interface(self.current, file, active=starts, startup=True,
                                                               previous=previous, feedback=feedback)
                        header = self.requests.startup_preamble(self.current, file, keys) + "\n" + previous
                        trial, skeleton = self.startup_object(file, starts, keys, header)
                        trial, skeleton = self.order_selections(file, starts, keys, trial, skeleton)
                        header = trial.interfaces[file]
                        unresolved = self.absent(self.current) - set().union(*self.startups.values())
                        # An inlined implementation with no independently
                        # emitted provider will be removed from a partial
                        # package. Do not commit a startup that depends on
                        # it and would invalidate unrelated delivered TUs.
                        unowned = {provider for key in keys if key in self.requests.prefixes
                                   for provider in self.requests.prefixes[key].inlines
                                   if self.requests.emitted.get(provider) not in _proven(trial)}
                        if unresolved and (unowned or not starts <= _proven(trial)):
                            # An emitted compiler startup is not a standalone
                            # body that isolation can turn into a declaration.
                            # Retain this actual measurement as a proposal.
                            # A complete library can continue to linked repair.
                            self.log("startup-withheld", file=file, functions=keys, unresolved=sorted(unresolved),
                                     unownedInline=sorted(unowned),
                                     objects={k: trial.checks.get(k) for k in keys})
                            path = self.work / "initializer-candidates.json"
                            candidates = read_json(path) if path.is_file() else {}
                            for key in keys:
                                candidates.setdefault(key, dict(file=file, status="partial")).update(
                                    extendedSource=header, extendedObject=trial.checks.get(key),
                                    unownedInline=sorted(unowned))
                            write_json(path, candidates)
                            break
                        trial.declaration_probes.update(skeleton.declaration_probes)
                        self.compiler.pending.difference_update(starts)
                        self.held.difference_update(starts)
                        self.commit(trial, file, keys, "initializers")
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

    def section_subset(self, snapshot, subset):
        """Keep complete section ownership when removing unproved bodies.

        A local COMDAT and the contiguous section it contributes to have
        different identities before linking. If a boundary lost its
        relocation identity, propose withdrawing only unproved local
        owners. The normal dependency closure, fresh compilation, link and
        isolated verifier still apply to this smaller source selection.
        """
        affected, remove = set(), set()
        for file, draft in self.drafts.items():
            keys = subset.intersection(draft.dependencies)
            if (snapshot.inline_headers.get(file)
                    or any(snapshot.definitions.get(k) != draft.bodies.get(k) for k in keys)):
                continue
            sections = {}
            for k in keys:
                failures = snapshot.checks[k].get("relocationFailures", ())
                if any((item.get("original") or [None])[0] == "got-boundary" for item in failures):
                    for item in draft.dependencies[k].storage:
                        if isinstance(item, tuple) and item[0] == "section":
                            sections[item[-1]] = k
            for k in keys:
                if snapshot.checks[k]["status"] != "REPAIR":
                    continue
                shared = draft.dependencies[k].local_storage.keys() & sections.keys()
                if shared:
                    remove.add(k)
                    affected.update(sections[s] for s in shared)
        if not remove:
            return subset
        proposal = self.partial_keys(snapshot, exclude=remove)
        if not (affected | (_proven(snapshot) & subset)) <= proposal:
            return subset
        self.log("section-ownership", functions=sorted(affected), withheld=sorted(subset - proposal))
        return proposal

    def publish_subset(self, snapshot, subset, out):
        partial = snapshot.edit(None)
        partial.definitions = {k: v for k, v in partial.definitions.items() if k in subset}
        for file, ordered in self.compiler.ordered.items():
            keys = set(ordered) & subset
            draft = self.drafts[file]
            if (not keys or not keys <= draft.dependencies.keys() or snapshot.inline_headers.get(file)
                    or any(snapshot.definitions.get(k) != draft.bodies.get(k) for k in keys)):
                continue
            # Rebuild only from the declarations owned by retained original
            # functions. Do not carry unclaimed dynamic storage, vtables
            # or incomplete class views from a withdrawn proposal. The
            # resulting source is compiled and judged independently again.
            inline = {}
            for key in sorted(keys):
                for provider, body in draft.dependencies[key].inlines.items():
                    if inline.setdefault(provider, body) != body:
                        raise ValueError("conflicting partial inline providers")
            required = {e["from"] for e in self.graph["edges"] if e["hard"]
                        and e["kind"] in ("inline", "cleanup") and e["to"] in {graph.function(k) for k in keys}
                        and self.nodes[e["from"]].get("origin") == "project" and e["from"] not in self.requests.emitted}
            if not required <= inline.keys():
                continue
            preamble, _ = draft.render(self.compiler.tus[file], keys, ())
            partial.interfaces[file] = "\n\n".join([preamble, *(inline[i] for i in sorted(inline))])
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
        subset = self.section_subset(snapshot, subset)
        if not subset.intersection(_proven(snapshot)) or subset.intersection(starts):
            return
        folder = self.work / "ordinary-proposal"
        folder.mkdir(exist_ok=True)
        plan = self.publish_subset(snapshot, subset, folder)
        self.log("ordinary-proposal", functions=sorted(subset), deferred=sorted(starts))
        return dict(files=[t["source"] for t in plan], missing=sorted(self.compiler.names.keys() - subset),
                    pending=self.graph["pendingFunctions"], reason="完整候选未能隔离交付")

    def run(self, out):
        self.log("configuration", configuration=self.compiler.config, flags=self.compiler.flags,
                 toolchain=self.compiler.profile["name"], ordered=self.compiler.ordered,
                 target=self.compiler.inputs.target)
        from scheduler import populate
        ordinary = None
        try:
            populate(self)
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
            if key not in missing:
                state["implementation"] = "generated"
        graph.save(self.work, self.graph)
        self.log("generation-complete", functions=sorted(selected), missing=missing,
                 repairQueue=sorted(self.repair_queue), inputVersion=self.version())
        payload = dict(agent="graph", functions=sorted(selected), missing=missing,
                       modelCall=None if self.offline else self.requests.summary())
        if missing:
            if unresolved := set(missing) - self.held:
                self.obstacle(unresolved, "unsatisfied-dependencies")
            reason = self.reasons[0] if self.reasons else "unsatisfied-dependencies"
            # Only try a partial build when an independent component has an
            # actual measurement. No unverified placeholders or candidate.zip.
            # Declarations suffice when compiling a caller. A partial link
            # still cannot depend on a withheld definition, even via PLT.
            subset = self.partial_keys(self.current)
            restore = None
            if self.before_expansion:
                earlier, original, pending = self.before_expansion
                if subset <= original and not (_proven(self.current) & subset) - _proven(earlier):
                    self.current, subset = earlier, original
                    self.graph["pendingFunctions"] = pending
                    graph.save(self.work, self.graph)
                    self.log("expansion-withdrawn", functions=sorted(subset), reason="no-new-independent-component")
                elif self.current.files != earlier.files:
                    location = self.work / "before-expansion"
                    location.mkdir(exist_ok=True)
                    original_plan = self.publish_subset(earlier, original, location)
                    restore = dict(files=[tu["source"] for tu in original_plan],
                                   missing=sorted(self.compiler.names.keys() - original),
                                   reason="expansion-link-failure", pending=pending,
                                   stopped=self.requests.stopped)
            subset = self.section_subset(self.current, subset)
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
                        partialGraph=dict(files=files, missing=withheld, reason=reason, beforeExpansion=restore,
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
