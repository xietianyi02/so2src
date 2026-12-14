"""Versioned graph requests, using the ordinary provider, Atlas and validation path."""
from functools import partial
from pathlib import PurePosixPath

import model_agent
import model_context
import project_layout
import run_metrics
import source_batches
from source_safety import safe_source
from stage_runtime import read_json
from synthesis import cold_start, declarations


class Requests:
    def __init__(self, compiler, units):
        self.compiler = compiler
        self.work, self.graph = compiler.work, compiler.graph
        self.emitted = cold_start.emitted_inlines(self.graph)
        self.virtual_entries = list(cold_start.virtual_entries(self.graph))
        self.compiler_helpers = {}
        self.prefixes = {}
        self.startup_versions = {}
        self.units = {u.get("key", u["name"]): u for u in units}
        self.calls = []
        self.stopped = None
        self.policy = project_layout.source_policy(compiler.plan)
        self.reserved = {p for unit in compiler.manifest.values() for p in unit.get("sharedInlines", {}).values()}

    def check(self, source, *, language, declarations=False):
        text = safe_source(source, language=language, declarations=declarations, **self.policy)
        if self.reserved:
            # Only Snapshot.bind_inline may introduce the dependency. In
            # particular the skeleton cannot pre-include a future body.
            names = {PurePosixPath(p).name for p in self.reserved}
            for node in source_batches.descendants(source_batches.parse(text, language), "preproc_include"):
                name = node.child_by_field_name("path").text.decode()[1:-1]
                if PurePosixPath(name).name in names:
                    raise ValueError("premature inline implementation include")
        return text

    def _context(self, snapshot, file, keys, previous, feedback, *, anchors=()):
        tu = self.compiler.tus[file]
        units = [self.units[k] for k in keys if k in self.units]
        omit = {t["header"] for t in self.compiler.plan} | self.reserved
        # Generated storage definitions have a precise initialization
        # position. They are never part of the TU's declaration preamble.
        definitions = {path for n in self.graph["entities"].values() if n.get("role") == "initializer"
                       for path in n.get("definitionHeaders", ())}
        headers = project_layout.headers(self.compiler.plan)
        dependencies = "".join(text.decode() for path, text in headers.items()
                               if path not in omit and path not in definitions)
        dependencies += "".join(snapshot.shared[path].decode() for path in snapshot.inline_headers.get(file, ()))
        translation = dict(file=file, typeDeclarations=tu["headerText"] + dependencies,
                           otherFunctions=[dict(name=v["name"], signature=v["code"].partition("{")[0][:300])
                                           for k, v in self.units.items() if k not in self.compiler.ordered[file]
                                           and not v.get("local")])
        profile = dict(self.compiler.profile, language=tu["language"], cflags=self.compiler.flags,
                       translationUnit=translation)
        context, lookup, _ = self.compiler.runner.generation_context(self.work, units, previous, feedback, profile)
        if context.get("staticDefinitionHeaders"):
            context["initializerTables"] = {
                item["header"]: headers["include/" + item["header"]].decode()
                for item in context["staticDefinitionHeaders"]
            }
        context.update(model_context.graph_slice(self.graph, keys, input_version=snapshot.version(self.compiler.config),
                                                 anchors=anchors))
        generated = [self.compiler.names[k] for k, callers in self.compiler_helpers.items()
                     if set(keys).intersection(callers)]
        if generated:
            context["compilerGeneratedCalls"] = sorted(generated)
        tables = [table for group, table in self.virtual_entries if group.intersection(keys)]
        if tables:
            context["virtualEmission"] = tables
        return context, lookup

    def _ask(self, snapshot, request, lookup, validate):
        version = request["inputVersion"]
        revision = request["graphRevision"]
        def confirm():
            try:
                self.compiler.inputs.check(snapshot.included)
                if snapshot.version(self.compiler.config) != version or self.graph["revision"] != revision:
                    raise ValueError("stale request version")
            except (OSError, ValueError) as exc:
                run_metrics.schedule(self.work, "stale-response", inputVersion=version, revision=revision,
                                     reason=str(exc)[:400])
                raise ValueError("stale request version") from exc

        def generate(context, read):
            if self.stopped:
                raise ValueError(self.stopped)
            confirm()
            result = model_agent.generate(context, read, log_path=self.work / "model-calls.jsonl")
            confirm()  # Reject before the answer can become a checkpoint.
            return result

        confirm()
        answer = source_batches.request_batch(request, validate, generate=generate, lookup=lookup,
                        calls=self.calls, checkpoint_dir=self.work / "source-checkpoints")
        confirm()
        if self.calls[-1].get("checkpointHit"):
            run_metrics.schedule(self.work, "checkpoint-hit", phase=request["phase"], inputVersion=version)
        return answer

    def interface(self, snapshot, file, *, previous="", feedback=None, active=None, startup=False,
                  retained=()):
        keys = [k for k in self.compiler.ordered[file] if active is None or k in active]
        language = self.compiler.tus[file]["language"]
        context, lookup = self._context(snapshot, file, keys, previous, feedback or "")
        units = [self.units[k] for k in keys if k in self.units]
        initializers = [u for u in units if source_batches.compiler_init(u["name"])]
        ordinary = [u for u in units if not source_batches.compiler_init(u["name"])]
        inline = declarations.inline_owners(self.graph, keys)
        reserved = self.compiler.manifest.get(file, {}).get("sharedInlines", {})
        context["sharedInlineDefinitions"] = [{k: n[k] for k in ("id", "qualified", "role", "linkage")}
                                             for n in inline if (startup or n["role"] not in ("constructor", "destructor"))
                                             and n["id"] not in reserved and n["id"] not in self.emitted]
        ordinary_inlines = [n["linkage"] for n in inline if n["id"] in self.emitted]
        if ordinary_inlines:
            context["outOfLineProviders"] = ordinary_inlines
        if reserved:
            context["sharedInlineDeclarations"] = [{k: n[k] for k in ("id", "qualified", "role", "linkage")}
                                                   for n in inline if n["id"] in reserved]
        if initializers:
            context["globalInitializers"] = initializers
        if startup:
            context["lockedInterface"] = self.startup_preamble(snapshot, file, keys)
            self.startup_context(context, keys, initializers)
        elif not initializers and any(source_batches.compiler_init(self.compiler.names[k])
                                      for k in self.compiler.ordered[file]):
            context["deferInitializers"] = True
        if retained:
            context["retainedDefinitions"] = {k: snapshot.definitions.get(k) for k in retained}
            context["measuredPreamble"] = snapshot.interfaces[file]
        if language == "c++":
            context["recordEvidence"] = cold_start.record_evidence(
                self.graph, keys, self.compiler.manifest.get(file, {}))

        def validate(answer):
            header = self.check(answer, declarations=True, language=language)
            if not initializers and not context["sharedInlineDefinitions"]:
                source_batches.shared_declarations(header, language, [u["name"] for u in ordinary])
            return header

        context.update(phase="interface", action="initializers" if startup else "repair-interface" if feedback else "interface",
                       functions=source_batches.catalog_for([ordinary]))
        return self._ask(snapshot, context, lookup, validate)

    def startup_preamble(self, snapshot, file, keys, *, defaults=None):
        headers = self.compiler.manifest.get(file, {}).get("startupHeaders", {})
        includes = sorted({name for key in keys for name in headers.get(key, ())})
        if len(keys) == 1 and (prefix := self.prefixes.get(keys[0])):
            header = snapshot.interfaces[file]
            header = self.startup_versions.get(keys[0], {}).get(header, header)
            header = header.strip() + "\n"
            if not header.startswith(project_layout.include(self.compiler.tus[file]).decode()):
                header = project_layout.include(self.compiler.tus[file]).decode() + header
            for request in prefix.defaults.values():
                if defaults is not None:
                    defaults[len(header.encode())] = request
                header += request.source + "\n"
            return header + prefix.source
        return snapshot.interfaces.get(file, "").rstrip() + "".join(f"\n#include <{name}>" for name in includes)

    def startup_context(self, context, keys, initializers):
        """Keep the full routines in Atlas and give the next generator just the outstanding work."""
        if len(keys) != 1 or not (prefix := self.prefixes.get(keys[0])):
            return
        original = read_json(self.work / "init-evidence.json")["initializers"]
        by_name = {fn["name"]: fn for fn in original.values()}
        if fn := by_name.get(self.compiler.names[keys[0]]):
            remaining_stores = {(ev.get("write") or {}).get("symbol") for ev in fn["events"]
                                if ev["pc"] > prefix.through}
            context["remainingObjects"] = {s: obj for s, obj in fn.get("objectStores", {}).items()
                                           if s in remaining_stores}
        context["lockedInitialization"] = dict(events=prefix.consumed, through=hex(prefix.through),
                                               outstanding=prefix.events-prefix.consumed,
                                               stopReason=prefix.reason, tables=sorted(prefix.tables),
                                               ranges=prefix.ranges, inlineProviders=sorted(prefix.inlines))
        context["sharedInlineDefinitions"] = [node for node in context["sharedInlineDefinitions"]
                                              if node["id"] not in prefix.inlines]
        def remaining(pc):
            return pc > prefix.through and not any(lo <= pc < hi for lo, hi in prefix.ranges)
        headers = self.compiler.manifest.get(self.graph["entities"]["func:"+keys[0]]["tu"], {})
        context["remainingSystemHeaders"] = sorted(set(headers.get("startupHeaders", {}).get(keys[0], ()))
                                                   - prefix.headers)
        context["staticDefinitionHeaders"] = [row for row in context.get("staticDefinitionHeaders", ())
                                              if row["header"] not in prefix.tables]
        for name in prefix.tables:
            context.get("initializerTables", {}).pop(name, None)
        for unit in initializers:
            functions = context.get("initializationLedger", {}).get("functions", {})
            if unit["address"] in functions:
                functions[unit["address"]] = [r for r in functions[unit["address"]] if remaining(r[0])]
            lines = []
            for line in unit.get("asm", "").splitlines():
                first, *_ = line.split(maxsplit=1) or [""]
                try:
                    pc = int(first, 16)
                except ValueError:
                    continue
                if remaining(pc):
                    lines.append(line)
            context["remainingAssembly"] = "\n".join(lines)[:18000]

    def inline_body_evidence(self, context, inline):
        """Focus the definition on the provider's own machine regions.

        An inline has no independent ELF entry. Show instructions inside
        each concrete instance, without attributing other parts of the
        caller to the shared implementation.
        """
        providers = [v for v in context["inlineConstraints"] if v["id"] == inline["id"]]
        context["inlineConstraints"] = providers
        spans = {}
        for provider in providers:
            for instance in provider["instances"]:
                spans.setdefault(instance["caller"], []).extend(instance["ranges"])
        lines = []
        for key in sorted(spans, key=lambda k: self.graph["entities"]["func:" + k]["size"]):
            evidence = self.units.get(key, {})
            body = []
            for line in evidence.get("asm", "").splitlines():
                try:
                    pc = int(line.split(maxsplit=1)[0], 16)
                except (IndexError, ValueError):
                    continue
                if any(a <= pc < b for a, b in spans[key]):
                    body.append(line)
            if body:
                lines.extend([key, *body])
        def covered(call):
            try:
                pc = int(call["pc"], 16) if isinstance(call.get("pc"), str) else call["pc"]
                return any(a <= pc < b for a, b in spans.get(call["caller"], ()))
            except (KeyError, TypeError, ValueError):
                return False
        context["callSites"] = [r for r in context["callSites"] if covered(r)]
        return "\n".join(lines)

    def bodies(self, snapshot, file, keys, anchors, *, inline=None, feedback=None, previous=""):
        language = self.compiler.tus[file]["language"]
        context, lookup = self._context(snapshot, file, keys, previous, feedback or "", anchors=anchors)
        for key in ("globalInitializers", "initializationLedger", "staticDefinitionHeaders", "initializerTables"):
            context.pop(key, None)
        if inline:
            rows = [dict(name=inline["linkage"] or inline["qualified"], qualified=inline["qualified"],
                         inlineId=inline["id"], role=inline["role"],
                         asm=self.inline_body_evidence(context, inline), code="")]
        else:
            rows = [self.units[key] for key in keys]
        symbols = {u["name"] for u in rows}
        required = symbols | {r["symbol"] for r in context["callSites"]}
        raw = snapshot.files[file]
        interface = declarations.slice_interface(snapshot.indices[file], raw, snapshot.ends[file], required, language)
        full = snapshot.interfaces[file]
        if interface != full:
            context["fullInterface"] = full
        shared = {tuple(source_batches.tokens(n)) for n in source_batches.parse(full, language).named_children}
        implicit = source_batches.special_members(symbols) if language == "c++" and not inline else set()
        if feedback and feedback["primary"]["reason"] == "definition-emission":
            implicit.clear()
        batch = rows if inline else [u for group in source_batches.partition(rows) for u in group]
        context.update(phase="definitions", action="shared-inline" if inline else "definitions",
                       interface=interface, compilerEmittable=sorted(implicit), functions=batch)
        if feedback:
            context["correction"] = "Replace only the rejected definition. Keep all declarations and sibling bodies locked."
        validate = partial(source_batches.accept_bodies, names=symbols, implicit=implicit, language=language,
                           shared=shared, check_source=self.check)
        bodies = self._ask(snapshot, context, lookup, validate)
        if inline:
            return bodies[rows[0]["name"]]
        return {k: bodies[self.units[k]["name"]] for k in keys}

    def summary(self):
        hits = sum(bool(c.get("checkpointHit")) for c in self.calls)
        return dict(modelCalls=len(self.calls) - hits, checkpointHits=hits, accepted=True,
                    model=self.calls[0]["model"] if self.calls else None,
                    requests=[r for c in self.calls if not c.get("checkpointHit") for r in c.get("requests", ())])


class RepairRequests:
    """Derive repair examples from the last complete measured build, never a historical draft."""

    def __init__(self, work, prior, turn, profile, units, mapping, source, frozen):
        import dependency_graph
        from synthesis import graph_objects, versions

        self.work, self.prior, self.turn = work, prior, turn
        self.graph = dependency_graph.read(work)
        self.inputs = versions.Inputs(work, self.graph, profile)
        self.source, self.mapping = source, mapping
        self.anchors = graph_objects.Anchors(work, self.graph)
        self.receipt = receipt = versions.compiled(work, prior)
        self.version = run_metrics.identity(receipt)
        latest = next((v for v in reversed(self.graph["observations"])
                       if v["kind"] == "linked" and v["turn"] == turn), None)
        verified = next((v for v in reversed(self.graph["observations"])
                         if v["kind"] == "verified" and v["turn"] == turn), None)
        if (not latest or latest["inputVersion"] != self.version or receipt["files"] != mapping["files"]
                or project_layout.versions(source) != receipt["files"]
                or not verified or verified["revision"] <= latest["revision"]
                or verified["sourceSha256"] != mapping["sha256"] or set(verified["frozen"]) != set(frozen)
                or verified["evidenceRef"]["sha256"] != versions.version(prior / "verify.json")):
            raise ValueError("stale compiled inputs for graph repair")
        self.inputs.tables[prior / "verify.json"] = verified["evidenceRef"]["sha256"]
        if frozen and not (work / "draft-input.json").exists():
            from function_repair import fragment

            # Re-probe all keys with full sibling resolution. A previous proof
            # or just the newly selected cluster is insufficient.
            checks, _ = graph_objects.audit(work / "original.so", prior, self.graph, units,
                                            receipt["selected"], {})
            eligible = {k: v for k, v in checks.items() if k in frozen and k in mapping["interfaces"]}
            interfaces = {}
            for key, result in eligible.items():
                file = result["file"]
                ref = mapping["interfaces"][key]
                if ref["file"] != file:
                    raise ValueError("interface and definition belong to different files")
                interfaces[file] = run_metrics.identity(dict(preamble=fragment(source, ref).decode(),
                                                      inputs=receipt["headers"][file], files=receipt["files"]))
            self.anchors.refresh(self.version, eligible, mapping["functions"], source, interfaces,
                                 receipt["configuration"], receipt["objects"])
            run_metrics.schedule(work, "repair-recheck", turn=turn, inputVersion=self.version,
                                 eligible=sorted(self.anchors.items), frozen=sorted(frozen))

    def confirm(self):
        from synthesis import versions
        try:
            self.inputs.check({})
            if run_metrics.identity(versions.compiled(self.work, self.prior)) != self.version:
                raise ValueError("obsolete repair response")
        except (ValueError, OSError) as exc:
            run_metrics.schedule(self.work, "stale-response", turn=self.turn, reason=str(exc)[:400],
                                 inputVersion=self.version)
            raise ValueError("stale repair version") from exc

    def context(self, key):
        self.confirm()
        ref = self.mapping["functions"][key]
        anchors = self.anchors.select([key], self.source, self.version)
        facts = model_context.graph_slice(self.graph, [key], input_version=self.version, anchors=anchors)
        if feedback := getattr(self, "precheck", None):
            facts["isolationFeedback"] = feedback
        return dict(facts, action="repair-functions", editableDefinition=dict(ref, key=key), file=ref["file"])

    def subtree(self, key, unit, language, window, edit, feedback):
        """A window request has no complete function, TU preamble or unrelated disassembly."""
        self.confirm()
        binding = edit["binding"]
        lo, hi = window["original"]
        anchors = self.anchors.select([key], self.source, self.version)
        request = model_context.graph_slice(self.graph, [key], input_version=self.version, anchors=anchors)
        request["callSites"] = [row for row in request["callSites"] if "pc" in row and
                                lo <= int(str(row["pc"]), 0) < hi]
        instances = {v["instance"] for v in window["inline"]}
        request["inlineConstraints"] = [
            dict(row, instances=selected) for row in request["inlineConstraints"]
            if (selected := [r for r in row["instances"] if r.get("instance") in instances])]
        calls = [v for v in unit.get("callEvidence", {}).get("calls", ()) if lo <= int(v["pc"], 16) < hi]
        source = self.source[binding["file"]][slice(*binding["byteSpan"])].decode()
        asm = "\n".join(f'{r["pc"]} {r["encoding"]} {r["instruction"]}' for r in window["assembly"]["original"])
        request.update(phase="subtree", action="repair-subtree", file=binding["file"],
                       toolchain=dict(language=language, configurationSha256=self.receipt["configuration"]),
                       editableSubtree=binding, previous=source, locks=edit["locks"],
                       functions=[dict(name=unit["name"], address=unit["address"], asm=asm)],
                       pcWindow={side: [hex(v) for v in window[side]] for side in ("original", "candidate")},
                       adjacentAnchors=window["adjacent"], candidateWindow=window["assembly"]["candidate"],
                       visibleDeclarations=edit["context"]["declarations"],
                       liveVariables=edit["context"]["variables"], callDifferences=dict(window["calls"], evidence=calls),
                       cleanupConstraints=dict(scopeTree=window["scopeTree"], original=window["originalRegions"],
                                               candidate=window["regions"]),
                       feedback=feedback)
        answer, call = model_agent.generate(request, log_path=self.work / "model-calls.jsonl")
        self.confirm()
        return answer, call

    def cluster(self, plan, rows, units, axes):
        """Return only implementation edits bound to the current physical declarations."""
        self.confirm()
        keys = plan["targets"]
        anchors = self.anchors.select(keys, self.source, self.version)
        request = model_context.graph_slice(self.graph, keys, input_version=self.version, anchors=anchors)
        edits = [dict(e, previous=self.source[e["file"]][slice(*e["byteSpan"])].decode())
                 for e in plan["definitions"]]
        tables = dict(witnesses=model_context.compact_json(plan["witnesses"]))
        functions = []
        for i, key in enumerate(keys):
            row = rows[key]
            table = "consumer-" + str(i)
            unit = units.get(key, {})
            tables[table] = model_context.compact_json(dict(comparison=row, assembly=unit.get("asm"),
                                                           calls=unit.get("callEvidence")))
            functions.append(dict(key=key, name=row["name"], address=row["address"], comparisonTable=table,
                                  differences=row.get("evidence", [])[:3],
                                  firstCallDifference=row.get("object", {}).get("alignment", {}).get("firstCallDifference")))
        if any(e["kind"] == "initializer" for e in edits):
            from stage_runtime import read_json
            import init_evidence
            from elf_verify import inspect
            path = self.prior / "candidate.so"
            for name, data in (("expected", read_json(self.work / "init-evidence.json")),
                               ("observed", init_evidence.collect(path, inspect(path)["units"]))):
                ledger = data["initializers"]
                relevant = [a for a, r in ledger.items() if r["name"] in {rows[k]["name"] for k in keys}]
                tables[name] = model_context.compact_json(init_evidence.compact(data, relevant))
        request.update(phase="cluster", action="repair-cluster", kind=plan["kind"], editableDefinitions=edits,
                       functions=functions, clusterTables=tables, layoutTrials=axes,
                       isolationFeedback=getattr(self, "precheck", []))
        reply, call = model_agent.generate(request, log_path=self.work / "model-calls.jsonl")
        self.confirm()
        return reply, call
