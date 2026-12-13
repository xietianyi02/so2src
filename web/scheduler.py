"""Single-library serial graph scheduling. Only selected snapshots cross LangGraph stages."""
from contextlib import contextmanager
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import dependency_graph
import function_repair as functions
import layout_align
import model_agent
import project_layout
import run_metrics
import source_batches
from stage_runtime import read_json, write_json
from synthesis import co_repair, graph_generation, precheck, shared_causes, subtree_repair, trial_build, versions
from synthesis.action_ledger import Ledger, writes
from synthesis.graph_requests import RepairRequests
from verifier import consumers


def source(runner, state):
    work = runner.folder(state)
    if not state.get("turn"):
        out = runner.attempt(state, 1)
        out.mkdir(exist_ok=True)
        return graph_generation.generate(runner, state, work, out, read_json(work / "index.json"),
                                         read_json(work / "evidence.json"))
    if state.get("diagnosis", {}).get("action") == "resolve-imports":
        # No model or source rewrite. Retry only with the newly resolved dependencies.
        prior = runner.attempt(state)
        files = project_layout.draft(prior)
        turn = state["turn"] + 1
        info = read_json(work / "index.json")
        ledger = Ledger(work, turn, state["profile"], read_json(prior / "toolchain.json"),
                        versions.target_inputs(work, state["profile"]))
        with ledger.action("resolve-imports", info["dependencies"], state["diagnosis"], files) as action:
            if not action:
                return dict(status="partial", halt=True, reason="相同依赖已试验"), {}
            directory = runner.attempt(state, turn)
            project_layout.materialize(directory, files, info["translationUnits"])
            write_json(directory / "units.json", read_json(prior / "units.json"))
            action.finish("selected")
        return dict(turn=turn, diagnosis={}, status="running"), dict(agent="graph", linked=state["linked"])
    return repair(runner, state)


def populate(generation):
    """The next request can only see the proof index refreshed by the last completed action."""
    c = generation.compiler
    generation.ledger_actions = Ledger(generation.work, 1, c.profile, c.flags, c.inputs.target)
    generation.prepare()
    while keys := generation.refresh():
        if generation.attempted.intersection(keys):
            raise ValueError("graph did not advance")
        generation.attempted.update(keys)
        generation.generate(keys)


@contextmanager
def generating(generation, kind, file, keys, evidence):
    baseline = generation.current
    ledger = generation.ledger_actions
    check = dict(translationUnits=[file], recheck="all-emitted", relink=False)
    deps = dict(target=generation.compiler.inputs.target, included=baseline.included)
    # Reconstruct a resumed generation from checked checkpoints. The request
    # layer owns checkpoint reuse. Recompilation is mandatory on restoration.
    with ledger.action(kind, sorted(keys), dict(file=file, evidence=evidence), baseline.files,
                       dependencies=deps, verification=check, model=not generation.offline, repeat=True) as action:
        yield action
        if generation.current is not baseline:
            action.finish("committed", writeSet=writes(baseline.files, generation.current.files),
                          inputVersion=generation.version())
        else:
            action.finish("observed")


def _rows(report):
    return {r["key"]: r for r in report["units"][:report["functionSummary"]["total"]]}


def matched(report):
    return report["exact"] and report["abiEqual"] and report["dataChecks"]["compatible"] and all(
        r["encodingEqual"] for r in report["units"])


class Repair:
    def __init__(self, runner, state):
        self.runner, self.state = runner, state
        self.work, self.prior = runner.folder(state), runner.attempt(state)
        self.turn = state["turn"] + 1
        self.original = self.work / "original.so"
        self.info = read_json(self.work / "index.json")
        self.units, self.project = self.info["units"], self.info["translationUnits"]
        self.profile = state["profile"]
        self.built = read_json(self.prior / "toolchain.json")
        self.config = trial_build.configuration(self.built)
        self.linked = read_json(self.prior / "linked.json")
        self.raw = project_layout.draft(self.prior)
        self.previous = read_json(self.prior / "verify.json")
        self.rows = _rows(self.previous)
        self.frozen = {k for k, r in self.rows.items() if r.get("object_exact") is True}
        self.evidence = {u.get("key", u["name"]): u for u in read_json(self.work / "evidence.json")}
        self.history = {k: list(v) for k, v in state.get("rejectedAttempts", {}).items()}
        self.rounds = dict(state.get("functionRounds", {}))
        self.offline = os.environ.get("SO2SRC_SOURCE_MODE") == "evidence"
        self.mapping = functions.source_map(self.prior, self.units, self.info["language"])
        self.requests = RepairRequests(self.work, self.prior, state["turn"], self.profile, self.units,
                                       self.mapping, self.raw, self.frozen)
        self.graph, self.receipt = self.requests.graph, self.requests.receipt
        self.deps = {k: self.receipt[k] for k in ("dependencies", "target", "auxiliary", "project")}
        self.ledger = Ledger(self.work, self.turn, self.profile, self.config, self.deps)
        self.trials = trial_build.Trials(self)
        self.calls, self.measured = {}, {}
        self.attempted_roots, self.blocked_interfaces = set(), set()
        self.issues = []
        self.search, self.lines, self.tree = functions.search_window(
            runner, state, self.info, self.prior, self.raw, self.mapping, self.rows, self.history, self.measure,
            self.acceptable, graph_requests=self.requests, input_version=self.requests.version)
        try:
            self.facts = consumers.scan(self.prior, self.raw, self.built, self.units, self.project)
        except (ValueError, OSError, consumers.LibClangABIError) as exc:
            self.facts = {}
            run_metrics.schedule(self.work, "incomplete-consumer-index", reason=str(exc)[:512])

    def measure(self, source, options, *args, **kwargs):
        report, error = self.trials.measure(source, options, *args, **kwargs)
        if report:
            self.measured[project_layout.fingerprint(source)] = report
        return report, error

    def acceptable(self, report, names):
        if not report:
            return False
        measured = _rows(report)
        return (measured.keys() == self.rows.keys() and not trial_build.lost(measured, self.frozen)
                and all(functions.improves(functions.quality(self.rows[k]), functions.quality(measured[k]))
                        for k in names))

    def queue(self):
        waiting = {dependency_graph.function(k) for k in self.state["diagnosis"].get("names", ())
                   if k not in self.frozen and k in self.rows}
        frontier = dependency_graph.condense(self.graph["entities"], self.graph["edges"],
                                              satisfied=self.graph["entities"].keys() - waiting)
        groups = {s["id"]: s for s in frontier["sccs"]}
        sequence = [[self.graph["entities"][n]["key"] for n in groups[g]["members"]]
                    for g in frontier["topologicalOrder"]]
        run_metrics.schedule(self.work, "repair-ready", turn=self.turn, clusters=sequence,
                             inputVersion=self.requests.version, frozen=sorted(self.frozen))
        return sequence

    def commit(self, source, report, names, hypothesis, action, **extra):
        """One directory rename publishes a selected candidate to the build stage, never to delivery."""
        self.requests.confirm()
        trial = report["trial"]
        if trial["snapshotSha256"] != project_layout.fingerprint(source):
            raise ValueError("obsolete trial report")
        scope, options = trial["scope"], trial["settings"]
        record = dict(calls=self.calls, previousTurn=self.state["turn"], acceptedHypotheses={k: hypothesis for k in names},
                      rejectedAttempts=self.history, functionRounds=self.rounds, layoutTrials=[],
                      previousVersion=self.requests.version, snapshotSha256=trial["snapshotSha256"],
                      candidateSha256=report["candidateSha256"], verificationScope=scope,
                      configurationSha256=run_metrics.identity(options), **extra)
        out = self.runner.attempt(self.state, self.turn)
        with TemporaryDirectory(dir=self.work, prefix="select-") as tmp:
            folder = Path(tmp) / "snapshot"
            folder.mkdir()
            project_layout.materialize(folder, source, self.project)
            write_json(folder / "units.json", self.receipt["selected"])
            write_json(folder / "repair-build.json", options)
            write_json(folder / "repair.json", record)
            self.requests.confirm()
            if out.exists():
                if (not (out / "repair.json").is_file() or read_json(out / "repair.json") != record
                        or project_layout.draft(out) != source):
                    raise ValueError("inconsistent recovery snapshot")
            else:
                folder.replace(out)
        self.requests.anchors.invalidate("committed-graph-repair")
        action.finish("committed", writeSet=writes(self.raw, source), verificationScope=scope,
                      snapshotSha256=trial["snapshotSha256"], candidateSha256=report["candidateSha256"],
                      proposedConfigurationSha256=run_metrics.identity(options))
        run_metrics.schedule(self.work, "repair-selected", turn=self.turn, priorVersion=self.requests.version,
                             accepted=record["acceptedHypotheses"], frozen=sorted(self.frozen),
                             files=project_layout.versions(source), configuration=run_metrics.identity(options),
                             actionKey=action.key, **extra)
        changes = dict(turn=self.turn, diagnosis={}, status="running", rejectedAttempts=self.history,
                       functionRounds=self.rounds, reason="图调度已选中经重链对账的候选")
        return changes, dict(record, diff=project_layout.diff(self.raw, source, self.turn), agent="graph",
                             functions=list(names))

    def layout(self, upstream):
        if upstream:
            candidates = layout_align.trials(self.raw, self.config, self.original, self.prior / "candidate.so",
                          self.built, self.project, before_body_repair=True,
                          units=self.units if run_metrics.enabled() else ())
        else:
            candidates = ((label, source, cfg) for label, source, _, cfg in functions.layout_variants(
                self.raw, self.mapping, self.config, self.units, self.original, self.prior / "candidate.so", self.built,
                anchor_only=self.state["diagnosis"].get("anchorOnly", False)))
        for label, source, config in candidates:
            if config == self.config and source == self.raw:
                continue
            if "-ffunction-sections" in config["flags"] and "-ffunction-sections" not in self.config["flags"]:
                continue
            evidence = dict(hypothesis=label, bindings=self.previous.get("bindingDifferences", {}),
                            comparison=run_metrics.identity(self.previous["units"]))
            key = dict(comparison=evidence["comparison"], files=project_layout.versions(source), configuration=config)
            with self.ledger.action("repair-compiler" if upstream else "repair-layout", sorted(self.raw),
                                    evidence, self.raw, trial=source, config=config, diff=key,
                                    verification=self.trials.scope(source, config)) as action:
                if not action:
                    continue
                report, error = self.trials.measure(source, config, action=action)
                if report:
                    score = functions.rank(report, matched(report))
                    action.details.update(before=self.previous["score"], after=score)
                    if self.acceptable(report, []) and score > self.previous["score"]:
                        return self.commit(source, report, [], label, action)
                action.finish("rejected", error or "no-library-improvement")

    def local(self, name):
        if name in self.blocked_interfaces:
            run_metrics.record(self.work, "localDecision", turn=self.turn, function=name,
                               reason="unresolved-shared-interface")
            return
        if result := subtree_repair.attempt(self, name):
            return result
        if self.rounds.get(name, 0) >= functions.FUNCTION_ROUNDS:
            return
        evidence = dict(key=name, comparison=run_metrics.identity(self.rows[name]),
                        quality=functions.quality(self.rows[name]), precheck=self.issues)
        with self.ledger.action("repair-function", [name], evidence, self.raw, model=not self.offline,
                                verification=dict(translationUnits=[self.graph["entities"]["func:" + name]["tu"]],
                                                  recheck="all-original-functions", relink=True)) as action:
            if not action:
                return
            if name not in self.mapping["functions"] or name not in self.evidence:
                compiler = source_batches.compiler_init(self.rows[name]["name"])
                reason = "generated-initializer" if compiler else "unlocated"
                run_metrics.record(self.work, "localDecision", turn=self.turn, function=name, reason=reason)
                action.finish("blocked", reason)
                return
            self.rounds[name] = self.rounds.get(name, 0) + 1
            try:
                best, failures, call = self.search(name)
            except model_agent.ModelUnavailable as exc:
                action.finish("blocked", str(exc)[:500])
                return
            self.history.setdefault(name, []).extend(failures)
            self.calls[name] = call
            if not best:
                action.finish("rejected", failures[-1] if failures else call.get("decision", {}).get("reason",
                                                                                                 "no-improvement"))
                return
            body, label, _ = best
            source, _ = functions.splice(self.raw, self.mapping, {name: body})
            report = self.measured[project_layout.fingerprint(source)]
            if not self.acceptable(report, [name]):
                action.finish("rejected", "incomplete-revalidation")
                return
            result = self.commit(source, report, [name], label, action)
            if call.get("provider") == "local":
                for step in call["decision"]["steps"]:
                    run_metrics.record(self.work, "localAccepted", turn=self.turn, function=name, **step)
            return result

    def preflight(self):
        key = dict(snapshotSha256=self.mapping["sha256"], buildConfigSha256=run_metrics.identity([self.config, self.deps]),
                   toolchainSha256=run_metrics.identity(self.profile))
        with self.ledger.action("isolation-precheck", self.receipt["selected"], key, self.raw,
                                verification=dict(translationUnits=sorted(self.receipt["objects"]),
                                                  relink=True, temporary=True)) as action:
            if not action:
                return []
            self.requests.confirm()
            findings = precheck.diagnose(self)
            self.requests.confirm()
            old = {run_metrics.identity(issue) for o in self.graph["observations"] if o["kind"] == "precheck"
                   and o["snapshotSha256"] == key["snapshotSha256"] for issue in o["findings"]}
            fresh = [issue for issue in findings if run_metrics.identity(issue) not in old]
            dependency_graph.observe(self.graph, "precheck", evidence=dict(artifact="schedule.jsonl", actionKey=action.key),
                                     turn=self.turn, **key, findings=findings, conflicts=fresh)
            dependency_graph.save(self.work, self.graph)
            run_metrics.schedule(self.work, "precheck", **key, findings=findings, newEvidence=len(fresh))
            action.finish("observed", findings=len(findings), newEvidence=len(fresh))
            return fresh

    def run(self):
        queue = self.queue()
        if queue and (result := self.layout(True)):
            return result
        if queue and (result := co_repair.attempt(self, shared_causes.discover(self))):
            return result
        for group in queue:
            for key in group:
                if result := self.local(key):
                    return result
        if not queue and (result := self.layout(False)):
            return result
        if self.state.get("best", self.state["turn"]) not in (0, self.state["turn"]):
            selected = self.state["best"]
            return Repair(self.runner, dict(self.state, turn=selected)).stalled(next_turn=self.turn)
        return self.stalled()

    def stalled(self, next_turn=None):
        if next_turn:
            self.turn = self.ledger.turn = next_turn
        self.issues = self.preflight()
        if result := co_repair.attempt(self, self.issues):
            return result
        wake = {key for issue in self.issues for key in (*issue["consumers"], *issue.get("affectedProviders", ()))
                if key in self.rows} - self.frozen
        if wake:
            self.requests.precheck = self.issues
            self.search, self.lines, self.tree = functions.search_window(
                self.runner, self.state, self.info, self.prior, self.raw, self.mapping, self.rows, self.history,
                self.measure, self.acceptable, graph_requests=self.requests,
                input_version=run_metrics.identity([self.requests.version, self.issues]))
            run_metrics.schedule(self.work, "evidence-ready", turn=self.turn, functions=sorted(wake))
            for key in sorted(wake):
                if self.rounds.get(key, 0) < functions.FUNCTION_ROUNDS and (result := self.local(key)):
                    return result
        self.requests.anchors.invalidate("repair-queue-stalled")
        return dict(status="partial", halt=True, reason="没有新的可验证修复，保留最佳候选",
                    rejectedAttempts=self.history, functionRounds=self.rounds), dict(calls=self.calls)


def repair(runner, state):
    if state["turn"] >= runner.limit:
        return dict(status="partial", halt=True, reason="串行图调度轮次预算已用尽"), {}
    return Repair(runner, state).run()


def rebuild_selected(runner, state, info, out, settings, linked):
    """A selection is provisional until rebuilt with the same recorded inputs."""
    record = read_json(out / "repair.json")
    prior = runner.attempt(state, record["previousTurn"])
    work = out.parent
    files = project_layout.draft(out)
    receipt = versions.compiled(work, prior)
    if (record["snapshotSha256"] != project_layout.fingerprint(files)
            or record["previousVersion"] != run_metrics.identity(receipt)
            or record["configurationSha256"] != run_metrics.identity(settings)
            or sorted(read_json(out / "units.json")) != receipt["selected"]
            or linked != read_json(prior / "linked.json")):
        raise ValueError("stale selected graph inputs")
    ledger = Ledger(work, state["turn"], state["profile"], settings, receipt["dependencies"])
    scope = record["verificationScope"]
    with ledger.action("rebuild-selected", receipt["selected"], dict(previous=record["previousVersion"]),
                       files, verification=scope, repeat=True) as action:
        logs = trial_build.rebuild(runner, state, work, prior, out, info, files, settings, linked, receipt, scope,
                                   phase="repair")
        if not logs[-1]["code"] and versions.version(out / "candidate.so") != record["candidateSha256"]:
            logs.append(dict(command="graph-reproduction", code=1, stderr="候选摘要与选中试验不一致", stdout=""))
        if logs[-1]["code"]:
            action.finish("rejected", logs[-1]["stderr"][-900:])
        else:
            action.finish("rebuilt", candidateSha256=record["candidateSha256"])
        return logs


def compiler_action(work, folder, state, stage, profile, flags, info, execute):
    """Measure each serial option probe, including narrowed TUs and failed links."""
    source = project_layout.draft(folder)
    plan = info["translationUnits"]
    deps = dict(target=versions.target_inputs(work, profile),
                headers={tu["source"]: versions.include_closure(folder, tu, profile) for tu in plan}
                if stage == "link" else {})
    config = dict(flags=flags, ldflags=profile.get("ldflags", []), layout=profile.get("layout", {}))
    ledger = Ledger(work, state["turn"], profile, config, deps, restore=False)
    scope = dict(translationUnits=[t["source"] for t in plan], relink=stage != "object", recheck=stage)
    with ledger.action("probe-" + stage, scope["translationUnits"], dict(flags=flags, stage=stage), source,
                       verification=scope, repeat=True) as action:
        result = execute(folder, flags, stage)
        if result[-1]["code"]:
            action.finish("rejected", result[-1]["stderr"][-800:])
        else:
            actual = {t["source"]: versions.dependencies(folder, t, profile) for t in plan}
            action.finish("measured", dependencyClosureSha256=run_metrics.identity(actual))
        return result
