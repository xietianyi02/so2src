"""Compare layout-only, implementation-only and combined trials against one sealed build."""
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.common.exceptions import ELFError

import dependency_graph
from forensics import emission_units
import function_repair as functions
import layout_align
import model_agent
from permuter import emission, placement
import project_layout
import run_metrics
import source_batches
from synthesis import cluster_edits, comparison
from synthesis.action_ledger import writes


def shared_bindings(job, queue):
    """Prioritize a binding only if different unresolved consumers actually disagree on it."""
    if (not job.placement_proofs or job.config["layout"] or job.previous["abiEqual"]
            or not (differences := job.previous.get("bindingDifferences"))):
        return {}
    uses = defaultdict(set)
    for group in queue:
        for key in group:
            for rel in (job.rows[key].get("object") or {}).get("relocations", ()):
                if rel.get("equal") is False and rel.get("symbol") in differences:
                    uses[rel["symbol"]].add(key)
    return {symbol: sorted(keys) for symbol, keys in uses.items() if len(keys) > 1}


def settings(job):
    seen = {run_metrics.identity(job.config)}
    for axis, config in layout_align.continuous_options(job.original, job.prior / "candidate.so", job.built,
                                                       job.config, job.project, source=job.raw):
        digest = run_metrics.identity(config)
        if digest in seen or not layout_align.preserves_contiguous(job.config, config, job.project):
            continue
        seen.add(digest)
        yield axis, config


def _rebind(job, source, options):
    if not job.previous.get("bindingDifferences"):
        return options
    candidate = job.prior / "candidate.so"
    old, new = (layout_align.evidence(p)["bindings"] for p in (job.original, candidate))
    known = {run_metrics.identity(c) for c in (job.config, *(v for _, v in options))}
    result = list(options)
    with TemporaryDirectory(dir=job.work, prefix="binding-") as tmp:
        folder = Path(tmp)
        project_layout.materialize(folder, source, job.project)
        layout_align.materialize(folder, job.config["layout"])
        for axis, config in layout_align.import_options(source, folder, job.project, old, new, job.built, job.config):
            if run_metrics.identity(config) not in known:
                result.append((axis, config))
    return result


def _measure(job, proposal, arm, axis, source, config):
    """Each arm starts from the prior attempt. No arm inherits another arm's object verdict."""
    trigger = dict(proposal=proposal, axis=axis, arm=arm, base=job.requests.version,
                   trialSource=project_layout.fingerprint(source), configuration=run_metrics.identity(config))
    if axis == "independent":
        trigger["witnesses"] = job.placement_proofs
    scope = job.trials.scope(source, config)
    result = dict(arm=arm, axis=axis, base=job.requests.version, snapshotSha256=trigger["trialSource"],
                  configurationSha256=trigger["configuration"], scope=scope)
    with job.ledger.action("joint-" + arm, proposal["targets"], trigger, job.raw, trial=source, config=config,
                           verification=scope) as action:
        if not action:
            return dict(result, error="duplicate"), None
        result["actionKey"] = action.key
        if source != job.raw and job.blocked_interfaces.intersection(scope["consumers"]):
            action.finish("blocked", "unresolved-shared-interface")
            return dict(result, error="unresolved-shared-interface"), None

        def inspect(folder, report):
            if axis == "independent":
                emission_units.confirm_placement(folder, job.placement_proofs, details=result.setdefault("placement", {}))
                result["confirmedObjects"] = sorted(job.placement_proofs)
            mapping = functions.source_map(folder, job.units, job.info["language"])
            result["orders"] = comparison.orders(job.work, folder, job.project, mapping, config,
                                                  report["units"][:len(job.units)])
            result["differenceGroups"] = comparison.groups(job.original, folder / "candidate.so", job.units, report)
            if "unavailable" in result["differenceGroups"]:
                raise ValueError("incomplete-joint-diagnostics")
            if (arm == "layout-only" and not scope["translationUnits"] and
                    any(job.receipt["objects"][t["source"]] != result["orders"]["emission"][t["object"]]["sha256"]
                        for t in job.project)):
                raise ValueError("unverified-layout-only-object")

        report, error = job.trials.measure(source, config, action=action, inspect=inspect)
        if not report:
            action.finish("rejected", error)
            return dict(result, error=error), None
        passed = job.library_match(report)
        score = functions.rank(report, passed)
        current = {r["key"]: r for r in report["units"][:len(job.units)]}
        improved = [key for key in proposal["targets"] if key in current and functions.improves(
            functions.quality(job.rows[key]), functions.quality(current[key]))]
        # Compare the complete proposal. Never require a layout delta or a
        # single edited definition to improve its own separate experiment.
        recovered_contract = not job.previous["abiEqual"] and report["abiEqual"]
        gained = sorted(k for k, r in current.items() if r.get("object_exact") and k not in job.frozen)
        admissible = (job.acceptable(report, []) and score > job.previous["score"]
                      and (passed or improved or arm == "layout-only" or recovered_contract))
        result.update(rank=score, matched=passed, acceptable=bool(admissible), improved=improved, gained=gained,
                      candidateSha256=report["candidateSha256"], instructions=report["instructions"],
                      measuredConfigurationSha256=run_metrics.identity(report["trial"]["settings"]),
                      originalInstructions=report["originalInstructions"],
                      objects=sum(bool(r.get("object_exact")) for r in current.values()),
                      abiEqual=report["abiEqual"], dataCompatible=report["dataChecks"]["compatible"])
        action.finish("measured" if admissible else "rejected", None if admissible else "no-library-improvement",
                      comparison=result)
        return result, report if admissible else None


def _select(job, plan, proposal_key, arms):
    proposal = dict(targets=plan["targets"], kind=plan["kind"], actionKey=proposal_key)
    if plan.get("sharedFirst"):
        proposal["sharedFirst"] = True
    comparisons, best, seen = [], None, set()
    for arm, axis, source, config in arms:
        if axis == "independent" and best and best[0]["matched"]:
            break
        key = (project_layout.fingerprint(source), run_metrics.identity(config))
        if key in seen or (job.raw == source and job.config == config):
            continue
        seen.add(key)
        result, report = _measure(job, proposal, arm, axis, source, config)
        comparisons.append(result)
        # Once we have a strictly improving, contract-preserving arm, a
        # provisional alternative with wrong exports cannot supersede it.
        if report and (not best or (result["abiEqual"], result["rank"]) > (best[0]["abiEqual"], best[0]["rank"])):
            best = result, report, source
    # A solitary gain while the ABI is still wrong cannot preempt compiler
    # or interface repair. Keep the measured alternative if those stall.
    defer = best and plan.get("sharedFirst") and not best[0]["abiEqual"] and len(best[0]["gained"]) < 2
    selected = best[0]["actionKey"] if best and not defer else None
    evidence = dict(proposal=proposal, base=job.requests.version, before=job.previous["score"],
                    arms=comparisons, selected=selected, selection="strict-rank-gain/compatible-abi/rank")
    if defer:
        evidence["deferred"] = best[0]["actionKey"]
        job.deferred_placement = best, evidence
    job.requests.confirm()
    run_metrics.schedule(job.work, "joint-comparison", turn=job.turn, **evidence)
    dependency_graph.observe(job.graph, "joint-comparison", turn=job.turn,
                             evidence=dict(artifact="schedule.jsonl", actionKey=proposal_key),
                             arms=[dict(arm=r["arm"], axis=r["axis"], key=r.get("actionKey"),
                                        rank=r.get("rank"), matched=r.get("matched"), error=r.get("error"))
                                   for r in comparisons], selected=selected, inputVersion=job.requests.version)
    dependency_graph.save(job.work, job.graph)
    if selected:
        return commit_comparison(job, best, evidence)


def commit_comparison(job, best, evidence):
    result, report, source = best
    proposal = evidence["proposal"]
    decision = dict(proposal=proposal, arm=result["arm"], axis=result["axis"], selected=result["actionKey"],
                    trials=[r.get("actionKey") for r in evidence["arms"]])
    with job.ledger.action("select-joint", proposal["targets"], decision, job.raw, trial=source,
                           verification=result["scope"]) as action:
        if action:
            if source != job.raw and job.blocked_interfaces.intersection(result["scope"]["consumers"]):
                action.finish("blocked", "unresolved-shared-interface")
                return
            return job.commit(source, report, result["improved"], "联合对账 " + result["arm"], action,
                              jointComparison=decision)


def _placement(job, *, layout_only):
    if not job.placement_proofs:
        return
    old, new = (layout_align.evidence(p) for p in (job.original, job.prior / "candidate.so"))
    proposal = placement.proposal(job.original, job.prior, job.built, job.units, job.project, job.raw, job.config,
                                  old, new, layout_only=layout_only)
    if proposal or not layout_only:
        return proposal
    # A custom linker script is not always available. Symbol order and
    # assembler-resolved local calls remain testable without inventing one.
    if any(p["orderInversion"] for p in job.placement_proofs.values()):
        if config := layout_align.symbol_order(job.config, job.built, job.project, old):
            return job.raw, config
    if any(p["resolvedLocalCalls"] for p in job.placement_proofs.values()):
        return job.raw, dict(job.config, flags=[*job.config["flags"], "-ffunction-sections"])


def _paired(job, control, implementation, combined):
    """Pair each implementation with the continuous control *before* any independent trial."""
    layouts = dict(layout_align.placement_options(job.config, control, job.project, job.placement_proofs))
    variants = dict(layout_align.placement_options(job.config, combined, job.project, job.placement_proofs))
    for axis, config in layouts.items():
        yield "layout-only", axis, job.raw, config
        if implementation != job.raw and axis != "independent":
            yield "implementation-only", None, implementation, job.config
        yield "combined", axis, implementation, variants[axis]


def place(job, queue, *, shared=None):
    """Do not commit helper extraction, alias folding or a link script in isolation first."""
    control = _placement(job, layout_only=True)
    if not control:
        return
    source, combined = _placement(job, layout_only=False) or control
    targets = sorted(k for group in queue for k in group) or sorted(job.rows)
    plan = dict(kind="input-placement", targets=targets, sharedFirst=bool(shared), sharedConsumers=shared or {},
                witnesses=job.placement_proofs, bindings=job.previous.get("bindingDifferences", {}),
                comparison=run_metrics.identity(job.previous["units"]))
    with job.ledger.action("plan-placement", targets, plan, job.raw, trial=source, config=combined,
                           verification=dict(relink=False, recheck="emission-and-binding-evidence")) as action:
        if not action:
            return
        action.finish("proposed")
    arms = [("layout-only", axis, job.raw, cfg) for axis, cfg in settings(job)]
    arms.extend(_paired(job, control[1], source, combined))
    return _select(job, plan, action.key, arms)


def compare(job, plan, proposal_key, implementation, options, *, definitions_only=False):
    if not definitions_only and plan["kind"] != "lifetime-emission":
        options = _rebind(job, implementation, options)
    arms = [("layout-only", axis, job.raw, cfg) for axis, cfg in options]
    arms.append(("implementation-only", None, implementation, job.config))
    arms.extend(("combined", axis, implementation, cfg) for axis, cfg in options)
    if not definitions_only and plan["kind"] != "lifetime-emission" and (control := _placement(job, layout_only=True)):
        arms.extend(_paired(job, control[1], implementation, control[1]))
    return _select(job, plan, proposal_key, arms)


def lifetimes(job):
    if job.previous["abiEqual"] or not any(t["language"] == "c++" for t in job.project):
        return
    old, new = (layout_align.evidence(p) for p in (job.original, job.prior / "candidate.so"))
    proposal = emission.weak_lifetimes(job.prior, job.project, job.raw, job.built, old, new, job.config)
    if not proposal:
        return
    source, config, evidence = proposal
    targets = sorted(k for k, r in job.rows.items() if any(r["name"] == v["base"] for v in evidence))
    if not targets or set(targets) & job.blocked_interfaces:
        return
    plan = dict(kind="lifetime-emission", targets=targets, witnesses=evidence)
    with job.ledger.action("cluster-emission", targets, plan, job.raw, trial=source,
                           verification=dict(relink=False, recheck="weak-declaration-and-transfer")) as action:
        if not action:
            return
        action.finish("proposed")
    options = [("compiler-lifetime-aliases", config)] if config != job.config else []
    return compare(job, plan, action.key, source, options)


def deterministic(job, queue, *, definitions_only=False):
    """Retain the implementation-only control even when an isolated trial would not improve."""
    waiting = {k for group in queue for k in group}
    for category, reason, source in layout_align.implementation_trials(
            job.raw, job.original, job.prior / "candidate.so", job.built, job.project):
        files = {r["file"] for r in writes(job.raw, source)}
        candidates = {k for k in waiting if job.graph["entities"]["func:" + k]["tu"] in files}
        symbols = source_batches.special_members({job.rows[k]["name"] for k in candidates})
        targets = sorted(k for k in candidates if (source_batches.compiler_init(job.rows[k]["name"])
                         if category == "initializer" else job.rows[k]["name"] in symbols))
        if not targets or job.blocked_interfaces.intersection(targets):
            continue
        plan = dict(kind=category, targets=targets, comparison=run_metrics.identity([job.rows[k] for k in targets]),
                    trialSource=project_layout.fingerprint(source))
        with job.ledger.action("cluster-implementation", targets, dict(plan, hypothesis=reason), job.raw,
                               trial=source, diff=plan,
                               verification=dict(relink=False, recheck="compiler-evidence")) as action:
            if not action:
                continue
            action.finish("proposed")
        options = [] if definitions_only else list(settings(job))
        if result := compare(job, plan, action.key, source, options, definitions_only=definitions_only):
            return result


def attempt(job, queue):
    options = None
    # A cluster with no layout evidence can still repair a shared implementation.
    # No synthetic option is inserted just to create three nominal arms.
    for plan in cluster_edits.discover(job, queue):
        keys = plan["targets"]
        if any(job.rounds.get(k, 0) >= functions.FUNCTION_ROUNDS for k in keys):
            continue
        evidence = dict(plan, comparison=run_metrics.identity([job.rows[k] for k in keys]), precheck=job.issues)
        with job.ledger.action("repair-cluster", keys, evidence, job.raw, model=not job.offline,
                               verification=dict(relink=False, recheck="bound-implementations")) as action:
            if not action:
                continue
            if job.offline:
                action.finish("blocked", "no-provider-in-evidence-mode")
                continue
            if options is None:
                options = list(settings(job))
            for k in keys:
                job.rounds[k] = job.rounds.get(k, 0) + 1
            try:
                reply, call = job.requests.cluster(plan, job.rows, job.evidence, [a for a, _ in options])
                job.calls.setdefault("cluster", []).append(call)
                source = cluster_edits.replace(job, plan, reply)
            except (ValueError, model_agent.ModelUnavailable, ELFError) as exc:
                job.requests.confirm()
                action.finish("rejected", str(exc)[:512])
                continue
            action.finish("proposed", writeSet=writes(job.raw, source))
        if result := compare(job, plan, action.key, source, options):
            return result
