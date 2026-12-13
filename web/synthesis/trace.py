"""Graph execution trace. No acceptance decision is inferred from a schedule entry."""

import dependency_graph
from rebuild import digest
import run_metrics
from stage_runtime import read_json
from synthesis import completeness, versions


def begin(work, *, resumed, offline, historical=False):
    path = work / "schedule.jsonl"
    path.touch(exist_ok=True)
    run_metrics.schedule(work, "resume" if resumed else "start", graphVersion=dependency_graph.VERSION,
                         origin="draft-replay" if historical else "original-elf",
                         mode="evidence" if offline else "provider")


def observe(work, event, turn, artifact, **details):
    if not (work / "dependency-graph.json").is_file():
        return
    graph = dependency_graph.read(work)
    evidence = dict(source="candidate", artifact=str(artifact.relative_to(work)), sha256=digest(artifact))
    dependency_graph.observe(graph, event, turn=turn, evidence=evidence, **details)
    dependency_graph.save(work, graph)


def _interface_commit(work, out, turn, report, mapping, exact):
    """Publish a selected transaction once, only on matching post-rebuild proofs."""
    path = out / "repair.json"
    if not path.is_file():
        return
    record = read_json(path)
    event = record.get("interfaceSelection")
    if not event:
        return
    decision = record["interfaceDecision"]
    key = event["actionKey"]
    frozen = set(record["verificationScope"]["frozen"])
    if (report["candidateSha"] != record["candidateSha256"]
            or mapping["sha256"] != event["afterSha256"] or not decision["accepted"]
            or sorted(frozen - set(exact)) != decision["lost"] or decision["lost"] != event["functions"]
            or sorted(set(exact) - frozen) != decision["gained"]):
        run_metrics.schedule(work, "rollback", turn=turn, actionKey=key, reason="interface-replay-mismatch")
        return
    graph = dependency_graph.read(work)
    if not any(o["kind"] == "interface-commit" and o["evidenceRef"].get("actionKey") == key
               for o in graph["observations"]):
        proof = out / "verify.json"
        dependency_graph.observe(graph, "interface-commit", turn=turn,
            evidence=dict(artifact=str(proof.relative_to(work)), sha256=digest(proof), actionKey=key),
            decision=decision, root=event["root"], removed=decision["lost"], ready=decision["lost"],
            beforeSha256=event["beforeSha256"], afterSha256=event["afterSha256"])
        dependency_graph.save(work, graph)
    if event["functions"] and not any(r.get("kind") == "interfaceUnfrozen" and r.get("actionKey") == key
                                      for r in run_metrics._rows(work / "activity.jsonl")):
        run_metrics.record(work, "interfaceUnfrozen", turn=turn, **event)


def stage(work, name, turn, changes, payload):
    """Record real stage results, including failures before the first definition."""
    if not (work / "schedule.jsonl").is_file():
        return
    status = changes.get("status")
    run_metrics.schedule(work, "stage", stage=name, turn=turn, status=status,
                         reason=changes.get("reason", "")[:400])
    if (status == "blocked" or status == "partial" and changes.get("halt")
            or "error" in payload or name == "compile" and not changes.get("built")):
        run_metrics.milestone(work, "firstBlocker", turn=turn, stage=name,
                              reason=changes.get("reason", "unknown")[:400])
    out = work / f"attempt-{turn}"
    if name == "input" and payload.get("sha256"):
        run_metrics.schedule(work, "input", originalSha256=payload["sha256"])
    if name == "evidence" and payload.get("dependencyGraph"):
        run_metrics.schedule(work, "facts", **payload["dependencyGraph"])
    if name == "compile" and changes.get("built"):
        units = read_json(out / "units.json")
        info = read_json(work / "index.json")
        objections = completeness.check(work, out, units, info)
        compiled = versions.compiled(work, out)
        version = run_metrics.identity(compiled)
        observe(work, "linked", turn, out / "toolchain.json", inputVersion=version, **compiled)
        run_metrics.schedule(work, "linked", turn=turn, inputVersion=version, complete=not objections, incompleteReasons=objections, **compiled)
        if not objections:
            run_metrics.milestone(work, "firstFullTU", turn=turn)
            run_metrics.milestone(work, "firstNonPlaceholderLink", turn=turn)
    if name == "verify" and "units" in payload:
        exact = sorted(r["key"] for r in payload["units"] if r.get("object_exact") and "key" in r)
        mapping = read_json(out / "source-map.json")
        observe(work, "verified", turn, out / "verify.json", sourceRanges=mapping["functions"],
                frozen=exact, sourceSha256=mapping["sha256"], best=changes.get("best"))
        run_metrics.schedule(work, "freeze", turn=turn, functions=exact, best=changes.get("best"),
                             nextAction=changes.get("diagnosis", {}).get("action"))
        _interface_commit(work, out, turn, payload, mapping, exact)
        if exact:
            run_metrics.milestone(work, "firstObjectProven", turn=turn, functions=exact)
    if name == "publish":
        run_metrics.schedule(work, "selected", turn=payload.get("selectedAttempt"), status=status,
                             boundaries=payload.get("boundaries"), candidate=payload.get("candidate"))
        boundary = work / "delivery/boundaries.json"
        if boundary.is_file():
            ledger = read_json(boundary)
            observe(work, "delivery", payload.get("selectedAttempt"), boundary, exact=ledger.get("exact"),
                    total=ledger.get("total"), demoted=[r["key"] for r in ledger.get("demotions", ())])
            for item in ledger.get("demotions", ()):
                run_metrics.schedule(work, "demotion", **item)
            run_metrics.schedule(work, "delivery", exact=ledger.get("exact"), total=ledger.get("total"),
                                 candidateObjects=ledger.get("candidateObjects"), error=ledger.get("error"),
                                 rounds=len(ledger.get("isolationRounds", ())))
