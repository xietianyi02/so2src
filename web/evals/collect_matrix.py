"""Read completed offline jobs and recheck exported ZIPs with repository-owned tools."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import gzip
from tempfile import TemporaryDirectory
from zipfile import ZipFile
import json
import os

from receipts import WEB, artifacts, audit, compare, digest, environment, events, identity, metrics, pick, read, save
from offline_matrix import check_inputs, paired_input, path, production


def counts(items):
    return dict(sorted(Counter(items).items()))


def portable(data, runs):
    """Normalize diagnostic paths only after checking the original artifacts and their byte digests."""
    paths = {str(WEB.parent): "$REPO", str(runs): "$RUNS", str(Path.home()): "$HOME"}
    for name in ("SO2SRC_BLINK_ROOT", "SO2SRC_SYSROOT", "SHARD_RUN", "PROVIDER_RUN"):
        if value := os.environ.get(name):
            paths[str(Path(value).resolve())] = "$" + name
    paths = sorted(paths.items(), key=lambda row: -len(row[0]))

    def redact(value):
        if isinstance(value, dict):
            return {k: redact(v) for k, v in value.items()}
        if isinstance(value, list):
            return [redact(v) for v in value]
        if isinstance(value, str):
            for old, new in paths:
                value = value.replace(old, new)
        return value

    return redact(data)


def local_activity(folder, stats):
    activity = []
    with (folder / "activity.jsonl").open() as stream:
        for number, line in enumerate(stream, 1):
            event = json.loads(line)
            if event["kind"] in ("localTrial", "localAccepted") or (
                    event["kind"] == "localDecision" and event.get("trials")):
                event.pop("time", None)
                activity.append(dict(activityLine=number, **event))
    if (sum(r["kind"] == "localTrial" for r in activity) != stats["localTrials"]
            or sum(r["kind"] == "localAccepted" for r in activity) != stats["localAccepted"]):
        raise ValueError("local activity and metrics disagree")
    return activity


def group_digest(g):
    result = {}
    for k in ("initialization", "ordinary", "runtimeAndUnassigned"):
        result[k] = pick(g[k], "functions", "objectExact", "originalInstructions", "matchedInstructions",
                         "differentInstructions")
    result["sharedCalls"] = pick(g["sharedCalls"], "targets", "sites", "differentSites")
    result["sharedCalls"]["differencesSha256"] = identity(g["sharedCalls"]["differences"])
    result["loadedData"] = g["loadedData"]
    return result


def schedule(folder, rows):
    actions = [e for e in rows if e["event"] == "action"]
    by_kind = {}
    for k in sorted({e["actionKind"] for e in actions}):
        subset = [a for a in actions if a["actionKind"] == k]
        by_kind[k] = dict(outcomes=counts(a["outcome"] for a in subset),
                          compiles=sum(a["actualCost"]["compileTrials"] for a in subset),
                          links=sum(a["actualCost"]["linkTrials"] for a in subset))
    graph = read(folder / "dependency-graph.json")
    pending = graph.get("pendingFunctions", {})
    result = dict(origin=rows[0]["origin"], version=graph["version"], factsSha256=graph["factsSha256"],
                  observations=counts(o["kind"] for o in graph["observations"]), actions=by_kind,
                  pending=counts(v["reason"] for v in pending.values()),
                  pendingKeys=sorted(pending), actionCount=len(actions))
    if pending and not (folder / "project.zip").is_file():
        result["blocked"] = pending
    if any(e["actualCost"]["modelCalls"] for e in actions):
        raise ValueError("offline schedule contains model calls")
    for e in rows:
        if e["event"] == "precheck":
            o, = [a for a in graph["observations"] if a["kind"] == "precheck" and
                  all(a[k] == e[k] for k in ("snapshotSha256", "buildConfigSha256", "toolchainSha256"))]
            if o["findings"] != e["findings"]:
                raise ValueError("graph does not contain measured preflight findings")
            conflicts = [pick(v, "type", "file", "span", "consumers", "minimum", "observedSize", "dwarfSize",
                              "dwarfOffsets", "measured", "classification", "conflict", "dwarfLayouts")
                         for v in e["findings"] if v["reason"] == "RECORD_LAYOUT_CONFLICT"]
            result.setdefault("prechecks", []).append(dict(
                **pick(e, "line", "newEvidence", "snapshotSha256", "buildConfigSha256", "toolchainSha256"),
                findings=counts(v["reason"] for v in e["findings"]), conflicts=conflicts,
                loadTraps=[v for v in e["findings"] if v["reason"] == "LOAD_TRAP_CONFLICT"],
                findingsSha256=identity(e["findings"])))
        elif e["event"] == "joint-comparison":
            controls = [pick(a, "arm", "axis", "actionKey", "candidateSha256", "objects", "instructions",
                             "abiEqual", "dataCompatible", "rank", "matched", "acceptable", "error",
                             "confirmedObjects", "measuredConfigurationSha256") for a in e["arms"]]
            result.setdefault("joint", []).append(dict(**pick(e, "line", "proposal", "before", "base", "selected", "deferred"),
                                                       arms=controls))
        elif e["event"] == "evidence-ready":
            result.setdefault("woken", []).append(pick(e, "line", "turn", "functions"))
        elif e.get("actionKind") in ("probe-emission-boundaries", "repair-linkage"):
            proof = pick(e["triggerEvidence"], "file", "object", "cu", "gaps", "bodies", "slots", "export",
                         "previous", "types", "constraints")
            result.setdefault("emission", []).append(dict(**pick(e, "line", "actionKind", "actionKey", "before",
                "after", "outcome", "rejectionReason", "actualCost", "confirmed", "candidateSha256"), proof=proof))
        elif e.get("actionKind") == "repair-interface":
            result.setdefault("interfaces", []).append(pick(e, "line", "actionKey", "root", "diffDigest",
                                                              "sourceAndInterfaceSha256", "outcome", "rejectionReason"))
    return result


def header_summary(folder, profile):
    manifest = folder / "declaration-plan.json"
    roots = profile.get("targetIncludeRoots", [])
    result = dict(rootCount=len(roots), searchPathSha256=identity(roots),
                  languages=profile.get("targetHeaderLanguages", []))
    if manifest.exists():
        plans = list(read(manifest)["units"].values())
        confirmed = [t for p in plans for t in p.get("systemTypes", ())]
        missing = [t for p in plans for t in p.get("unprovenSystemTypes", ())]
        result.update(manifestSha256=digest(manifest), targetChecked=len(confirmed), unproven=len(missing),
                      reasons=counts(str(t.get("reason", "unknown")) for t in missing),
                      headers=sorted({h["include"] for p in plans for h in p.get("headers", [])
                                      if isinstance(h, dict) and "include" in h}),
                      headerProbes=sum(len(p.get("headerProbes", ())) for p in plans))
    return result


def layout_evidence(folder, comparison, turn, count):
    """Separate movement from differences within function bodies and from linker padding."""
    attempt = folder / f"attempt-{turn}"
    orders = comparison.get("orders")
    linked = comparison["units"][:count]
    movement = dict(ordersSha256=identity(orders), orderAvailable=bool(orders),
                    moved=sum(bool(r.get("addressDelta")) for r in linked),
                    unpaired=sum(not r.get("candidateAddress") for r in linked),
                    sameAddressAndEncoding=sum(r.get("candidateAddress") == r["address"] and
                                                r.get("encodingEqual") is True for r in linked))
    if not (folder / "draft-input.json").is_file():
        return movement
    settings = read(attempt / "toolchain.json")
    layout = settings.get("layout", {})
    units = read(attempt / "project.json")["units"]
    observed = {}
    for tu in units:
        name = tu["object"]
        local = [] if settings.get("flagsKnown") else tu.get("flags", [])
        flags = [*settings["selectedFlags"], *local, *layout.get("unitFlags", {}).get(name, [])]
        if not orders:
            continue
        actual = orders["emission"][name]
        if actual["sha256"] != digest(attempt / name):
            raise ValueError("emission differs from selected object")
        observed[name] = dict(sha256=actual["sha256"], sections=len(actual["sections"]),
            largestGroup=max((len(s["functions"]) for s in actual["sections"]), default=0),
            functionSections=next((f for f in reversed(flags) if f in ("-ffunction-sections",
                                                                      "-fno-function-sections")), None),
            flagsSha256=identity(flags))
    return dict(toolchainSha256=digest(attempt / "toolchain.json"), knownFlags=bool(settings.get("flagsKnown")),
                objects=observed, options=sorted(layout.keys()), **movement)


def selected(folder, case, result, report, original, deps, *, mode):
    comparison = report.get("comparison") or {}
    selected_turn = report.get("selectedAttempt")
    if comparison.get("candidateSha"):
        groups = group_digest(comparison["differenceGroups"])
        result.update(differenceGroups=groups,
                      layout=layout_evidence(folder, comparison, selected_turn, case["functions"]),
                      **pick(comparison, "score", "abiEqual", "originalInstructions"),
                      selectedElfSha256=comparison["candidateSha"], matchedInstructions=comparison["instructions"],
                      bindingDifferences=len(comparison["bindingDifferences"]),
                      searchObjectMatches=sum(bool(r.get("object_exact")) for r in comparison["units"][:case["functions"]]))
    else:
        result.update(selectedElfSha256=None, matchedInstructions=None, originalInstructions=None,
                      searchObjectMatches=None)
    if "draft" in case:
        info = read(folder / "draft-input.json")
        if info["draftSha256"] != case["draftSha256"] or info["originalSha256"] != case["originalSha256"]:
            raise ValueError("wrong draft")
        result.update(**pick(info, "draftSha256", "compiledSha256", "compiledFiles", "headerContract",
                             "draftFiles", "projectSha256", "archiveSha256"))
        repaired = info["headerContract"].get("repair", {})
        if repaired.get("accepted"):
            import project_layout
            original_input = project_layout.draft(folder / "draft-original")
            rebuilt_input = project_layout.draft(folder / "attempt-1")
            changes = sorted(name for name in original_input if original_input[name] != rebuilt_input[name])
            if (mode != "graph" or info["headerContract"]["mode"] != "snapshot"
                    or original_input.keys() != rebuilt_input.keys()
                    or project_layout.fingerprint(original_input) != repaired["beforeSha256"]
                    or project_layout.versions(rebuilt_input) != info["compiledFiles"]
                    or project_layout.fingerprint(rebuilt_input) != repaired["proposedSha256"]
                    or changes != info["headerContract"]["changed"] or not changes
                    or not all(name.startswith("include/") and rebuilt_input[name].startswith(original_input[name])
                               for name in changes)
                    or repaired["firstBuiltElfSha256"] != digest(folder / "attempt-1/candidate.so")):
                raise ValueError("unconfirmed header repair")
        attempts = []
        for v in sorted(folder.glob("attempt-*/verify.json"), key=lambda p: int(p.parent.name.split("-")[-1])):
            r = read(v)
            if r["candidateSha"] != digest(v.parent / "candidate.so"):
                raise ValueError("stale attempt")
            attempts.append(dict(turn=r["ledgerTurn"], sha256=r["candidateSha"], instructions=r["instructions"],
                verificationSha256=digest(v), score=r["score"], abiEqual=r["abiEqual"],
                objects=sum(bool(row.get("object_exact")) for row in r["units"][:case["functions"]])))
        result["attempts"] = attempts
        if attempts:
            result["firstBuiltElfSha256"] = attempts[0]["sha256"]
            candidate = folder / f"attempt-{selected_turn}" / "candidate.so"
            with TemporaryDirectory() as tmp:
                audit_result = compare(original, candidate, Path(tmp), environment(deps))
            if (audit_result["rebuiltSha256"] != result["selectedElfSha256"] or
                    audit_result["matchedInstructions"] != result["matchedInstructions"] or
                    audit_result["originalInstructions"] != result["originalInstructions"]):
                raise ValueError("selected attempt and independent comparison disagree")
            result["selectedIndependent"] = audit_result
    else:
        if (folder / "draft-input.json").exists():
            raise ValueError("fresh run used a draft")
        result["protocolSha256"] = digest(folder.parent / "protocol.json")
        result["missingDefinitions"] = len(report.get("partialGraph", {}).get("missing", ()))
        result["initializerOnlyFallback"] = any(e["stage"] == "initializer-candidate" for e in report["events"])


def measure(dest, case, mode):
    check_inputs(case)
    run = read(dest / "receipt.json")
    if (run["inputSha256"] != identity(case) or run["modulesSha256"] != identity(production()) or
            run["scheduler"] != mode.split("-")[0] or run["target"] != (mode == "graph-target") or
            run["sourceMode"] != "evidence" or run["logSha256"] != digest(dest / "job.log")):
        raise ValueError("wrong job receipt " + str(dest))
    folder = dest / run["folder"]
    original = path(case, "original")
    index, report, stats = read(folder / "index.json"), read(folder / "report.json"), metrics(folder)
    profile = next(e["payload"]["toolchain"] for e in report["events"] if e["stage"] == "evidence")
    if (not all(profile[k] == v for k, v in case["profile"].items()) or stats["modelCalls"] != 0 or
            index["sha256"] != case["originalSha256"] or len(index["units"]) != case["functions"]):
        raise ValueError("unexpected build inputs " + str(dest))
    deps = folder / "dependencies"
    if not deps.is_dir():
        deps = path(case, "dependencies") if "dependencies" in case else None
    result = dict(status=run["status"], selectedAttempt=report.get("selectedAttempt"), reason=report["reason"],
                  profile=pick(profile, "name", "kind", "imageId", "compiler", "linker", "route"),
                  toolchainSha256=identity(profile), metrics=stats, artifacts=artifacts(folder),
                  dependencies=report.get("dependencyInputs", {}), headers=header_summary(folder, profile),
                  localActivity=local_activity(folder, stats))
    source = paired_input(case, dest, create=False) if mode == "graph-paired" else case
    selected(folder, source, result, report, original, deps, mode=mode)
    if run["scheduler"] == "graph":
        result["schedule"] = schedule(folder, events(folder))
    external = audit(original, folder, deps)
    project = external.get("project", {})
    delivered = project.get("exactObjects", 0)
    if delivered != report.get("boundaries", {}).get("exact", 0):
        raise ValueError("delivery proof count mismatch")
    if run["status"] == "passed":
        if (not project["independent"]["exact"] or project["sha256"] != result["selectedElfSha256"]
                or not report["boundaries"]["wholeLibrary"]):
            raise ValueError("whole-library verification failed")
    if project:
        with ZipFile(folder / "project.zip") as z:
            ledger = json.loads(z.read("boundaries.json"))
        result["delivery"] = dict(**pick(ledger, "wholeLibrary", "total", "exact"),
                                  referenceOnly=not project["accepted"], error=report["boundaries"].get("error"),
                                  blockers=counts(r["blocker"] for r in ledger.get("demotions", ())))
    candidate = external.get("candidate")
    if candidate:
        if (candidate["rebuiltSha256"] != result["selectedElfSha256"]
                or candidate["matchedInstructions"] != result["matchedInstructions"]
                or candidate["exact"] != report["candidate"]["exact"]):
            raise ValueError("candidate proof mismatch")
    result.update(external=external, deliveredObjects=delivered,
                  candidateObjects=candidate["exact"] if candidate else result["searchObjectMatches"]
                  if run["status"] == "passed" else None)
    return result


def previous(suite, ref, case):
    name = case["input"]
    if suite == "drafts":
        r, = [v for v in ref["cases"] if v["input"] == name]
        rows = {"legacy": r}
    elif suite == "fresh":
        r, = [v for v in ref["cases"] if v["input"] == name]
        rows = {m: r[m]["ledger"] for m in ("legacy", "graph")}
    else:
        r = ref
        rows = {"legacy": ref["legacy"], "graph": ref["graph"], "graph-target": ref["graphTarget"]}
    if case["originalSha256"] != r["originalSha256"] or case.get("draftSha256") != r.get("draftSha256"):
        raise ValueError("reference belongs to different inputs")
    return {m: pick(v, "status", "candidateObjects", "searchObjectMatches", "deliveredObjects",
                    "matchedInstructions", "firstBuiltElfSha256", "compiledSha256", "selectedElfSha256")
            for m, v in rows.items()}


def collect(dest, case, mode):
    row = measure(dest, case, mode)
    print(mode, case["input"], row["status"], row["candidateObjects"], row["deliveredObjects"],
          row["matchedInstructions"], flush=True)
    return row


def totals(rows):
    return dict(inputs=len(rows), states=counts(r["status"] for r in rows),
                externalProjects=sum(r["external"].get("project", {}).get("accepted", False) for r in rows),
                externalCandidates=sum("candidate" in r["external"] for r in rows),
                **{k: sum(r["metrics"][k] for r in rows)
                   for k in ("modelCalls", "compileTrials", "linkOnlyTrials", "localTrials", "localAccepted")})


def archive(args, suite, data):
    """Retain each graph action and its evidence. Normalize local path prefixes in diagnostics."""
    path = args.out / (suite + "-actions.jsonl.gz")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    count = actions = 0
    extra = {"precheck", "comparison", "joint-comparison", "evidence-ready", "repair-selected", "interfaceUnfrozen",
             "subtree-rejected", "trial-invalidation", "localTrial", "localAccepted"}
    with tmp.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as zipped:
        for row in data["cases"]:
            for label in data["totals"]:
                result = row[label]
                if "schedule" not in result:
                    continue
                dest = args.runs / suite / row["input"] / label
                job = dest / read(dest / "receipt.json")["folder"]
                if result["artifacts"]["schedule.jsonl"] != digest(job / "schedule.jsonl"):
                    raise ValueError("changed schedule")
                progress = 0
                for event in events(job):
                    if event["event"] == "action":
                        progress += 1
                    elif event["event"] not in extra:
                        continue
                    # The original line is still addressable through the run and schedule digests.
                    item = dict(input=row["input"], run=label, event=event)
                    public = portable(item, args.runs)
                    zipped.write((json.dumps(public, ensure_ascii=False, separators=(",", ":")) + "\n").encode())
                    count += 1
                if progress != result["schedule"]["actionCount"]:
                    raise ValueError("schedule count mismatch")
                actions += progress
    tmp.replace(path)
    data["actionLedger"] = dict(file=path.name, sha256=digest(path), records=count, actions=actions)


def suite_results(args, suite, cases, pool):
    baseline = WEB.parent / read(args.manifest)["reference"] / {
        "drafts": "legacy-final.json", "first": "provider-first.json", "fresh": "graph-fresh.json"}[suite]
    ref = read(baseline)
    modes = ("legacy", "graph") + {"first": ("graph-target",), "drafts": ("graph-paired",)}.get(suite, ())
    tasks = [(case, {mode: pool.submit(collect, args.runs / suite / case["input"] / mode, case, mode)
                     for mode in modes}) for case in cases]
    rows = []
    for case, work in tasks:
        old = previous(suite, ref, case)
        row = dict(**pick(case, "input", "functions", "originalSha256", "draftSha256"),
                   previous=old, **{k: f.result() for k, f in work.items()})
        if any(row[m]["dependencies"] != row["legacy"]["dependencies"] for m in modes):
            raise ValueError("differing dependencies " + case["input"])
        if suite == "drafts":
            a, b = old["legacy"], row["legacy"]
            row["legacyDelta"] = {k: b[k] - a[k] for k in
                                  ("candidateObjects", "deliveredObjects", "matchedInstructions")}
            row["legacySame"] = {k: b.get(k) == a.get(k) for k in
                                 ("compiledSha256", "firstBuiltElfSha256", "selectedElfSha256")}
            control = row["graph-paired"]
            if control["compiledFiles"] != b["compiledFiles"] or control["compiledSha256"] != b["compiledSha256"]:
                raise ValueError("paired graph has different first-build sources")
            row["pairedFirstElfEqual"] = control.get("firstBuiltElfSha256") == b.get("firstBuiltElfSha256")
        rows.append(row)
    return dict(schema=1, suite=suite, mode="offline-known-elf" if suite == "fresh" else "offline-draft-replay",
                sourceMode="evidence", toolFirst=True, localTrialsPerFunction=4, modulesSha256=identity(production()),
                manifestSha256=digest(args.manifest), referenceSha256=digest(baseline),
                totals={k: totals([r[k] for r in rows]) for k in modes}, cases=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--suite", action="append")
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args()
    manifest = read(args.manifest)
    args.runs = args.runs.resolve()
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for key in args.suite or manifest["suites"]:
            data = suite_results(args, key, manifest["suites"][key], pool)
            archive(args, key, data)
            save(args.out / (key + ".json"), portable(data, args.runs))
