"""Audit completed, known-ELF Codex jobs without starting a model session."""

import argparse
import json
import os
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import model_context
import run_metrics
import source_batches
from evals import receipts, s3_smoke
from evals.receipts import digest, pick, read
from synthesis import model_budget

RESULTS = WEB.parent / "results"
P3 = RESULTS / "m6-p3"


def lines(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream]


def keyed(rows):
    by_id = {}
    for row in rows:
        key = row["requestId"]
        if not key or by_id.setdefault(key, row) != row:
            raise ValueError("conflicting request records")
    return by_id


def account(folder, protocol, events, metrics):
    """Cross-check every send against its prior reservation, start and CLI usage."""
    limits = protocol["limits"]
    caps = {k: limits[k] for k in model_budget.CEILINGS}
    budget = read(folder / model_budget.FILE)
    activity = lines(folder / "activity.jsonl")
    starts = keyed(r for r in activity if r["kind"] == "model")
    replies = keyed(lines(folder / "model-calls.jsonl"))
    reservations = budget["requests"]
    if (
        budget["limits"] != caps
        or not starts
        or list(starts) != list(reservations)
        or starts.keys() != replies.keys()
        or sum(r["kind"] == "start" for r in activity) != 1
        or len(starts) > caps["maxModelCalls"]
    ):
        raise ValueError("job identity, budget or request history mismatch")
    log = [e for e in events if e["event"] in ("model-reserved", "request", "model-settled")]
    if len(log) != 3 * len(starts):
        raise ValueError("missing reservation, request or settlement")
    raw = cached = inputs = outputs = 0
    public = []
    for i, (key, start) in enumerate(starts.items()):
        reserved, sent, settled = log[3 * i : 3 * i + 3]
        row, response = reservations[key], replies[key]
        amount = row["reserved"]
        if (
            reserved["event"] != "model-reserved"
            or sent["event"] != "request"
            or settled["event"] != "model-settled"
            or any(event["requestId"] != key for event in (reserved, sent, settled))
            or not reserved["time"] <= start["time"] <= sent["time"] <= settled["time"]
            or not row["joint"]
            or not 0 < sent["inputBytes"] <= row["inputBound"] < amount
            or amount != row["outputBound"]
            or any(row[k] != reserved[k] for k in ("reserved", "joint", "outputBound", "inputBound"))
            or reserved["rawTokens"] is not None
            or raw + amount > caps["maxRawTokens"]
            or row["rawTokens"] != settled["rawTokens"]
            or (i + 1 < len(starts) and settled["stop"])
        ):
            raise ValueError("request exceeded its allocation or was dispatched after cutoff")
        for field in ("phase", "action", "lookupRound", "attempt", "provider", "model", "timeoutSeconds"):
            if start.get(field) != response.get(field):
                raise ValueError("start and receipt disagree")
        for field in ("phase", "action", "lookupRound", "attempt", "inputBytes", "inputVersion"):
            if sent.get(field) != response.get(field):
                raise ValueError("dispatch and receipt disagree")
        if (
            response["provider"] != protocol["provider"]
            or response["model"] != protocol["model"]
            or response["timeoutSeconds"] != limits["requestTimeoutSeconds"]
            or not 1 <= response["lookupRound"] <= limits["lookupPages"] + 1
            or not 1 <= response["attempt"] <= limits["timeoutRetries"] + 1
        ):
            raise ValueError("unexpected provider or request settings")
        usage = response.get("usage")
        if not usage:
            raise ValueError("unconfirmed usage, do not publish a measured total")
        a, c, b = (usage[k] for k in ("inputTokens", "cachedInputTokens", "outputTokens"))
        if (
            not all(type(x) is int for x in (a, b, c))
            or a <= 0
            or not 0 <= c <= a
            or b < 0
            or a + b != row["rawTokens"]
            or a + b > amount
        ):
            raise ValueError("invalid CLI receipt")
        inputs += a
        cached += c
        outputs += b
        raw += a + b
        public.append(
            {
                "ordinal": i + 1,
                **pick(response, "action", "phase", "attempt", "lookupRound", "inputBytes"),
                "cliSuccess": response.get("exitCode") == 0 and not response.get("error"),
                "reserved": amount,
                "inputTokens": a,
                "cachedInputTokens": c,
                "outputTokens": b,
                "rawTokens": a + b,
            }
        )
    expected = {
        "modelCalls": len(public),
        "inputTokens": inputs,
        "cachedInputTokens": cached,
        "uncachedInputTokens": inputs - cached,
        "outputTokens": outputs,
        "totalTokens": raw,
        "unknownUsageCalls": 0,
        "pendingCalls": 0,
        "retryCalls": sum(r["attempt"] > 1 for r in public),
        "atlasCalls": sum(r["lookupRound"] > 1 for r in public),
    }
    if any(metrics[k] != v for k, v in expected.items()):
        raise ValueError("aggregate metrics disagree with individual CLI receipts")
    stops = [
        e["reason"] if e["event"] == "model-stop" else e["stop"]
        for e in events
        if e["event"] == "model-stop" or (e["event"] == "model-settled" and e["stop"])
    ]
    if any(e["event"] == "model-stop" and e["time"] < log[-1]["time"] for e in events):
        raise ValueError("request after cutoff")
    if set(stops) != ({budget["stop"]} if budget["stop"] else set()):
        raise ValueError("unsubstantiated budget stop")
    return {
        **expected,
        "remainingRawTokens": caps["maxRawTokens"] - raw,
        "stop": budget["stop"],
        "requests": public,
    }


def interface_sizes(folder, schedule, requests):
    """Count compact JSON bytes of two input fields locally. These are not token estimates."""
    first = next((e for e in schedule if e["event"] == "interface"), None)
    if not first or requests[0]["phase"] != "interface":
        return None
    graph = read(folder / "dependency-graph.json")
    keys = first["functions"]
    evidence = model_context.graph_slice(graph, keys, input_version=first["inputVersion"])
    initializers = [
        u
        for u in read(folder / "evidence.json")
        if u.get("key", u["name"]) in keys and source_batches.compiler_init(u["name"])
    ]
    context, _ = model_context.prepare({"globalInitializers": initializers, "phase": "interface"}, None)
    return {
        "firstPayload": requests[0]["inputBytes"],
        "inlineConstraints": len(model_context.compact_json(evidence["inlineConstraints"]).encode()),
        "globalInitializers": len(model_context.compact_json(context["globalInitializers"]).encode())
        if initializers
        else 0,
    }


def delivery(original, folder, case, result, index):
    """Verify the actual archives with the repository tools, outside the export."""
    audit = receipts.audit(original, folder)
    package = audit.get("project")
    if not package:
        raise ValueError("missing project archive")
    with ZipFile(folder / "project.zip") as archive:
        ledger = json.loads(archive.read("boundaries.json"))
    rows = ledger["functions"]
    boundary = result["boundaries"]
    if (
        ledger != read(folder / "src/boundaries.json")
        or ledger["originalSha256"] != digest(original)
        or ledger["total"] != len(index["units"])
        or ledger["total"] != len(rows)
        or any(ledger[k] != boundary[k] for k in ("total", "exact", "wholeLibrary"))
    ):
        raise ValueError("job and delivered boundaries disagree")
    for unit, row in zip(index["units"], rows, strict=True):
        if (unit.get("key", unit["name"]), unit["address"], unit["size"]) != (
            row["key"],
            int(row["address"], 16),
            row["size"],
        ):
            raise ValueError("function inventory changed")
    exact = sum(row["status"] == "EXACT_OBJECT" for row in rows)
    passed = case["status"] == "passed"
    if (
        exact != ledger["exact"]
        or exact != package.get("exactObjects", 0)
        or passed != ledger["wholeLibrary"]
        or passed
        and not (case.get("independentExact") and package["independent"]["exact"])
    ):
        raise ValueError("unverified quality claim")
    return {
        "wholeLibraryPassed": passed,
        "verifiedExactObjects": exact,
        "verifiedUnionBytes": s3_smoke.union_bytes(rows),
        "delivery": dict(Counter(r["status"] for r in rows)),
        "nominatedObjects": ledger["candidateObjects"],
        "projectSha256": package["zipSha256"],
        "externalReplayAccepted": package["accepted"],
        "candidateArchive": "candidate" in audit,
    }


def generation(schedule, units, baseline, *, unissued=()):
    """Keep a missing declaration separate from its entire blocked translation unit."""
    ids = {u.get("key", u["name"]): ref["id"] for u, ref in zip(units, baseline["functions"], strict=True)}
    (end,) = [e for e in schedule if e["event"] == "generation-complete"]
    selected, missing = end["functions"], end["missing"]
    absent = set(selected).intersection(missing)
    if (
        len(ids) != len(units)
        or len(set(selected)) != len(selected)
        or len(set(missing)) != len(missing)
        or not absent.issubset(unissued)
        or set(selected) | set(missing) != ids.keys()
    ):
        raise ValueError("generation does not account for the full inventory")
    rejections = []
    for event in schedule:
        if event["event"] == "skeleton-rejected":
            diagnostic = event["diagnostic"]
            rejections.append(
                {
                    "action": event["action"],
                    "reason": diagnostic["primary"]["reason"],
                    "missingDeclarationIds": sorted(
                        ids[k] for k in diagnostic.get("missingDeclarations", ())
                    ),
                }
            )
    return {
        "skeletonPassed": any(e["event"] == "skeleton-passed" for e in schedule),
        "skeletonRejections": rejections,
        "selected": len(selected) - len(absent),
        "missing": len(missing),
        **({"submittedButAbsent": sorted(ids[k] for k in absent)} if absent else {}),
    }


def measured_objects(folder, schedule):
    """Read the last committed snapshot, including attempted keys not emitted by the target."""
    path = folder / "cluster-ledger.jsonl"
    entries = lines(path) if path.is_file() else []
    checks = [e for e in schedule if e["event"] == "object-check"]
    last = {}
    for i, (row, event) in enumerate(zip(entries, checks, strict=True), 1):
        ref = event["evidenceRef"]
        last = row["observations"]
        if (
            row["sequence"] != i
            or ref["sequence"] != i
            or ref["artifact"] != path.name
            or ref["sha256"] != run_metrics.identity(row)
            or row["inputVersion"] != event["inputVersion"]
            or row["objects"] != event["objects"]
            or row["placeholders"]
            or sorted(k for k, v in last.items() if v["status"] == "OBJECT_PROVEN") != event["proven"]
            or {k: v["status"] for k, v in last.items()} != event["statuses"]
        ):
            raise ValueError("object ledger and schedule disagree")
    return last


def codegen_diagnostics(schedule, units, baseline, ledger):
    """Identify empty single-entry answers and overlapping record losses without publishing names."""
    rows = baseline["functions"]
    blanks = {}
    for unit, base in zip(units, rows, strict=True):
        proposal = run_metrics.identity([{"symbol": unit["name"], "source": ""}])
        blanks.setdefault(proposal, []).append(base["id"])
    rejected = Counter()
    for event in schedule:
        if event["event"] == "response-rejected" and event.get("action") == "definitions":
            matches = blanks.get(event.get("proposalSha256"), ())
            if len(matches) == 1:
                rejected[matches[0]] += 1

    # Sizes describe compiler observations of proposals. They do not prove the original layout.
    sizes = {r["record"]: r["observedSize"] for r in ledger["memory"].get("unprovenRecords", ())}
    groups = {}
    for row, base in zip(ledger["functions"], rows, strict=True):
        if row.get("blocker") != "UNPROVEN_RECORD_LAYOUT":
            continue
        issue = row["evidence"]
        if row["status"] != "UNRECOVERED" or issue["blocker"] != row["blocker"]:
            raise ValueError("layout withdrawal disagrees with delivery")
        for item in (issue, *issue.get("otherLayouts", ())):
            record = item["record"]
            cursor = record
            kinds = []
            for edge in item["uses"]:
                if not cursor or edge["from"] != cursor or not edge["to"]:
                    raise ValueError("broken record consumption path")
                cursor = edge["to"]
                kinds.append(edge["kind"])
            group = groups.setdefault(record, {"observedSize": sizes.get(record), "consumers": {}})
            if not kinds or base["id"] in group["consumers"]:
                raise ValueError("missing or duplicate record consumption path")
            group["consumers"][base["id"]] = {
                "edges": len(kinds),
                "throughBase": "base-class" in kinds,
                "embeddedFields": kinds.count("field-value"),
            }
    return {
        "emptyDefinitionRejections": dict(sorted(rejected.items())),
        "layoutWithdrawals": sorted(groups.values(), key=lambda v: -len(v["consumers"])),
    }


def helper_diagnostics(schedule, units, baseline):
    """A compiler probe can explain an entry. Only a measured project recheck can publish it."""
    names = {
        u.get("key", u["name"]): row["id"]
        for u, row in zip(units, baseline["functions"], strict=True)
    }
    probes, committed = {}, set()
    for event in schedule:
        kind = event["event"]
        if kind == "compiler-helper-probe":
            for key in event["functions"]:
                if key in probes or key not in names or event["relocations"][key] <= 0:
                    raise ValueError("inconsistent compiler probe")
                probes[key] = event
        if kind in ("interface", "cluster-start") and probes.keys() & set(event["functions"]):
            raise ValueError("attempt to synthesize a compiler helper explicitly")
        if kind == "object-check" and event["action"] == "compiler-helper-recheck":
            for key in event["functions"]:
                if (
                    key not in probes or key in committed or key not in event["proven"] or event["lost"]
                    or probes[key]["probeObjectSha256"] in event["objects"].values()
                ):
                    raise ValueError("unsubstantiated helper measurement")
                committed.add(key)
        if kind == "generation-complete" and probes.keys() & set(event["functions"]) != committed:
            raise ValueError("compiler probe counted without a real object")
    return {
        names[key]: {"probeRelocations": event["relocations"][key], "confirmedInProject": key in committed}
        for key, event in probes.items()
    }


def summarize(root, protocol, modules, pin, baseline, *, gate=None):
    meta = read(root / "protocol.json")
    limits = protocol["limits"]
    if (
        meta["inputs"] != [pin["originalSha256"]]
        or meta["scheduler"] != "graph"
        or not meta["toolFirst"]
        or meta["sourceMode"] != "codex"
        or meta["model"] != protocol["model"]
        or meta["reasoningEffort"] != protocol["reasoning"]
        or meta["modules"] != modules
        or meta["modelLimits"] != {k: limits[k] for k in model_budget.CEILINGS}
        or meta["maxTurns"] != limits["maxTurns"]
        or meta["functionRounds"] != limits["functionRounds"]
        or meta["localTrialsPerFunction"] != limits["localTrials"]
        or meta["catalogSha256"] is not None
    ):
        raise ValueError("evaluation inputs or policy differ")
    (case,) = read(root / "summary.json")["cases"]
    folder = root / case["directory"]
    if (
        folder.resolve().parent != root.resolve()
        or (folder / "draft-input.json").exists()
        or case["recipe"] != "generic"
        or case["inputSha256"] != pin["originalSha256"]
    ):
        raise ValueError("not a fresh known ELF job")
    index = read(folder / "index.json")
    result = read(folder / "report.json")
    metrics = read(folder / "metrics.json")
    schedule = lines(folder / "schedule.jsonl")
    actions = []
    for event in schedule:
        if event["event"] == "action":
            receipts.validate_action(event)
            actions.append(
                {
                    **pick(event, "actionKind", "outcome"),
                    **pick(event["actualCost"], "modelCalls", "totalTokens", "compileTrials"),
                }
            )
    if (
        case["status"] != result["status"]
        or case["metrics"] != metrics
        or result["metrics"] != metrics
        or result["modelBudget"] != model_budget.summary(folder)
        or index["sha256"] != pin["originalSha256"]
        or len(index["units"]) != pin["functions"]
        or any(e["event"] == "checkpoint-hit" for e in schedule)
    ):
        raise ValueError("job evidence disagrees")
    usage = account(folder, protocol, schedule, metrics)
    library = Path(os.environ["SO2SRC_LIBRARY_DIR"]).resolve()
    original = library / pin.get("name", Path(pin["original"]).name)
    if original.resolve().parent != library or digest(original) != pin["originalSha256"]:
        raise ValueError("original does not match known input")
    quality = delivery(original, folder, case, result, index)
    extra = {}
    unissued = set()
    if gate:
        objects = measured_objects(folder, schedule)
        unissued = {
            k
            for k, v in objects.items()
            if v["status"] == "PENDING" and v["reason"] == "not-uniquely-emitted"
        }
        extra["progress"] = progress_summary(folder, schedule, index["units"], baseline)
        ledger = read(folder / "src/boundaries.json")
        if gate in ("codegen", "helpers"):
            extra["progress"].update(codegen_diagnostics(schedule, index["units"], baseline, ledger))
        if gate == "helpers":
            extra["progress"]["compilerHelpers"] = helper_diagnostics(schedule, index["units"], baseline)
        extra["progress"]["observations"] = [
            {
                "id": base["id"],
                "object": pick(
                    objects.get(row["key"], {}), "status", "reason", "objectBytes", "matchedBytes"
                ),
                "delivery": row["status"],
                **pick(row, "blocker"),
            }
            for row, base in zip(ledger["functions"], baseline["functions"], strict=True)
        ]
    stages = metrics["milestones"]
    fallback = any(e["stage"] == "initializer-candidate" for e in result["events"])
    if (
        fallback != ("initializerOnlyFallback" in stages)
        or (fallback and "firstNonPlaceholderLink" in stages)
        or (quality["wholeLibraryPassed"] and "firstNonPlaceholderLink" not in stages)
    ):
        raise ValueError("inconsistent initialization fallback or link milestone")
    milestones = {
        k: pick(
            stages[k],
            "turn",
            "stage",
            "reason",
            "modelCalls",
            "totalTokens",
            "compileTrials",
            "elapsedSeconds",
        )
        if k in stages
        else None
        for k in s3_smoke.MILESTONES
    }
    return {
        "id": baseline["id"],
        "functions": len(index["units"]),
        "status": case["status"],
        **quality,
        "milestones": milestones,
        "generation": generation(schedule, index["units"], baseline, unissued=unissued),
        **extra,
        "actions": actions,
        "candidateComparison": pick(
            result.get("comparison", {}), "instructions", "originalInstructions", "unmatchedOriginal"
        ),
        "compileTrials": metrics["compileTrials"],
        "interfaceBytes": interface_sizes(folder, schedule, usage["requests"]),
        "usage": usage,
        "receiptSha256": {
            name: digest(folder / name)
            for name in (
                "model-budget.json",
                "model-calls.jsonl",
                "activity.jsonl",
                "metrics.json",
                "schedule.jsonl",
                "report.json",
            )
        },
    }


def progress_summary(folder, schedule, units, baseline):
    """Cross-check registered initializers and the measured startup/definition split."""
    graph = read(folder / "dependency-graph.json")
    evidence = read(folder / "init-evidence.json")["initializers"]
    ids = {
        u.get("key", u["name"]): entry["id"] for u, entry in zip(units, baseline["functions"], strict=True)
    }
    effects = {}
    for edge in graph["edges"]:
        if edge["kind"] != "initializer-effect":
            continue
        ref = edge["evidenceRef"]
        start = graph["entities"][ref["initializer"]]
        fn = graph["entities"][edge["to"]]
        events = evidence[hex(fn["address"])]["events"]
        pcs = {row["pc"] for row in events if "call" in row or "write" in row}
        if (
            start["function"] != fn["id"]
            or start["role"] != "initializer"
            or "initArrayIndex" not in start
            or not ref["eventPcs"]
            or not ref["ranges"]
            or any(
                lo < fn["address"] or hi > fn["address"] + fn["size"] or lo >= hi for lo, hi in ref["ranges"]
            )
            or any(
                int(pc, 16) not in pcs or not any(lo <= int(pc, 16) < hi for lo, hi in ref["ranges"])
                for pc in ref["eventPcs"]
            )
        ):
            raise ValueError("unsubstantiated compiler initialization effect")
        effects.setdefault(fn["key"], set()).add(ref["instance"])
    deferred, committed, checked = set(), set(), set()
    for e in schedule:
        if e["event"] == "initializers-deferred":
            keys = set(e["functions"])
            if not keys <= effects.keys() or keys & deferred:
                raise ValueError("invalid startup staging")
            deferred.update(keys)
        if e["event"] == "object-check" and e["action"] == "initializers":
            if e["lost"] or not set(e["functions"]) <= deferred:
                raise ValueError("startup invalidated an object or was not deferred")
            checked.update((k, e["inputVersion"]) for k in e["functions"])
        if e["event"] == "initializers-committed":
            for k in e["functions"]:
                if k in committed or (k, e["inputVersion"]) not in checked:
                    raise ValueError("unmeasured startup commit")
                committed.add(k)
        if e["event"] == "generation-complete" and set(e["functions"]) & deferred != committed:
            raise ValueError("inconsistent startup publication")
    return {
        "initializerEffects": {ids[k]: len(v) for k, v in effects.items()},
        "deferred": sorted(ids[k] for k in deferred),
        "committed": sorted(ids[k] for k in committed),
        "definitionRequests": sum(
            e["event"] == "request" and e.get("action") == "definitions" for e in schedule
        ),
        "validationRejections": [
            pick(e, "phase", "action", "proposalSha256")
            for e in schedule
            if e["event"] == "response-rejected"
        ],
    }


def report(roots, *, gate=None):
    protocol = read(P3 / "protocol.json")
    smoke = read(P3 / (f"s3-{gate}-smoke.json" if gate else "s3-smoke.json"))
    pins = read(RESULTS / "m6-p2-fixup/inputs.json")["suites"]["fresh"]
    base = read(P3 / "s1-blockers.json")
    if (
        digest(P3 / "protocol.json") != smoke["protocolSha256"]
        or smoke["mode"] != "evidence"
        or smoke["scheduler"] != "graph"
        or smoke["source"] != "fresh-known-elf"
        or smoke["limits"] != {k: protocol["limits"][k] for k in model_budget.CEILINGS}
        or any(row["modelCalls"] or row["rawTokens"] for row in smoke["cases"])
        or digest(RESULTS / "m6-p2-fixup/inputs.json") != base["inputsSha256"]
    ):
        raise ValueError("pinned protocol or inputs have changed")
    known = {
        p["originalSha256"]: (p, c)
        for p, c in zip(pins, base["cases"], strict=True)
        if p["profile"]["kind"] == "blink"
    }
    covered = {row["id"]: row["functions"] for row in smoke["cases"]}
    if (
        len(covered) != len(smoke["cases"])
        or any(covered.get(c["id"]) != p["functions"] for p, c in known.values())
        or smoke["s2SummarySha256"] != digest(P3 / "s2-smoke.json")
    ):
        raise ValueError("offline gate does not cover the pinned C++ inputs")
    modules = read(roots[0] / "protocol.json")["modules"]
    if (
        not s3_smoke.REQUIRED <= modules.keys()
        or sha256(json.dumps(modules, sort_keys=True).encode()).hexdigest() != smoke["modulesSha256"]
        or any(
            not (WEB / path).resolve().is_relative_to(WEB) or digest(WEB / path) != value
            for path, value in modules.items()
        )
    ):
        raise ValueError("measured code differs from S3 offline gate")
    jobs = []
    seen = set()
    for root in roots:
        (source,) = read(root / "protocol.json")["inputs"]
        if source not in known or source in seen:
            raise ValueError("expected distinct, pinned known inputs")
        seen.add(source)
        pin, baseline = known[source]
        jobs.append(summarize(root, protocol, modules, pin, baseline, gate=gate))
    return {
        "schema": 2 if gate else 1,
        **({"gate": gate} if gate else {}),
        "source": "fresh-known-elf",
        "scheduler": "graph",
        "provider": protocol["provider"],
        "model": protocol["model"],
        "reasoning": protocol["reasoning"],
        **pick(smoke, "protocolSha256", "modulesSha256", "limits"),
        "totalUsage": {
            field: sum(job["usage"][field] for job in jobs)
            for field in ("modelCalls", "inputTokens", "cachedInputTokens", "outputTokens", "totalTokens")
        },
        "cases": jobs,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gate", choices=("progress", "codegen", "helpers"), help="match the specified S3 offline run")
    parser.add_argument("jobs", nargs="+", type=Path, help="completed private harness output directories")
    args = parser.parse_args()
    print(json.dumps(report(args.jobs, gate=args.gate), ensure_ascii=False, indent=2))
