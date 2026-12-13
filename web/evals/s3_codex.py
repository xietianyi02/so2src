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


def generation(schedule, units, baseline):
    """Keep a missing declaration separate from its entire blocked translation unit."""
    ids = {u.get("key", u["name"]): ref["id"] for u, ref in zip(units, baseline["functions"], strict=True)}
    (end,) = [e for e in schedule if e["event"] == "generation-complete"]
    selected, missing = end["functions"], end["missing"]
    if (
        len(ids) != len(units)
        or len(set(selected)) != len(selected)
        or len(set(missing)) != len(missing)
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
        "selected": len(selected),
        "missing": len(missing),
    }


def summarize(root, protocol, modules, pin, baseline):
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
        "generation": generation(schedule, index["units"], baseline),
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


def report(roots):
    protocol = read(P3 / "protocol.json")
    smoke = read(P3 / "s3-smoke.json")
    pins = read(RESULTS / "m6-p2-fixup/inputs.json")["suites"]["fresh"]
    base = read(P3 / "s1-blockers.json")
    if (
        digest(P3 / "protocol.json") != smoke["protocolSha256"]
        or digest(RESULTS / "m6-p2-fixup/inputs.json") != base["inputsSha256"]
    ):
        raise ValueError("pinned protocol or inputs have changed")
    known = {
        p["originalSha256"]: (p, c)
        for p, c in zip(pins, base["cases"], strict=True)
        if p["profile"]["kind"] == "blink"
    }
    modules = read(roots[0] / "protocol.json")["modules"]
    if sha256(json.dumps(modules, sort_keys=True).encode()).hexdigest() != smoke["modulesSha256"] or any(
        not (WEB / path).resolve().is_relative_to(WEB) or digest(WEB / path) != value
        for path, value in modules.items()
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
        jobs.append(summarize(root, protocol, modules, pin, baseline))
    return {
        "schema": 1,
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
    parser.add_argument("jobs", nargs="+", type=Path, help="completed private harness output directories")
    args = parser.parse_args()
    print(json.dumps(report(args.jobs), ensure_ascii=False, indent=2))
