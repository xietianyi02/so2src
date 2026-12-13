"""Recount fresh S3 evidence. Open only pinned jobs, never enumerate an input pool."""

import argparse
import json
import os
import subprocess
import sys
from collections import defaultdict
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evals import s2_smoke
from evals.s2_smoke import RESULTS, WEB, digest, read

MILESTONES = (
    "firstBlocker",
    "firstFullTU",
    "firstObjectProven",
    "firstNonPlaceholderLink",
    "initializerOnlyFallback",
)
REQUIRED = {
    "synthesis/cold_start.py",
    "synthesis/completeness.py",
    "synthesis/model_budget.py",
    "synthesis/graph_generation.py",
    "synthesis/providers.py",
    "verifier/stages.py",
}


def union_bytes(rows):
    intervals = []
    for row in rows:
        if row["status"] == "EXACT_OBJECT":
            address = int(row["address"], 16)
            intervals.append((address, address + row["size"]))
    end = size = 0
    for lo, hi in sorted(intervals):
        size += max(0, hi - max(lo, end))
        end = max(end, hi)
    return size


def receipt(root, pin, limits, modules):
    protocol = read(root / "protocol.json")
    (case,) = read(root / "summary.json")["cases"]
    if (
        protocol["inputs"] != [pin["originalSha256"]]
        or case["inputSha256"] != pin["originalSha256"]
        or protocol["sourceMode"] != "evidence"
        or protocol["scheduler"] != "graph"
        or protocol["model"] is not None
        or protocol["modules"] != modules
        or protocol["modelLimits"] != limits
    ):
        raise ValueError("cold-start source or policy does not match")
    path = root / case["directory"]
    if path.resolve().parent != root.resolve() or (path / "draft-input.json").exists():
        raise ValueError("unexpected job directory or draft")
    metrics = read(path / "metrics.json")
    result = read(path / "report.json")
    budget = read(path / "model-budget.json")
    calls = path / "model-calls.jsonl"
    with (path / "activity.jsonl").open() as stream:
        activity = [json.loads(line)["kind"] for line in stream]
    if (
        budget != {"schema": 1, "limits": limits, "stop": None, "requests": {}}
        or result["modelBudget"]
        != {**limits, "modelCalls": 0, "rawTokens": 0, "unconfirmedReserved": 0, "stop": None}
        or any(metrics[k] != 0 for k in ("modelCalls", "pendingCalls", "totalTokens", "unknownUsageCalls"))
        or metrics != case["metrics"]
        or metrics != result["metrics"]
        or "model" in activity
        or activity.count("start") != 1
        or (calls.exists() and calls.stat().st_size)
    ):
        raise ValueError("model activity or inconsistent accounting in evidence mode")
    source = path / "src"
    ledger = read(source / "boundaries.json")
    whole = result["status"] == "passed"
    rows = ledger["functions"]
    milestones = {k: k in metrics["milestones"] for k in MILESTONES}
    fallback = any(e["stage"] == "initializer-candidate" for e in result["events"])
    if (
        result["status"] != case["status"]
        or ledger["originalSha256"] != pin["originalSha256"]
        or whole != ledger["wholeLibrary"]
        or (whole and not case["independentExact"])
        or ledger["total"] != len(rows)
        or len({r["key"] for r in rows}) != pin["functions"]
        or sum(r["status"] == "EXACT_OBJECT" for r in rows) != ledger["exact"]
        or ledger["exact"] != result["boundaries"]["exact"]
        or fallback != milestones["initializerOnlyFallback"]
        or (whole and not milestones["firstNonPlaceholderLink"])
        or (milestones["initializerOnlyFallback"] and milestones["firstNonPlaceholderLink"])
    ):
        raise ValueError("inconsistent publication or milestones")
    if ledger["exact"]:
        if pin["profile"]["kind"] == "blink":
            original = Path(os.environ["SO2SRC_LIBRARY_DIR"]) / pin.get("name", Path(pin["original"]).name)
        else:
            original = (WEB.parent / pin["original"]).resolve()
            if not original.is_relative_to(WEB / "evals/inputs"):
                raise ValueError("control must be a pinned local fixture")
        if digest(original) != pin["originalSha256"]:
            raise ValueError("wrong original")
        process = subprocess.run(
            [sys.executable, "-I", "-B", WEB / "verify_boundaries.py", original, source],
            check=False,
            capture_output=True,
            timeout=360,
        )
        if process.returncode:
            raise ValueError("external verification failed")
        replay = json.loads(process.stdout)
        if replay["network"] is not False or replay["exactObjects"] != ledger["exact"]:
            raise ValueError("unverified delivery")
    return {
        "functions": len(rows),
        "status": result["status"],
        "milestones": milestones,
        "verifiedExactObjects": ledger["exact"],
        "verifiedUnionBytes": union_bytes(rows),
        "modelCalls": metrics["modelCalls"],
        "rawTokens": metrics["totalTokens"],
    }


def member_outcomes(root, baseline, row):
    """Publish stable function ordinals only. Never turn a trial into a delivery claim."""
    (case,) = read(root / "summary.json")["cases"]
    folder = root / case["directory"]
    units = read(folder / "index.json")["units"]
    graph = read(folder / "dependency-graph.json")
    pending = graph["pendingFunctions"]
    public = {
        u.get("key", u["name"]): original["id"]
        for u, original in zip(units, baseline["functions"], strict=True)
    }
    proposals, rejected = set(), set()
    with (folder / "schedule.jsonl").open() as stream:
        for line in stream:
            event = json.loads(line)
            if event["event"] == "evidence-definitions":
                proposals.update(event["functions"])
            elif event["event"] == "cluster-rejected":
                rejected.update(event["functions"])
    outcomes, providers = defaultdict(list), {}
    for key, code in public.items():
        if code not in row["s2ConfirmedMembers"]:
            continue
        wait = pending.get("func:" + key)
        if wait:
            reason = wait["detail"]
            if reason == "pending-provider":
                providers[code] = public[wait["root"]]
        else:
            reason = row["blockedOutsidePending"].get(code, graph["declarationStates"][key]["implementation"])
        if reason == "definition-compile" and not (key in proposals and key in rejected):
            raise ValueError("missing target diagnostics for rejected evidence")
        outcomes[reason].append(code)
    return {"confirmedMemberOutcomes": dict(outcomes), "pendingMemberRoots": providers}


def report(runs, control):
    protocol = RESULTS / "m6-p3/protocol.json"
    caps = read(protocol)["limits"]
    limits = {k: caps[k] for k in ("maxModelCalls", "maxRawTokens")}
    modules = read(control / "protocol.json")["modules"]
    if not REQUIRED <= modules.keys() or any(
        not (WEB / k).resolve().is_relative_to(WEB) or digest(WEB / k) != value
        for k, value in modules.items()
    ):
        raise ValueError("code changed since the smoke run")
    pins = read(RESULTS / "m6-p2-fixup/inputs.json")["suites"]["fresh"]
    baseline = read(RESULTS / "m6-p3/s1-blockers.json")["cases"]
    jobs = {case["id"]: pin for case, pin in zip(baseline, pins, strict=True)}
    (control_sha,) = read(control / "protocol.json")["inputs"]
    ((key, fixture),) = [
        (k, p)
        for k, p in jobs.items()
        if p["originalSha256"] == control_sha and p["profile"]["kind"] != "blink"
    ]
    cases = [{"id": key, **receipt(control, fixture, limits, modules)}]
    current = s2_smoke.report(runs)
    previous = read(RESULTS / "m6-p3/s2-smoke.json")
    prior = {c["id"]: c for c in previous["cases"]}
    originals = {c["id"]: c for c in baseline}
    for row in current["cases"]:
        pin = jobs[row["id"]]
        measured = receipt(runs / pin["input"], pin, limits, modules)
        before = prior[row["id"]]
        cases.append(
            {
                "id": row["id"],
                **measured,
                "confirmedMembers": len(row["s2ConfirmedMembers"]),
                "sameConfirmedMembersAsS2": row["s2ConfirmedMembers"] == before["s2ConfirmedMembers"],
                **member_outcomes(runs / pin["input"], originals[row["id"]], row),
                "pending": row["pending"],
                "outsidePendingBlockers": row["blockedOutsidePending"],
            }
        )
    return {
        "schema": 1,
        "source": "fresh-known-elf",
        "mode": "evidence",
        "scheduler": "graph",
        "protocolSha256": digest(protocol),
        "limits": limits,
        "modulesSha256": sha256(json.dumps(modules, sort_keys=True).encode()).hexdigest(),
        "s2SummarySha256": digest(RESULTS / "m6-p3/s2-smoke.json"),
        "cases": cases,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True, help="fresh known C++ jobs")
    parser.add_argument("--control", type=Path, required=True, help="fresh local multi-TU control")
    args = parser.parse_args()
    print(json.dumps(report(args.runs, args.control), ensure_ascii=False, indent=2))
