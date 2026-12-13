"""Summarize fresh known-input S2 evidence without publishing source, names or diagnostics."""

import argparse
import json
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path

WEB = Path(__file__).resolve().parents[1]
RESULTS = WEB.parent / "results"


def read(path):
    return json.loads(path.read_text())


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def summarize(case, pin, runs):
    root = runs / pin["input"]
    protocol = read(root / "protocol.json")
    if (
        protocol["sourceMode"] != "evidence"
        or protocol["scheduler"] != "graph"
        or protocol["inputs"] != [pin["originalSha256"]]
        or protocol["model"] is not None
    ):
        raise ValueError("expected one offline graph job from the pinned ELF")
    modules = protocol["modules"]
    required = {
        "forensics/cpp_declarations.py",
        "dwarf_header_gen.py",
        "synthesis/abi_probe.py",
        "synthesis/declaration_state.py",
        "synthesis/graph_generation.py",
        "verifier/opaque.py",
    }
    if not required <= modules.keys() or any(
        not (WEB / name).resolve().is_relative_to(WEB) or digest(WEB / name) != value
        for name, value in modules.items()
    ):
        raise ValueError("rerun smoke after a change to the measured code")
    (path,) = root.glob("*/dependency-graph.json")
    folder = path.parent
    graph, index = read(path), read(folder / "index.json")
    result, metrics = read(folder / "report.json"), read(folder / "metrics.json")
    plan = read(folder / "declaration-plan.json")
    if (
        pin["originalSha256"] != index["sha256"]
        or index["sha256"] != graph["originalSha256"]
        or plan["originalSha256"] != index["sha256"]
        or graph["factsSha256"] != plan["factsSha256"]
        or metrics["modelCalls"]
        or metrics["pendingCalls"]
        or metrics["totalTokens"]
    ):
        raise ValueError("unexpected input, plan or model usage")
    states = graph["declarationStates"]
    keys = [u.get("key", u["name"]) for u in index["units"]]
    if set(keys) != states.keys() or len(keys) != pin["functions"]:
        raise ValueError("incomplete function inventory")
    (outcome,) = read(root / "summary.json")["cases"]
    delivery = read(folder / "src/boundaries.json")
    delivered = Counter(row["status"] for row in delivery["functions"])
    if (
        outcome["inputSha256"] != index["sha256"]
        or outcome["status"] != result["status"]
        or delivery["originalSha256"] != index["sha256"]
        or [row["key"] for row in delivery["functions"]] != keys
        or delivery["exact"] != result["boundaries"]["exact"]
        or delivery["exact"] != delivered["EXACT_OBJECT"]
    ):
        raise ValueError("delivery and cold-start receipts disagree")
    probes = {}
    for line in (folder / "abi-probes.jsonl").read_text().splitlines():
        batch = json.loads(line)
        if batch["ok"] and batch.get("probeObjectSha256"):
            probes[batch["version"]] = batch
    pending, unresolved, changed = Counter(), Counter(), defaultdict(list)
    details, remaining = Counter(), Counter()
    entered, left = {}, []
    headers, blocked, outside = [], {}, {}
    for line in (folder / "schedule.jsonl").read_text().splitlines():
        row = json.loads(line)
        if row["event"] == "skeleton-probe" and row["action"] == "headers-only":
            headers.append(row)
        elif row["event"] == "blocked":
            blocked.update(dict.fromkeys(row["functions"], row["reason"]))
    before, after, slots, free = set(), set(), [], []
    for key, old in zip(keys, case["functions"], strict=True):
        state, code = states[key], old["id"]
        ref = state["signatureRef"] or {}
        if (
            old.get("signatureDie") != ref.get("die")
            or ref
            and old["cu"] != ref["cu"]
            or old.get("declarationDie") != (state["declaration"] or {}).get("die")
        ):
            raise ValueError("S1 and S2 signature identity differ")
        wait = graph["pendingFunctions"].get("func:" + key)
        pending[wait["reason"] if wait else "outside-pending-set"] += 1
        if not old.get("pending") and wait:
            entered[code] = {"from": old["primary"], "to": wait["detail"]}
        if old.get("pending") and not wait:
            left.append(code)
        if not wait and key in blocked and state["implementation"] == "pending":
            outside[code] = blocked[key]
        if wait:
            details[wait["detail"]] += 1
            if wait["reason"] == "offline-body-unavailable" and (
                state["status"] != "confirmed" or state["implementation"] != "pending"
            ):
                raise ValueError("body-only status lacks a confirmed declaration")
        if old.get("ownDeclaration", old["primary"]) == "offline-body-unavailable":
            before.add(code)
        if state["status"] != "confirmed":
            if state["owner"]:
                unresolved[state["reason"]] += 1
                remaining[old["primary"]] += 1
            continue
        proof = probes[state["version"]]
        if state["probeObjectSha256"] != proof["probeObjectSha256"] or not state["identity"]:
            raise ValueError("missing target signature evidence")
        if not state["owner"]:
            if not any(
                c.get("key") == key and c["kind"] == "function-abi" and c["ok"] for c in proof["checks"]
            ):
                raise ValueError("unmeasured free function")
            free.append(code)
            continue
        checks = {c["kind"] for c in proof["checks"] if c["ok"] and c.get("type") == state["owner"]}
        if not {"sizeof", "alignof"} <= checks or (
            state["role"] == "method"
            and not any(
                c.get("key") == key and c["kind"] == "member-abi" and c["ok"] for c in proof["checks"]
            )
        ):
            raise ValueError("unmeasured member")
        if state.get("opaqueSlot"):
            if "opaque-span" not in checks:
                raise ValueError("unmeasured slot")
            slots.append(code)
        after.add(code)
        if code not in before:
            changed[old["primary"]].append(code)
    milestones = metrics["milestones"]
    return {
        "id": case["id"],
        "functions": len(keys),
        "memberEntries": sum(bool(state["owner"]) for state in states.values()),
        "s1ConfirmedMembers": sorted(before),
        "s2ConfirmedMembers": sorted(after),
        "newByS1Primary": dict(changed),
        "lost": sorted(before - after),
        "confirmedOnOpaqueRecord": slots,
        "confirmedFree": free,
        "unconfirmedMembers": dict(unresolved),
        "pending": dict(pending),
        "pendingDetail": dict(details),
        "unconfirmedMembersByS1Primary": dict(remaining),
        "enteredPending": entered,
        "leftPending": left,
        "blockedOutsidePending": outside,
        "headerTrials": [{"accepted": row["ok"], "checks": row["checks"]} for row in headers],
        "implementation": dict(Counter(r["implementation"] for r in states.values())),
        "status": result["status"],
        "firstNonPlaceholderLink": "firstNonPlaceholderLink" in milestones,
        "initializerOnlyFallback": "initializerOnlyFallback" in milestones,
        "nominatedObjects": delivery["candidateObjects"],
        "delivery": dict(delivered),
        "modelCalls": metrics["modelCalls"],
    }


def report(runs):
    pins = RESULTS / "m6-p2-fixup/inputs.json"
    baseline = RESULTS / "m6-p3/s1-blockers.json"
    previous = read(baseline)
    if digest(pins) != previous["inputsSha256"]:
        raise ValueError("pinned inputs differ from S1")
    cases = [
        summarize(case, pin, runs)
        for case, pin in zip(previous["cases"], read(pins)["suites"]["fresh"], strict=True)
        if case["profile"] == "blink"
    ]
    return {
        "schema": 1,
        "source": "fresh-known-elf",
        "scheduler": "graph",
        "mode": "evidence",
        "s1Sha256": digest(baseline),
        "cases": cases,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(report(args.runs), ensure_ascii=False, indent=2))
