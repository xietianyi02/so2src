"""Job-local append-only measurements. Snapshots never count graph events or cached replies."""

from collections import Counter
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from threading import Lock
from time import time
from uuid import uuid4

_lock = Lock()
FIELDS = ("modelCalls", "totalTokens", "compileTrials", "elapsedSeconds", "frozenRegressions",
          "inputTokens", "outputTokens", "cachedInputTokens", "unknownUsageCalls",
          "frozenRegressionTrials", "localTrials", "localAccepted", "linkOnlyTrials", "reusedFrontendErrors",
          "uncachedInputTokens", "W", "interfaceUnfrozen", "preprocessTrials", "replayTrials", "fallbacks",
          "compiledUnits", "preprocessedUnits", "successfulLinks", "failedActions", "headerChecks")
PHASES = ("interface", "definitions", "local", "repair", "isolation")


def enabled():
    return os.environ.get("SO2SRC_TOOL_FIRST", "1") != "0"


def token_counts(i, o, c=0):
    if not all(type(n) is int and n >= 0 for n in (i, o, c)) or c > i:
        return None
    return dict(inputTokens=i, outputTokens=o, cachedInputTokens=c)


def usage(stdout, *, single_turn=False):
    """Codex exec --json reports cached inputs within input_tokens."""
    counts = Counter()
    for line in (stdout or "").splitlines():
        try:
            event = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(event, dict) or event.get("type") != "turn.completed":
            continue
        data = event.get("usage")
        if not isinstance(data, dict):
            return None
        i, o, c = data.get("input_tokens"), data.get("output_tokens"), data.get("cached_input_tokens", 0)
        receipt = token_counts(i, o, c)
        if (receipt is None or (counts and single_turn)
                or ("total_tokens" in data and (type(data["total_tokens"]) is not int
                                                or data["total_tokens"] != i + o))):
            return None
        counts.update(receipt)
    return dict(counts) or None


def append(path, entry):
    # Multiple functions and flag probes can complete on different threads.
    with _lock, path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(entry, ensure_ascii=False) + "\n")


def schedule(work, event, **details):
    if work is not None and (work / "schedule.jsonl").is_file():
        append(work / "schedule.jsonl", dict(schema=1, event=event, time=time(), **details))


def record(work, kind, **details):
    if work is not None:
        append(work / "activity.jsonl", dict(kind=kind, time=time(), **details))
        if kind in ("localTrial", "localAccepted", "localDecision", "frozen", "fallback", "interfaceUnfrozen"):
            schedule(work, kind, **details)


def milestone(work, name, *, turn=1, **details):
    if not (work / "schedule.jsonl").is_file():
        return
    prior = snapshot(work)
    if prior is None or name in prior["milestones"]:
        return
    costs = {key: prior[key] for key in ("elapsedSeconds", "modelCalls", "totalTokens", "uncachedInputTokens",
             "cachedInputTokens", "outputTokens", "W", "preprocessTrials", "compileTrials", "linkOnlyTrials")}
    row = dict(name=name, turn=turn, **costs, **details)
    record(work, "milestone", **row)
    schedule(work, "milestone", **row)


def begin(work):
    work.mkdir(parents=True, exist_ok=True)
    # Isolate an unterminated tail left by a killed worker before appending
    # more records. Keep all completed records and the original start time.
    for name in ("activity.jsonl", "model-calls.jsonl", "schedule.jsonl", "cluster-ledger.jsonl", "abi-probes.jsonl"):
        path = work / name
        if path.is_file() and path.stat().st_size:
            with path.open("ab+") as stream:
                stream.seek(-1, 2)
                if stream.read(1) != b"\n":
                    stream.write(b"\n")
    record(work, "start", toolFirst=enabled())


def request_id(log_path, *, reserved_id=None, **metadata):
    key = reserved_id or uuid4().hex
    if log_path:
        record(log_path.parent, "model", requestId=key, **metadata)
    return key


def _rows(path):
    if path.is_file():
        with path.open("rb") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue  # A killed writer can leave a partial final line.
                if isinstance(row, dict):
                    yield row


def identity(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def local_trials(work):
    """Charge one job-wide per-function trial budget, including resumed attempts."""
    return Counter(r["function"] for r in _rows(work / "activity.jsonl")
                   if r.get("kind") == "localTrial" and "function" in r)


def requests(work, activity, *, running):
    """Join starts with receipts, keeping interrupted requests out of the live count."""
    calls = {}
    last_start = max((i for i, r in enumerate(activity) if r.get("kind") == "start"), default=-1)
    for i, row in enumerate(activity):
        if row.get("kind") == "model" and row.get("requestId"):
            state = "pending" if running and i > last_start else "interrupted"
            calls[row["requestId"]] = dict(row, state=state)
    for n, row in enumerate(_rows(work / "model-calls.jsonl")):
        key = row.get("requestId", n)
        entry = calls.setdefault(key, {})
        entry.update(row)
        entry["state"] = "error" if row.get("error") else "done"
    for entry in calls.values():
        usage_row = entry.get("usage")
        receipt = None
        if isinstance(usage_row, dict):
            receipt = token_counts(usage_row.get("inputTokens"), usage_row.get("outputTokens"),
                                   usage_row.get("cachedInputTokens", 0))
        # Only diagnostic metadata, never the raw response or error text.
        data = {k: entry[k] for k in ("requestId", "state", "model", "provider", "phase", "file", "lookupRound",
                "attempt", "time", "started", "elapsedSeconds", "timeoutSeconds", "functions",
                "inputBytes", "anchors", "inputVersion", "budget", "action") if k in entry}
        if receipt is not None:
            uncached = receipt["inputTokens"] - receipt["cachedInputTokens"]
            data.update(receipt, uncachedInputTokens=uncached, W=uncached + 4 * receipt["outputTokens"],
                        totalTokens=receipt["inputTokens"] + receipt["outputTokens"])
        yield data


def billing_groups(calls):
    """Keep the context tier per request. Do not price a sum as one very long prompt."""
    groups = {}
    for row in calls:
        if "inputTokens" not in row:
            continue
        provider, model = row.get("provider"), row.get("model")
        long_context = row["inputTokens"] > 272_000
        key = (provider, model, long_context)
        group = groups.setdefault(key, dict(provider=provider, model=model, longContext=long_context,
                                            calls=0, uncachedInputTokens=0, cachedInputTokens=0, outputTokens=0))
        group["calls"] += 1
        group["uncachedInputTokens"] += row["inputTokens"] - row["cachedInputTokens"]
        group["cachedInputTokens"] += row["cachedInputTokens"]
        group["outputTokens"] += row["outputTokens"]
    return list(groups.values())


def _phase(row):
    phase = row.get("phase")
    if phase in PHASES:
        return phase
    if phase in ("skeleton", "abi-probe", "repair-interface"):
        return "interface"
    if row.get("kind") in ("localTrial", "localAccepted", "localDecision"):
        return "local"
    if phase in ("initializer-preamble", "subtree", "cluster") or row.get("kind") in ("frozen", "interfaceUnfrozen"):
        return "repair"
    return "definitions"


@contextmanager
def replay_trial(work, purpose, units):
    """Meter independent rebuilds at the caller. The verifier consumes no scheduling data."""
    result = {"ok": True}
    try:
        yield result
    except BaseException:
        result["ok"] = False
        raise
    finally:
        record(work, "replay", phase="isolation", purpose=purpose, units=units, ok=result["ok"])


def _totals(activity, calls):
    counts = Counter(r["kind"] for r in activity if "kind" in r)
    known = [v for v in calls if "inputTokens" in v]
    pending = sum(c["state"] == "pending" for c in calls)
    missing = len(calls) - len(known)
    tokens = {k: sum(v[k] for v in known) for k in
              ("inputTokens", "outputTokens", "cachedInputTokens", "uncachedInputTokens")}
    broken = [r for r in activity if r.get("kind") == "frozen"]
    total = tokens["inputTokens"] + tokens["outputTokens"]
    # An action can compile several TUs or stop at the first diagnostic.
    # Count launched scripts separately from completed TU outputs. Replays
    # do not inflate the legacy compileTrials or linkOnlyTrials counters.
    complete = [r for r in activity if r.get("ok") and r.get("kind") in ("execution", "replay")]
    return dict(modelCalls=len(calls), pendingCalls=pending, missingUsageCalls=missing - pending,
                atlasCalls=sum((v.get("lookupRound") or 1) > 1 for v in calls),
                retryCalls=sum((v.get("attempt") or 1) > 1 for v in calls),
                totalTokens=None if missing else total, reportedTokens=total, **tokens,
                W=None if missing else sum(v["W"] for v in known), unknownUsageCalls=missing,
                headerChecks=counts["headerProbe"], preprocessTrials=counts["preprocess"],
                compileTrials=counts["object"] + counts["full"],
                linkOnlyTrials=counts["link"], replayTrials=counts["replay"],
                preprocessedUnits=sum(r["units"] for r in complete if r.get("stage") == "preprocess"),
                compiledUnits=sum(r["units"] for r in complete if r.get("stage") != "preprocess"),
                successfulLinks=sum(r.get("stage") in ("link", "full") or r["kind"] == "replay"
                                    for r in complete),
                failedActions=sum(r.get("ok") is False and r.get("kind") in ("execution", "replay")
                                  for r in activity),
                fallbacks=counts["fallback"], interfaceUnfrozen=counts["interfaceUnfrozen"],
                reusedFrontendErrors=counts["reusedFrontendError"],
                frozenRegressions=sum(len(r["functions"]) for r in broken),
                frozenRegressionTrials=len(broken), localTrials=counts["localTrial"],
                localAccepted=counts["localAccepted"])


def snapshot(work, *, finish=False, details=False, running=True):
    activity = list(_rows(work / "activity.jsonl"))
    starts = [r for r in activity if r.get("kind") == "start"]
    if not starts:
        return None  # Historical jobs did not record trials or an accurate start.
    first = starts[0]
    calls = list(requests(work, activity, running=running and not finish))
    end = time()
    waiting, paused = 0, None
    for event in activity:
        if event.get("kind") in ("pauseAfterEvidence", "pauseAfterSlice") and paused is None:
            paused = event["time"]
        elif event.get("kind") == "start" and paused is not None:
            waiting += max(0, event["time"] - paused)
            paused = None
    if paused is not None:
        waiting += max(0, end - paused)
    elapsed = round(max(0, end - first["time"] - waiting), 3)
    result = dict(schema=2, toolFirst=first["toolFirst"], **_totals(activity, calls),
                  elapsedSeconds=elapsed, billingGroups=billing_groups(calls),
                  byPhase={phase: _totals([r for r in activity if _phase(r) == phase],
                                           [c for c in calls if _phase(c) == phase]) for phase in PHASES},
                  localOutcomes=dict(Counter(r["reason"] for r in activity if r.get("kind") == "localDecision")),
                  localOperators=dict(Counter(r.get("operator", "legacy") for r in activity
                                              if r.get("kind") == "localTrial")))
    result["milestones"] = {}
    result["interfaceUnfrozenEvents"] = [r for r in activity if r.get("kind") == "interfaceUnfrozen"]
    for r in activity:
        if r.get("kind") == "milestone":
            result["milestones"].setdefault(r["name"], {k: v for k, v in r.items() if k not in ("kind", "name")})
    result["anchorRequests"] = sum(bool(c.get("anchors")) for c in calls)
    result["anchorUses"] = sum(len(c.get("anchors", ())) for c in calls)
    if finish:
        tmp = work / "metrics.json.new"
        tmp.write_text(json.dumps(result, indent=2))
        tmp.replace(work / "metrics.json")
    if details:
        result["requests"] = calls
    return result


def read(work, *, details=False, running=True):
    path = work / "metrics.json"
    if not path.is_file():
        return snapshot(work, details=details, running=running)
    result = json.loads(path.read_text())
    # A v1 worker can finish a job after the UI has been updated. Reconstruct
    # its groups from the original receipts without modifying the saved report.
    if details or "billingGroups" not in result:
        calls = list(requests(work, list(_rows(work / "activity.jsonl")), running=False))
        if details:
            result["requests"] = calls
        if "billingGroups" not in result:
            result["billingGroups"] = billing_groups(calls)
    return result


def aggregate(rows):
    items = [r["metrics"] for r in rows if r.get("metrics")]
    totals = {"measuredLibraries": len(items)}
    for k in (*FIELDS, "reportedTokens", "anchorRequests", "anchorUses"):
        values = [m.get(k) for m in items]
        totals[k] = (round(sum(values), 3) if len(items) == len(rows) and None not in values else None)
    if items and len(items) == len(rows):
        totals["billingGroups"] = [g for m in items for g in m.get("billingGroups", [])]
        totals["pendingCalls"] = sum(m.get("pendingCalls", 0) for m in items)
        totals["missingUsageCalls"] = sum(m.get("missingUsageCalls", m.get("unknownUsageCalls", 0)) for m in items)
        if all("byPhase" in m for m in items):
            totals["byPhase"] = {}
            for phase in PHASES:
                combined = {}
                for key in _totals((), ()):
                    values = [m["byPhase"].get(phase, {}).get(key) for m in items]
                    combined[key] = sum(values) if None not in values else None
                totals["byPhase"][phase] = combined
    return totals


def deltas(rows, baseline):
    prior = {r["inputSha256"]: r for r in baseline["cases"]}
    results = []
    for row in rows:
        old = prior[row["inputSha256"]]
        before, after = old.get("metrics") or {}, row.get("metrics") or {}
        change = {k: round(after[k] - before[k], 3) if before.get(k) is not None and after.get(k) is not None
                  else None for k in FIELDS}
        results.append(dict(inputSha256=row["inputSha256"], name=row["name"], before=old["status"],
                            after=row["status"], delta=change))
    return results
