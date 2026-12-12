"""Job-local append-only measurements. Snapshots never count graph events or cached replies."""

from collections import Counter
import json
import os
from threading import Lock
from time import time
from uuid import uuid4

_lock = Lock()
FIELDS = ("modelCalls", "totalTokens", "compileTrials", "elapsedSeconds", "frozenRegressions",
          "inputTokens", "outputTokens", "cachedInputTokens", "unknownUsageCalls",
          "frozenRegressionTrials", "localTrials", "localAccepted", "linkOnlyTrials", "reusedFrontendErrors")


def enabled():
    return os.environ.get("SO2SRC_TOOL_FIRST", "1") != "0"


def token_counts(i, o, c=0):
    if not all(type(n) is int and n >= 0 for n in (i, o, c)) or c > i:
        return None
    return dict(inputTokens=i, outputTokens=o, cachedInputTokens=c)


def usage(stdout):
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
        if receipt is None:
            return None
        counts.update(receipt)
    return dict(counts) or None


def append(path, entry):
    # Multiple functions and flag probes can complete on different threads.
    with _lock, path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(entry, ensure_ascii=False) + "\n")


def record(work, kind, **details):
    if work is not None:
        append(work / "activity.jsonl", dict(kind=kind, time=time(), **details))


def begin(work):
    work.mkdir(parents=True, exist_ok=True)
    # Isolate an unterminated tail left by a killed worker before appending
    # more records. Keep all completed records and the original start time.
    for name in ("activity.jsonl", "model-calls.jsonl"):
        path = work / name
        if path.is_file() and path.stat().st_size:
            with path.open("ab+") as stream:
                stream.seek(-1, 2)
                if stream.read(1) != b"\n":
                    stream.write(b"\n")
    record(work, "start", toolFirst=enabled())


def request_id(log_path):
    key = uuid4().hex
    if log_path:
        record(log_path.parent, "model", requestId=key)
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


def snapshot(work, *, finish=False):
    activity = list(_rows(work / "activity.jsonl"))
    starts = [r for r in activity if r.get("kind") == "start"]
    if not starts:
        return None  # Historical jobs did not record trials or an accurate start.
    first = starts[0]
    calls = {r["requestId"]: None for r in activity if r.get("kind") == "model"}
    for n, row in enumerate(_rows(work / "model-calls.jsonl")):
        calls[row.get("requestId", n)] = row.get("usage")
    counts = Counter(r.get("kind") for r in activity)
    known = [v for v in calls.values() if v is not None]
    missing = len(calls) - len(known)
    tokens = {k: sum(v[k] for v in known) for k in ("inputTokens", "outputTokens", "cachedInputTokens")}
    broken = [r for r in activity if r.get("kind") == "frozen"]
    elapsed = round(max(0, time() - first["time"]), 3)
    total = tokens["inputTokens"] + tokens["outputTokens"]
    result = dict(schema=1, toolFirst=first["toolFirst"], modelCalls=len(calls),
                  totalTokens=None if missing else total, reportedTokens=total, **tokens,
                  unknownUsageCalls=missing, elapsedSeconds=elapsed,
                  compileTrials=counts["object"] + counts["full"], linkOnlyTrials=counts["link"],
                  reusedFrontendErrors=counts["reusedFrontendError"],
                  frozenRegressions=sum(len(r["functions"]) for r in broken),
                  frozenRegressionTrials=len(broken), localTrials=counts["localTrial"],
                  localAccepted=counts["localAccepted"])
    if finish:
        tmp = work / "metrics.json.new"
        tmp.write_text(json.dumps(result, indent=2))
        tmp.replace(work / "metrics.json")
    return result


def read(work):
    path = work / "metrics.json"
    return json.loads(path.read_text()) if path.is_file() else snapshot(work)


def aggregate(rows):
    items = [r["metrics"] for r in rows if r.get("metrics")]
    totals = {"measuredLibraries": len(items)}
    for k in (*FIELDS, "reportedTokens"):
        values = [m.get(k) for m in items]
        totals[k] = (round(sum(values), 3) if len(items) == len(rows) and None not in values else None)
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
