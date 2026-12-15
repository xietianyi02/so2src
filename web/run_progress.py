"""Read-only workbench progress. Forecast only the scope the samples cover."""

from contextlib import closing
from datetime import datetime
from functools import lru_cache
import json
from statistics import mean
from time import time

import run_metrics
import source_batches


def _timestamp(value):
    return datetime.fromisoformat(value).timestamp()


@lru_cache(maxsize=8)
def _legacy_plan(work):
    """A worker already running at upgrade has no sourceProgress records."""
    index = json.loads((work / "index.json").read_text())
    if len(index["translationUnits"]) != 1:
        return None
    tu = index["translationUnits"][0]
    units = {int(u["address"], 16): u for u in json.loads((work / "evidence.json").read_text())}
    groups = source_batches.partition([units[a] for a in tu["addresses"] if a in units])
    # assemble() handles compiler-generated startup definitions in the shared header.
    sizes = [sum(not source_batches.compiler_init(u["name"]) for u in group) for group in groups]
    return dict(file=tu["source"], sizes=[s for s in sizes if s])


def _source_plan(work, started, calls):
    steps = [
        r
        for r in run_metrics._rows(work / "activity.jsonl")
        if r.get("kind") == "sourceProgress" and r["time"] >= started
    ]
    if steps:
        row = steps[-1]
        if calls and calls[-1].get("time", 0) > row["time"] and calls[-1].get("file") != row.get("file"):
            return None
        return dict(file=row.get("file"), completed=row["completed"], sizes=row["sizes"], since=row["time"])
    if any(c.get("phase") in ("interface", "definitions") for c in calls):
        try:
            plan = _legacy_plan(work)
            if plan is not None:
                times = [p.stat().st_mtime for p in (work / "source-checkpoints").glob("*.json")]
                completed = sum(t >= started for t in times)
                return dict(
                    plan,
                    completed=min(completed, len(plan["sizes"]) + 1),
                    since=max([started, *times]),
                    inferred=True,
                )
        except (ValueError, KeyError, OSError):
            pass  # No trustworthy plan for this archive.
    return None


def previous_pace(plan, previous, now):
    """For a repeat of a single file, measure the previous pass from the same step."""
    model_call = previous["payload"].get("modelCall") or {}
    units = model_call.get("translationUnits") or [model_call]
    if len(units) != 1 or units[0].get("file") != plan["file"] or units[0].get("batches") != len(plan["sizes"]):
        return None
    if plan["completed"] >= len(plan["sizes"]) + 1:
        return None
    begun = _timestamp(previous["started"])
    end = _timestamp(previous["finished"])
    # Anchor at the first call of each definition batch. Validation retries can
    # repeat the same addresses. Without unambiguous boundaries, use live pace.
    starts = [begun]
    seen = set()
    for r in units[0].get("requests", []):
        if r.get("phase") != "definitions" or not r.get("started") or not r.get("addresses"):
            continue
        key = tuple(r["addresses"])
        if key not in seen:
            starts.append(_timestamp(r["started"]))
            seen.add(key)
    if len(starts) != len(plan["sizes"]) + 1:
        return None
    anchor = starts[plan["completed"]]
    elapsed = max(0, now - plan["since"])
    remaining = max(0, end - anchor - elapsed)
    return dict(scope="previous", turn=previous["turn"], lowSeconds=remaining, highSeconds=remaining)


def source_forecast(plan, calls, now):
    """Give a throughput scenario, not a made-up fraction of the full search budget."""
    remaining = len(plan["sizes"]) + 1 - plan["completed"]
    if remaining <= 0:
        return None
    receipts = [c for c in calls if c.get("state") == "done" and c.get("elapsedSeconds", 0) > 0]
    phase = "definitions" if plan["completed"] else "interface"
    samples = [c["elapsedSeconds"] for c in receipts if c.get("phase") == phase]
    if not samples or (len(samples) < 2 and phase == "interface"):
        return None
    # One accepted step takes 1–5 lookup requests without retries. Durations can
    # be very skewed. Show the actual range too, instead of implying confidence.
    typical = mean(samples)
    active = next((c for c in reversed(calls) if c.get("state") == "pending"), {})
    lookup = active.get("lookupRound", 1)
    elapsed = max(0, now - active.get("time", now))
    return dict(
        scope="file",
        phase=phase,
        samples=len(samples),
        meanSeconds=typical,
        maxSeconds=max(samples),
        lowSeconds=max(0, remaining * typical - elapsed),
        highSeconds=max(0, (remaining * 5 - lookup + 1) * typical - elapsed),
    )


def historical_forecast(store, stage, turn, elapsed, evidence, calls):
    """Compare remaining wall time at this stage, not total times of shorter runs."""
    count = evidence.get("selected")
    kind = evidence.get("toolchain", {}).get("kind")
    model = next((c.get("model") for c in reversed(calls) if c.get("model")), None)
    if not count or not kind or not model:
        return None
    with closing(store.connect()) as db:
        rows = db.execute(
            """
            SELECT j.id, j.changed, e.started, json_extract(f.payload,'$.selected'),
                   json_extract(f.payload,'$.toolchain.kind')
            FROM jobs j JOIN events e ON e.job=j.id JOIN events f ON f.job=j.id
            WHERE j.state IN ('passed','partial') AND e.stage=? AND e.turn=?
              AND e.finished IS NOT NULL AND f.stage='evidence'
            ORDER BY j.changed DESC LIMIT 60""",
            (stage, turn),
        ).fetchall()
    rest = []
    for key, end, start, size, toolchain in rows:
        if not size or not count / 2 <= size <= 2 * count or toolchain != kind:
            continue
        # Ignore older runs that did not log calls, including offline runs
        # whose time budget cannot be identified.
        folder = store.path.parent / "runs" / key
        if not (folder / "metrics.json").is_file():
            continue
        other = next(run_metrics._rows(folder / "model-calls.jsonl"), {})
        if other.get("model") != model or other.get("provider") != calls[0].get("provider"):
            continue
        duration = _timestamp(end) - _timestamp(start)
        if duration > elapsed:
            rest.append(duration - elapsed)
    if len(rest) < 2:
        return None
    return dict(scope="job", samples=len(rest), lowSeconds=min(rest), highSeconds=max(rest))


def measured_work(work, started, now):
    """Count completed variants, not compiler launches (one variant may retry)."""
    plan = None
    done = 0
    for row in run_metrics._rows(work / "activity.jsonl"):
        if row.get("time", 0) < started:
            continue
        if row["kind"] == "workPlan":
            plan, done = row, 0
        elif row["kind"] == "workDone":
            done += 1
    if not plan or not plan["total"] or done > plan["total"]:
        return None
    total = plan["total"]
    result = dict(scope=plan["scope"], completed=done, total=total)
    if 2 <= done < total:
        result["seconds"] = max(0, now - plan["time"]) * (total - done) / done
    return result


def evidence_progress(work):
    try:
        return json.loads((work / "evidence-progress.json").read_text())
    except (OSError, ValueError):
        return None


def _evidence_costs(work, evidence):
    """Keep interrupted attempts separate. An unfinished interval has no duration."""
    intervals = []
    previous = None
    attempt = 0
    for row in run_metrics._rows(work / "evidence-steps.jsonl"):
        label = row.get("label")
        if not isinstance(label, str) or not isinstance(row.get("updated"), (int, float)):
            previous = None
            continue
        if (not previous or label == "等待取证进程"
                or label == "索引 ELF 符号" and previous["label"] != "等待取证进程"):
            attempt += 1
        else:
            seconds = row.get("previousSeconds", row["updated"] - previous["updated"])
            if isinstance(seconds, (int, float)) and seconds >= 0:
                intervals.append(dict(label=previous["label"], seconds=round(seconds, 3), attempt=attempt))
        previous = row
    writes = dict(evidence.get("evidenceWrites") or {})
    if previous and not writes:
        # A failed job can have complete artifacts without a final stage payload.
        for name in ("index.json", "init-evidence.json", "function-evidence.json", "analysis-evidence.json",
                     "dependency-graph.json", "declaration-plan.json", "evidence.json"):
            try:
                writes[name] = dict(bytes=(work / name).stat().st_size)
            except OSError:
                continue
    return dict(intervals=intervals, attempts=attempt, writes=writes)


def describe(store, work, job):
    now = time()
    events = job["events"]
    event = next((e for e in reversed(events) if not e["finished"]), None)
    running = job["state"] == "running"
    metrics = job.get("metrics") or {}
    calls = metrics.get("requests", [])
    evidence = next((e["payload"] for e in events if e["stage"] == "evidence" and e["finished"]), {})
    last = next(
        (
            e
            for e in reversed(events)
            if e["stage"] == "verify" and e["finished"] and "originalInstructions" in e["payload"]
        ),
        None,
    )
    progress = dict(
        now=now,
        functions=evidence.get("selected"),
        recovered=evidence.get("recovered"),
        turn=max((e["turn"] for e in events), default=0),
        evidenceCosts=_evidence_costs(work, evidence),
    )
    if last:
        verification = last["payload"]
        progress["lastCheck"] = dict(
            turn=last["turn"], matched=verification["instructions"], total=verification["originalInstructions"]
        )
    if not running or not event:
        return progress
    turn = event["turn"]
    started = _timestamp(event["started"])
    elapsed = max(0, now - started)
    progress.update(stageStarted=started, turn=turn)
    if event["stage"] == "evidence":
        progress["evidence"] = evidence_progress(work)
        return progress
    if event["stage"] == "source" and (work / "slice-progress.json").exists():
        # A partial scope has no comparable whole-library ETA.
        progress["work"] = measured_work(work, started, now)
        progress["estimate"] = None
        return progress
    progress["estimate"] = historical_forecast(store, event["stage"], turn, elapsed, evidence, calls)
    if event["stage"] in ("source", "compile"):
        progress["work"] = measured_work(work, started, now)
    if event["stage"] == "source" and not progress["work"]:
        current = [c for c in calls if c.get("time", 0) >= started]
        plan = _source_plan(work, started, current)
        if plan:
            progress["source"] = plan
            previous = next(
                (
                    e
                    for e in reversed(events)
                    if e["stage"] == "source" and e["finished"] and e["turn"] < turn and e["payload"].get("sha256")
                ),
                None,
            )
            if previous:
                progress["previousSourceSeconds"] = _timestamp(previous["finished"]) - _timestamp(
                    previous["started"]
                )
                if not progress["estimate"]:
                    progress["estimate"] = previous_pace(plan, previous, now)
            if not progress["estimate"]:
                progress["estimate"] = source_forecast(plan, current, now)
    return progress
