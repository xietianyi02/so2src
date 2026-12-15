"""Durable admission for one reconstruction job. Never use estimated context cost as usage."""

import fcntl
import json
import os
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import run_metrics

FILE = "model-budget.json"
CEILINGS = {"maxModelCalls": 256, "maxRawTokens": 1_800_000}
HTTP_OUTPUT = 16_384
CLI_OUTPUT = 32_768


class Stop(RuntimeError):
    """Propagate through provider retry loops to the snapshot/partial-delivery boundary."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__("模型请求已熔断 · " + reason)


def limits():
    result = {}
    for name, env in (
        ("maxModelCalls", "SO2SRC_MAX_MODEL_CALLS"),
        ("maxRawTokens", "SO2SRC_MAX_RAW_TOKENS"),
    ):
        value = int(os.environ.get(env, CEILINGS[name]))
        if not 0 <= value <= CEILINGS[name]:
            raise ValueError(f"{env} 超出单作业上限")
        result[name] = value
    return result


def _positive(value):
    return type(value) is int and value > 0


def cli_ceiling(model):
    """The CLI window bounds a request, it does not measure its cost."""
    home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex"))
    try:
        catalog = json.loads((home / "models_cache.json").read_bytes())
        (row,) = [r for r in catalog["models"] if r["slug"] == model]
        bound = row["max_context_window"]
        if _positive(bound) and _positive(row["context_window"]) and bound >= row["context_window"]:
            return bound
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def http_envelope(body):
    # Byte fallback is conservative for the complete serialized text/schema.
    # Reserve additional space for protocol framing, never divide by a mean
    # bytes/token ratio or subtract a cache prediction.
    return len(json.dumps(body, ensure_ascii=True).encode()) + 4096


def _raw(data):
    return sum(row["rawTokens"] or 0 for row in data["requests"].values())


REFILLABLE = {"maxModelCalls", "maxRawTokens", "insufficient-raw-tokens"}


def _usage(data):
    grant = data.get("grant", {})
    return len(data["requests"]) - grant.get("calls", 0), _raw(data) - grant.get("tokens", 0)


def _reason(data):
    if data["stop"]:
        return data["stop"]
    if any(row["rawTokens"] is None for row in data["requests"].values()):
        return "unknown-usage"
    calls, tokens = _usage(data)
    if calls >= data["limits"]["maxModelCalls"]:
        return "maxModelCalls"
    if tokens >= data["limits"]["maxRawTokens"]:
        return "maxRawTokens"


def _load(path):
    try:
        data = json.loads(path.read_bytes())
        caps = data["limits"]
        if data["schema"] != 1 or any(
            type(caps[k]) is not int or not 0 <= caps[k] <= ceiling for k, ceiling in CEILINGS.items()
        ):
            raise ValueError
        if not isinstance(data["requests"], dict) or (
            data["stop"] is not None and (not isinstance(data["stop"], str) or not data["stop"])
        ):
            raise ValueError
        for key, row in data["requests"].items():
            if "slice" in row and ("grant" not in data or not _positive(row["slice"])):
                raise ValueError
            # Pre-split CLI entries already charged an entire context. Keep
            # their original reservations intact when resuming a job.
            legacy = row["joint"] and "contextWindow" not in row
            if (
                not key
                or type(row["joint"]) is not bool
                or not all(_positive(row[k]) for k in ("inputBound", "outputBound", "reserved"))
                or row["reserved"] != row["outputBound"] + (0 if legacy else row["inputBound"])
                or legacy and row["inputBound"] >= row["outputBound"]
                or row["joint"] and not legacy and (
                    not _positive(row["contextWindow"]) or row["reserved"] > row["contextWindow"]
                    or row["outputBound"] != CLI_OUTPUT
                )
                or row["rawTokens"] is not None
                and not _positive(row["rawTokens"])
            ):
                raise ValueError
        if "grant" in data:
            grant = data["grant"]
            if any(type(data["jobLimits"][k]) is not int or not caps[k] <= data["jobLimits"][k] <= limit
                   for k, limit in CEILINGS.items()):
                raise ValueError
            if not isinstance(grant, dict) or not _positive(grant["sequence"]):
                raise ValueError
            calls, tokens = grant["calls"], grant["tokens"]
            rows = list(data["requests"].values())
            if (type(calls) is not int or type(tokens) is not int or not 0 <= calls <= len(rows)
                    or tokens != sum(r["rawTokens"] or 0 for r in rows[:calls])
                    or any(r.get("slice", 0) >= grant["sequence"] for r in rows[:calls])
                    or any(r.get("slice") != grant["sequence"] for r in rows[calls:])):
                raise ValueError
        return data
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise Stop("invalid-budget-ledger") from exc


@contextmanager
def _transaction(work, *, create=False):
    path = work / FILE
    with (work / "model-budget.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if create and not path.exists():
            data = {"schema": 1, "limits": limits(), "requests": {}, "stop": None}
        else:
            data = _load(path)
        yield data
        tmp = path.with_suffix(".new")
        with tmp.open("w") as stream:
            json.dump(data, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        tmp.replace(path)


def _reconcile(work, data):
    # A receipt is not a reservation. Missing history, an interrupted call
    # or conflicting duplicate IDs cannot buy another request on restart.
    seen = {}
    for file in ("activity.jsonl", "model-calls.jsonl"):
        path = work / file
        if not path.exists():
            continue
        with path.open("rb") as stream:
            for line in stream:
                row = json.loads(line)
                if file == "activity.jsonl" and row["kind"] != "model":
                    continue
                key = row["requestId"]
                if key not in data["requests"] or seen.setdefault((file, key), row) != row:
                    raise ValueError
                if file == "model-calls.jsonl":
                    usage = row["usage"]
                    if not run_metrics.token_counts(
                        usage["inputTokens"],
                        usage["outputTokens"],
                        usage.get("cachedInputTokens", 0),
                    ):
                        raise ValueError
                    if usage["inputTokens"] + usage["outputTokens"] != data["requests"][key]["rawTokens"]:
                        raise ValueError
                    start = seen["activity.jsonl", key]
                    for attr in ("provider", "model", "phase", "attempt", "lookupRound"):
                        if start[attr] != row[attr]:
                            raise ValueError
    if len(seen) != 2 * len(data["requests"]):
        raise ValueError


def begin(work, grant=None):
    """Bind limits before the first stage, including both schedulers and resumed jobs."""
    caps = limits()
    try:
        with _transaction(work, create=grant is None) as data:
            if grant:
                prior = data.get("grant", {}).get("sequence", 0)
                if prior not in (grant["sequence"], grant["sequence"] - 1):
                    raise Stop("slice-sequence-mismatch")
                if prior != grant["sequence"]:
                    if _reason(data) not in REFILLABLE | {None}:
                        raise Stop(_reason(data))
                    data["grant"] = dict(sequence=grant["sequence"], calls=len(data["requests"]), tokens=_raw(data))
                    data.setdefault("jobLimits", dict(data["limits"]))
                    data["limits"] = {k: min(grant[k], data["jobLimits"][k]) for k in caps}
                    data["stop"] = None
            elif "grant" in data:
                raise Stop("missing-slice-authorization")
            for k, cap in caps.items():
                data["limits"][k] = min(data["limits"][k], cap)
                if "jobLimits" in data:
                    data["jobLimits"][k] = min(data["jobLimits"][k], cap)
            data["stop"] = _reason(data)
            if not data["stop"]:
                try:
                    _reconcile(work, data)
                except (KeyError, ValueError, TypeError, AttributeError, OSError):
                    data["stop"] = "inconsistent-request-history"
    except Stop as exc:
        if grant or exc.reason == "missing-slice-authorization":
            raise
        # Preserve the corrupt file. reserve() will refuse dispatch while
        # offline compilation and independent delivery remain possible.
        run_metrics.schedule(work, "model-stop", reason=exc.reason)


def enabled(log_path):
    if log_path is None:
        return False
    work = log_path.parent
    # Standalone provider diagnostics have no ELF job. A missing ledger
    # in a real workspace must never silently turn into an unguarded call.
    return (work / FILE).exists() or (work / "original.so").exists()


@contextmanager
def dispatch(log_path):
    """Serialize only provider sessions of a job, including legacy repair workers.

    A waiting worker must not mistake an in-flight reservation for a crash.
    The kernel drops this lock on exit. The reservation survives a crash.
    """
    if not enabled(log_path):
        yield
        return
    work = log_path.parent
    with (work / "model-dispatch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if reason := _reason(_load(work / FILE)):
            run_metrics.schedule(work, "model-stop", reason=reason)
            raise Stop(reason)
        yield


def reserve(work, *, input_bound, output_bound, joint=False, window=None):
    key = uuid4().hex
    with _transaction(work) as data:
        reason = _reason(data)
        if not reason:
            if (
                not _positive(output_bound)
                or not _positive(input_bound)
                or joint and (not _positive(window) or output_bound != CLI_OUTPUT)
            ):
                reason = "unbounded-request"
            elif joint and input_bound + output_bound > window:
                reason = "context-window-exceeded"
            else:
                amount = input_bound + output_bound
                if _usage(data)[1] + amount > data["limits"]["maxRawTokens"]:
                    reason = "insufficient-raw-tokens"
        if reason:
            data["stop"] = reason
        else:
            row = {
                "inputBound": input_bound,
                "outputBound": output_bound,
                "joint": joint,
                "reserved": amount,
                "rawTokens": None,
            }
            if "grant" in data:
                row["slice"] = data["grant"]["sequence"]
            if joint:
                row["contextWindow"] = window
            data["requests"][key] = row
    if reason:
        run_metrics.schedule(work, "model-stop", reason=reason)
        raise Stop(reason)
    run_metrics.schedule(work, "model-reserved", requestId=key, **row)
    return key


def settle(work, entry):
    key = entry["requestId"]
    usage = entry.get("usage")
    with _transaction(work) as data:
        row = data["requests"][key]
        if row["rawTokens"] is not None:
            raise Stop("duplicate-settlement")
        reason = None
        if not usage or not _positive(usage["inputTokens"]):
            reason = "unknown-usage"
        else:
            total = row["rawTokens"] = usage["inputTokens"] + usage["outputTokens"]
            if (
                total > row["reserved"]
                or usage["inputTokens"] > row["inputBound"]
                or usage["outputTokens"] > row["outputBound"]
            ):
                reason = "provider-exceeded-reservation"
        data["stop"] = reason or _reason(data)
    run_metrics.schedule(
        work,
        "model-settled",
        requestId=key,
        rawTokens=row["rawTokens"],
        stop=data["stop"],
    )
    if reason:
        raise Stop(reason)


def summary(work):
    path = work / FILE
    if not path.is_file():
        return None
    try:
        data = _load(path)
    except Stop as exc:
        return {"stop": exc.reason}
    pending = [row for row in data["requests"].values() if row["rawTokens"] is None]
    return dict(
        **data["limits"],
        modelCalls=len(data["requests"]),
        **(dict(sliceSequence=data["grant"]["sequence"], sliceCalls=_usage(data)[0],
                sliceRawTokens=None if pending else _usage(data)[1], jobLimits=data["jobLimits"])
           if "grant" in data else {}),
        rawTokens=None if pending else _raw(data),
        unconfirmedReserved=sum(r["reserved"] for r in pending),
        stop=_reason(data),
    )
