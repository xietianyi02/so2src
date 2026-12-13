"""Versioned search actions. Neither a decision nor a digest is a delivery proof."""
from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
import json
from time import monotonic

import project_layout
import run_metrics
from run_metrics import identity

RULE = "m6-p2.3"


def ranges(source):
    return [dict(file=p, span=[0, len(source[p])], sha256=d) for p, d in sorted(project_layout.versions(source).items())]


def writes(old, new):
    """Intervals refer to pre-edit bytes. Preserve both hashes for insertions and deletions."""
    result = []
    for path in sorted(old.keys() | new.keys()):
        if old.get(path) == new.get(path):
            continue
        a, b = old.get(path, b""), new.get(path, b"")
        prefix = 0
        while prefix < min(len(a), len(b)) and a[prefix] == b[prefix]:
            prefix += 1
        x, y = len(a), len(b)
        while x > prefix and y > prefix and a[x-1] == b[y-1]:
            x -= 1
            y -= 1
        result.append(dict(file=path, span=[prefix, x], newSpan=[prefix, y],
                           sha256=sha256(a).hexdigest(), afterSha256=sha256(b).hexdigest()))
    return result


def action_inputs(kind, scope, diff, source, toolchain, flags, dependencies):
    return dict(ruleVersion=RULE, actionKind=kind, targetScope=scope, diffDigest=identity(diff),
                sourceAndInterfaceSha256=project_layout.fingerprint(source),
                toolchainSha256=identity(toolchain), compileLinkFlagsSha256=identity(flags),
                headersAndDepsSha256=identity(dependencies))


def _rows(path, offset):
    if path.is_file():
        with path.open("rb") as f:
            f.seek(offset)
            for line in f:
                try:
                    yield json.loads(line)
                except ValueError:
                    continue


class Costs:
    """A serial action owns only the requests and executions since its start."""
    def __init__(self, work):
        self.start = monotonic()
        self.files = [(p, p.stat().st_size if p.is_file() else 0)
                      for p in (work / "activity.jsonl", work / "model-calls.jsonl")]

    def read(self):
        events, receipts = (list(_rows(p, offset)) for p, offset in self.files)
        issued = {v["requestId"] for v in events if v.get("kind") == "model"}
        calls = {v.get("requestId", i): v.get("usage") for i, v in enumerate(receipts)}
        usages = [r for r in calls.values() if isinstance(r, dict)
                  and run_metrics.token_counts(r.get("inputTokens"), r.get("outputTokens"), r.get("cachedInputTokens", 0))]
        total = len(issued | calls.keys())
        counts = {k: sum(r.get(k, 0) for r in usages) for k in ("inputTokens", "outputTokens", "cachedInputTokens")}
        counts["totalTokens"] = counts["inputTokens"] + counts["outputTokens"] if len(usages) == total else None
        # Isolation replays have their own attempt count. Their real TU
        # outputs and successful links still belong to this action.
        build = run_metrics._totals(events, [])
        measured = {k: build[k] for k in ("compileTrials", "linkOnlyTrials", "preprocessTrials", "replayTrials",
                                         "compiledUnits", "preprocessedUnits", "successfulLinks", "failedActions",
                                         "headerChecks")}
        return dict(modelCalls=total, unknownUsageCalls=total - len(usages), **counts, **measured,
                    linkTrials=sum(v["kind"] in ("link", "full") for v in events),
                    elapsedSeconds=round(monotonic() - self.start, 6))


@dataclass
class Action:
    key: str
    outcome: str = "rejected"
    reason: object = "no-improvement"
    details: dict = field(default_factory=dict)

    def finish(self, outcome, reason=None, **details):
        self.outcome, self.reason = outcome, reason
        self.details.update(details)


class Ledger:
    def __init__(self, work, turn, toolchain, flags, dependencies, *, restore=True):
        self.work, self.turn = work, turn
        self.toolchain, self.flags, self.dependencies = toolchain, flags, dependencies
        self.seen = {r["actionKey"] for r in run_metrics._rows(work / "schedule.jsonl")
                     if r.get("event") == "action" and r.get("ruleVersion") == RULE
                     and r.get("outcome") not in ("interrupted", "duplicate")} if restore else set()

    @contextmanager
    def action(self, kind, scope, evidence, source, *, trial=None, config=None, verification=None, model=False,
               diff=None, repeat=False, dependencies=None):
        version = action_inputs(kind, scope, evidence if diff is None else diff, source, self.toolchain, self.flags,
                                self.dependencies if dependencies is None else dependencies)
        key = identity(version)
        scope_check = verification if verification is not None else dict(functions=scope, relink=True)
        update = Action(key)
        cost = Costs(self.work)
        estimate = dict(modelCalls=int(model), inputTokens=5000 if model else 0,
                        compileTrials=len(scope_check.get("translationUnits", ())) or 1,
                        linkTrials=int(scope_check.get("relink", False)))
        duplicate = not repeat and key in self.seen
        self.seen.add(key)
        try:
            if duplicate:
                update.finish("duplicate", "same-evidence-and-inputs")
            yield None if duplicate else update
        except BaseException as exc:
            update.finish("rejected" if isinstance(exc, ValueError) else "interrupted", str(exc)[:800])
            raise
        finally:
            details = update.details
            details.setdefault("writeSet", writes(source, trial) if trial is not None else [])
            if config is not None:
                details["proposedConfigurationSha256"] = identity(config)
            details.setdefault("verificationScope", scope_check)
            run_metrics.schedule(self.work, "action", turn=self.turn, **version, actionKey=key,
                                 triggerEvidence=evidence, readSet=ranges(source), estimatedCost=estimate,
                                 actualCost=cost.read(), outcome=update.outcome, rejectionReason=update.reason, **details)
