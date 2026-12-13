"""Bounded, two-sided local repairs. Missing evidence escalates to a complete definition."""
from elftools.common.exceptions import ELFError

import function_repair as functions
import model_agent
import project_layout
import run_metrics
from synthesis import subtree_anchors, subtree_ast
from synthesis.action_ledger import writes

MAX_PATCHES = 2
LONG_FUNCTION = 500
MANY_CALLS = 20


def eligible(row):
    obj = row.get("object", {})
    alignment = obj.get("alignment", {})
    return bool(obj and not row.get("object_exact") and
                (row.get("originalInstructions", 0) > LONG_FUNCTION
                 or alignment.get("originalCalls", 0) >= MANY_CALLS or
                 alignment.get("originalBlocks", 0) >= 12 and alignment.get("pairedBlocks", 0) >= 4))


def _reject(job, name, action, why, **details):
    action.finish("rejected", why, **details)
    run_metrics.schedule(job.work, "subtree-rejected", turn=job.turn, function=name, actionKey=action.key,
                         reason=why, **details)


def attempt(job, name):
    if (name not in job.mapping["functions"] or name not in job.evidence or not eligible(job.rows[name])
            or name in job.blocked_interfaces or job.rounds.get(name, 0) >= functions.FUNCTION_ROUNDS):
        return
    info = job.graph["entities"]["func:" + name]
    tu = next(t for t in job.project if t["source"] == info["tu"])
    record = dict(comparison=run_metrics.identity(job.rows[name]), key=name,
                  originalInstructions=job.rows[name].get("originalInstructions"), issues=job.issues)
    with job.ledger.action("locate-subtree", [name], record, job.raw,
                           verification=dict(translationUnits=[tu["source"]], relink=False)) as action:
        if not action:
            return
        job.requests.confirm()
        try:
            window = subtree_anchors.locate(job, name)
            edit = subtree_ast.select(job, name, window)
        except (KeyError, ValueError, ELFError) as exc:
            action.finish("escalated", str(exc)[:512], fallback="repair-function")
            return
        job.requests.confirm()
        record.update(binding=edit["binding"], locks=edit["locks"],
                      pairedPrefix=window["prefix"], pairedSuffix=window["suffix"],
                      columns=edit["columns"], candidateVersion=window["version"],
                      pcWindow={k: window[k] for k in ("original", "candidate")})
        if job.offline:
            action.finish("blocked", "no-provider-in-evidence-mode", editableSubtree=edit["binding"])
            return
        action.finish("located", editableSubtree=edit["binding"])
    feedback, seen = {}, set()
    for attempt_no in range(1, MAX_PATCHES + 1):
        if job.rounds.get(name, 0) >= functions.FUNCTION_ROUNDS:
            break
        cause = dict(record, counterexample=feedback)
        with job.ledger.action("repair-subtree", [name], cause, job.raw, model=True,
                               verification=dict(translationUnits=[tu["source"]], relink=True,
                                                 recheck="all-frozen-and-paired-blocks")) as action:
            if not action:
                return
            job.rounds[name] = job.rounds.get(name, 0) + 1
            action.details.update(proposal=attempt_no)
            try:
                answer, call = job.requests.subtree(name, job.evidence[name], tu["language"], window, edit, feedback)
                job.calls.setdefault("subtree", []).append(call)
                fingerprint = run_metrics.identity(answer)
                action.details.update(replySha256=fingerprint)
                if fingerprint in seen:
                    _reject(job, name, action, "duplicate-subtree")
                    break
                seen.add(fingerprint)
                source = subtree_ast.replace(job, edit, answer)
                action.details.update(writeSet=writes(job.raw, source))
                def inspect(folder, report):
                    measured = next(r for r in report["units"] if r.get("key") == name)
                    action.details.update(trialQuality=functions.quality(measured))
                    subtree_anchors.confirm(job, name, folder, window)
                report, error = job.trials.measure(source, job.config, target=name, action=action, inspect=inspect)
                if report and job.acceptable(report, [name]):
                    return job.commit(source, report, [name], "局部 AST 子树修订", action,
                                      subtree=dict(binding=edit["binding"], locks=edit["locks"],
                                                   actionKey=action.key, verifiedAnchors=True))
                reason = (error or {}).get("reason", "subtree-no-improvement")
            except model_agent.ModelUnavailable as exc:
                _reject(job, name, action, str(exc)[:512])
                break
            except (ValueError, ELFError) as exc:
                job.requests.confirm()
                reason = str(exc)[:512]
            feedback = dict(reason=reason, previousReply=action.details.get("replySha256"))
            _reject(job, name, action, reason, snapshotSha256=project_layout.fingerprint(job.raw))
    run_metrics.schedule(job.work, "subtree-escalation", function=name, turn=job.turn, fallback="repair-function")
