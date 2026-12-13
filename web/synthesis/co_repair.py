"""Probe a shared definition, adapt affected old bodies once and commit one snapshot."""
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import dependency_graph
import function_repair as functions
import model_agent
import model_context
import obj_verify
import project_layout
import run_metrics
import source_batches
from source_safety import safe_source
from synthesis import abi_probe, declarations, graph_objects, shared_causes, shared_layout
from synthesis import interface_policy as policy
from synthesis.action_ledger import writes
from verifier import consumers


def _unit(job, name):
    return next(tu for tu in job.project if tu["source"] == name)


def _replace_record(job, record, answer):
    """Clamp the edit to one physical definition in a project TU or primary header."""
    file = record["file"]
    tu = _unit(job, record["tu"])
    if file not in (tu["source"], tu["header"], *tu.get("editableHeaders", ())):
        raise policy.Refused("read-only-provider")
    language = tu["language"]
    text = safe_source(answer, declarations=True, language=language, **project_layout.source_policy(job.project))
    tree = source_batches.parse(text, language)
    kind = {"STRUCT_DECL": "struct_specifier", "CLASS_DECL": "class_specifier", "UNION_DECL": "union_specifier"}
    candidates = [n for n in tree.named_children if n.type == kind.get(record["kind"])
                  and n.child_by_field_name("body") and n.child_by_field_name("name")
                  and n.child_by_field_name("name").text.decode() == record["name"]]
    if len(candidates) != 1 or tree.has_error:
        raise policy.Refused("ambiguous-record-identity")
    decl, = candidates
    if text.strip().encode().removesuffix(b";").rstrip() != decl.text:
        raise policy.Refused("outside-record-edit")
    lo, hi = record["span"]
    raw = job.raw[file]
    body = raw[lo:hi]
    if not 0 <= lo < hi <= len(raw) or body == decl.text:
        raise policy.Refused("unchanged-or-invalid-record")
    def locked(data):
        root = source_batches.parse((data + b";").decode(), language)
        return Counter(n.text for n in source_batches.descendants(root, "function_definition"))
    if locked(body) != locked(decl.text):
        raise policy.Refused("inline-body-change")
    source = dict(job.raw)
    source[file] = raw[:lo] + decl.text + raw[hi:]
    return source


def proposal(job, group):
    record = group["record"]
    file, (lo, hi) = record["file"], record["span"]
    tu = _unit(job, record["tu"])
    keys = group["targets"]
    units = [job.evidence[k] for k in keys if k in job.evidence]
    profile = dict(job.profile, cflags=job.config["flags"], language=tu["language"],
                   translationUnit=dict(file=tu["source"], typeDeclarations=job.raw[tu["header"]].decode()))
    feedback = dict(primary=dict(reason=group["reason"]), witnesses=group["evidence"])
    previous = job.raw[file][lo:hi].decode() + ";"
    request, read, _ = job.runner.generation_context(job.work, units, previous, feedback, profile)
    request.update(model_context.graph_slice(job.graph, keys, input_version=job.requests.version))
    request.update(phase="interface", action="repair-interface", functions=source_batches.catalog_for([units]),
                   editableRecord=dict(file=file, fileSha256=job.mapping["files"][file], byteSpan=[lo, hi],
                                       type=record["qualified"], kind=record["kind"]))
    job.requests.confirm()
    answer, call = model_agent.generate(request, read, log_path=job.work / "model-calls.jsonl")
    job.requests.confirm()
    job.calls[group["root"]] = call
    return _replace_record(job, record, answer)


def _probe(job, group, source, action):
    """Check each actual instantiation of the edited declaration with the target compiler."""
    probes = []
    for record in job.facts["records"].values():
        if not record["span"] or shared_causes.identity(record) != group["provider"]:
            continue
        tu = _unit(job, record["tu"])
        access, records = shared_causes.requirements(job, group, record)
        keys = [k for k in group["closure"] if job.graph["entities"]["func:" + k]["tu"] == tu["source"]]
        report = abi_probe.measure(job.runner, job.work, source, tu, job.project, job.built, job.config["flags"],
                                   job.graph, records, functions=keys, constraints=access,
                                   frame_pointer=job.state.get("framePointer", False))
        probes.append({k: report.get(k) for k in
                       ("file", "version", "ok", "checks", "errors", "probeObjectSha256", "sourceSha256")})
        action.details.update(probes=probes)
        if not report["ok"] or not report.get("probeObjectSha256") or not report["checks"]:
            raise policy.Refused("target-abi-probe")
    if not probes:
        raise policy.Refused("missing-target-abi-probe")


def _indices(job, source):
    """Reparse after every length-changing interface edit. Keep source versions local."""
    with TemporaryDirectory(dir=job.work, prefix="interface-") as tmp:
        folder = Path(tmp)
        project_layout.materialize(folder, source, job.project)
        facts = consumers.scan(folder, list(source), job.built, job.units, job.project)
        return facts, shared_causes.indices(job, folder, source, facts)


def _signatures(job, source, keys):
    _, parsed = _indices(job, source)
    symbols = {job.rows[k]["name"] for k in keys}
    return {file: declarations.signatures(index, symbols) for file, index in parsed.items()}


def _adapt(job, group, source, mapping, measured, broken):
    """One pass over the original loss list. Never request a new preamble or additional variants."""
    changes = {}
    before = project_layout.fingerprint(source)
    for key in sorted(broken):
        ref = mapping["functions"].get(key)
        if not ref or key not in job.evidence:
            raise policy.Refused("unlocated-co-repair")
        tu = _unit(job, ref["file"])
        lang = tu["language"]
        previous = functions.fragment(source, ref).decode()
        shared = functions.fragment(source, mapping["interfaces"][key]).decode()
        feedback = dict(comparison=measured[key], preChange=job.rows[key], lockedInterface=group["provider"])
        profile = dict(job.profile, language=lang, cflags=job.config["flags"],
                       translationUnit=dict(file=ref["file"], typeDeclarations=source[tu["header"]].decode()))
        request, lookup, _ = job.runner.generation_context(job.work, [job.evidence[key]], previous,
                                                          feedback, profile, shared)
        request.update(model_context.graph_slice(job.graph, [key], input_version=run_metrics.identity(
            [job.requests.version, before])))
        request.update(action="co-repair", editableDefinition=dict(ref, key=key),
                       functions=[job.evidence[key]], interfaceLocked=True)
        job.requests.confirm()
        answer, call = model_agent.generate(request, lookup, log_path=job.work / "model-calls.jsonl")
        job.requests.confirm()
        job.calls[key] = call
        safe = safe_source(answer, language=lang, **project_layout.source_policy(job.project))
        body = source_batches.definition(safe, job.rows[key]["name"], lang, set()).encode()
        if body != previous.encode():
            changes[key] = body
    if not changes:
        return source, {}
    result, _ = functions.splice(source, mapping, changes)
    old = _signatures(job, source, broken)
    new = _signatures(job, result, broken)
    if not old or old != new or any(not old.get(mapping["functions"][k]["file"], {}).get(job.rows[k]["name"])
                                    for k in broken):
        raise policy.Refused("co-repair-changed-signature")
    return result, changes


def _repaired(job, group, source, folder, report, mapping):
    """Check conflict removal on fresh compiler output. Disappearance through deletion is not a fix."""
    facts = consumers.scan(folder, list(source), job.built, job.units, job.project)
    record = group["record"]
    node = facts["records"].get(record["id"])
    if not node or node["file"] != record["file"] or node["qualified"] != record["qualified"]:
        raise policy.Refused("missing-revised-record")
    measured = policy.rows(job.units, report)
    disputed = [issue for issue in group["evidence"] if issue["reason"] == "shared-member-offset"]
    if disputed:
        with obj_verify.object_images(job.original, folder / "candidate.o", job.units) as (_, images):
            owners = {a: image for image, addresses in images for a in addresses}
            for issue in disputed:
                for ref in issue["evidenceRefs"]:
                    row = measured[ref["key"]]
                    image = owners[int(row["address"], 16)]
                    spans = image.functions[row["name"]]
                    if len(spans) != 1:
                        raise policy.Refused("ambiguous-revised-body")
                    (index, pos, length), = spans
                    accesses = graph_objects._accesses(image.data(index)[pos:pos+length], 0)
                    if not accesses or (ref["argument"], *issue["expected"]) not in accesses:
                        raise policy.Refused("unresolved-access-displacement")
    for issue in group["evidence"]:
        if issue["reason"] == "shared-member-offset":
            offset, width, _ = issue["expected"]
            if not any(field["name"] == issue["member"] and field["offset"] == offset and field["size"] == width
                       for field in node["fields"]):
                raise policy.Refused("unresolved-member-offset")
        elif issue["reason"] == "RECORD_LAYOUT_CONFLICT":
            if "dwarfLayouts" in issue:
                shared_layout.confirm(facts, issue)
            elif node["size"] != issue["dwarfSize"] or node["size"] < issue["minimum"]:
                raise policy.Refused("unresolved-layout")
        elif not set(issue["consumers"]) <= policy.proven(measured):
            raise policy.Refused("unresolved-shared-abi")
    mapping.update(functions.source_map(folder, job.units, job.info["language"]))


def _experiment(job, group, action):
    closure = set(group["closure"])
    budget = policy.limits(closure, job.frozen)
    revised = proposal(job, group)
    action.details.update(writeSet=writes(job.raw, revised))
    _probe(job, group, revised, action)
    mapping = {}

    def build(source, force=()):
        def inspect(folder, report):
            _repaired(job, group, source, folder, report, mapping)
        report, error = job.trials.measure(source, job.config, collect=True, action=action, inspect=inspect,
                                           force=force, loss_scope=closure)
        if not report:
            action.details["buildError"] = error
            raise policy.Refused(error["reason"])
        return report

    report = build(revised)
    measured = policy.rows(job.units, report)
    broken = policy.losses(job.frozen, measured, report["trial"])
    action.details.update(initialLosses=sorted(broken), coRepairRounds=0,
                          initialTrial=report["trial"], initialCandidateSha256=report["candidateSha256"])
    if len(broken) > budget["maxCoRepair"]:
        raise policy.Refused("co-repair-limit")
    locked, locations, patches = revised, dict(mapping), {}
    if broken:
        action.details["coRepairRounds"] = 1
        revised, patches = _adapt(job, group, locked, locations, measured, broken)
        # The interface is locked. Even an unchanged answer must be independently recompiled.
        report = build(revised, force=report["trial"]["scope"]["translationUnits"])
    def decide(current):
        decision = policy.decide(job.units, job.previous, current, closure=closure, targets=group["targets"],
                                 attempted=broken, probe_ok=True)
        action.details.update(verdict=decision, adapted=sorted(patches))
        if not decision["accepted"]:
            raise policy.Refused(decision["reason"])
        return decision

    verdict = decide(report)
    if discarded := set(verdict["lost"]) & patches.keys():
        # A measured loss can qualify for unfreezing. A failed adaptation
        # cannot be committed with it. Keep only individually proven changes
        # and recheck the resulting snapshot without another repair request.
        action.details.update(discardedAdaptations=sorted(discarded), adaptationVerdict=verdict,
                              adaptationCandidateSha256=report["candidateSha256"])
        patches = {key: body for key, body in patches.items() if key not in discarded}
        revised = functions.splice(locked, locations, patches)[0] if patches else locked
        report = build(revised, force=report["trial"]["scope"]["translationUnits"])
        verdict = decide(report)
        if set(verdict["lost"]) & patches.keys():
            raise policy.Refused("unproved-adaptation")
    before = project_layout.fingerprint(job.raw)
    after = project_layout.fingerprint(revised)
    event = dict(functions=verdict["lost"], root=group["root"], reason=group["reason"], beforeSha256=before,
                 afterSha256=after, deltaBytes=verdict["deltaBytes"], deltaFunctions=verdict["deltaFunctions"],
                 **budget)
    extra = dict(interfaceDecision=verdict, interfaceRoot=group["root"], requeued=verdict["lost"])
    if verdict["lost"]:
        extra["interfaceUnfrozen"] = event
        # A new input version is eligible for a new model round. Local trial
        # budgets remain job-wide and are read from activity.jsonl.
        for key in verdict["lost"]:
            job.rounds.pop(key, None)
    names = sorted(patches.keys() | set(verdict["improved"]))
    result = job.commit(revised, report, names, group["reason"], action, **extra)
    if verdict["lost"]:
        run_metrics.record(job.work, "interfaceUnfrozen", turn=job.turn, actionKey=action.key, **event)
    dependency_graph.observe(job.graph, "interface-commit", turn=job.turn, evidence=dict(
        artifact="schedule.jsonl", actionKey=action.key), decision=verdict, root=group["root"],
        removed=verdict["lost"], ready=verdict["lost"], beforeSha256=before, afterSha256=after)
    dependency_graph.save(job.work, job.graph)
    return result


def attempt(job, issues):
    for group in shared_causes.aggregate(job, issues):
        job.blocked_interfaces.update(group["targets"])
        if group["root"] in job.attempted_roots:
            continue
        job.attempted_roots.add(group["root"])
        # Evidence for a physical declaration can be rediscovered by isolation
        # under another name. Canonicalize the diff to the actual consumer rows.
        diff = dict(root=group["root"], comparison=run_metrics.identity(job.previous["units"]))
        budget = policy.limits(group["closure"], job.frozen)
        scope = dict(translationUnits=sorted({job.graph["entities"]["func:" + k]["tu"] for k in group["closure"]}),
                     recheck="all-original-functions", relink=True, **budget)
        with job.ledger.action("repair-interface", [group["root"]], group, job.raw, model=not job.offline,
                               verification=scope, diff=diff) as action:
            if not action:
                continue
            action.details.update(root=group["root"], unfreezeLimit=budget["maxUnfrozen"],
                                  coRepairLimit=budget["maxCoRepair"])
            if job.offline:
                action.finish("blocked", "no-provider-in-evidence-mode")
                continue
            try:
                return _experiment(job, group, action)
            except (ValueError, model_agent.ModelUnavailable, consumers.LibClangABIError) as exc:
                job.requests.confirm()
                broken = action.details.get("initialLosses")
                if broken and not action.details.get("buildError", {}).get("brokenFrozen"):
                    run_metrics.record(job.work, "frozen", functions=broken, turn=job.turn,
                                       phase="repair", stage="interface", reason=str(exc)[:600])
                action.finish("rejected", str(exc)[:600])
            finally:
                action.details["verificationScope"] = dict(action.details.get("verificationScope", scope), **budget)
