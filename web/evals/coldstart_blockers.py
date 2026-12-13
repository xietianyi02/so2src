"""Offline, per-definition diagnosis of authenticated graph cold starts. Never grants delivery credit."""

import argparse
import itertools
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from elftools.elf.elffile import ELFFile

sys.path[:0] = [str(p) for p in Path(__file__).resolve().parents[:2]]
import dwarf_header_gen as layout
import known_inputs
import project_layout
import source_batches
from executor import Runner
from forensics import dwarf
from receipts import WEB, digest, read, save
from synthesis import abi_probe, declarations, graph_objects

BASELINE = WEB.parent / "results/m6-p2-fixup"
OUTPUT = WEB.parent / "results/m6-p3"


def link_state(milestones, pending, missing, fallback):
    if fallback or "initializerOnlyFallback" in milestones:
        return "initializer-only-fallback"
    if not pending and missing == 0 and milestones.get("firstNonPlaceholderLink") is not None:
        return "non-placeholder-link"
    return "incomplete"


def link_evidence(job):
    pending = job.graph["pendingFunctions"]
    missing = len(job.report.get("partialGraph", {}).get("missing", []))
    init = any(e["stage"] == "initializer-candidate" for e in job.report["events"])
    if (missing, init) != (job.baseline["missingDefinitions"], job.baseline["initializerOnlyFallback"]):
        raise ValueError("inconsistent fallback evidence")
    milestones = job.metrics["milestones"]
    return {
        "status": link_state(milestones, pending, missing, init),
        "firstNonPlaceholderLink": milestones.get("firstNonPlaceholderLink") is not None,
        "missingDefinitions": missing,
        "pending": len(pending),
        "initializerOnlyFallback": init,
    }


def delivery(job):
    if "project.zip" not in job.baseline["artifacts"]:
        if job.baseline["deliveredObjects"]:
            raise ValueError("missing delivery archive")
        return {}
    with ZipFile(job.folder / "project.zip") as archive:
        if "boundaries.json" not in archive.namelist():
            return {}
        data = json.loads(archive.read("boundaries.json"))
    receipt = job.baseline["external"]["project"]
    count = sum(row["status"] == "EXACT_OBJECT" for row in data["functions"])
    if (
        data["originalSha256"] != job.case["originalSha256"]
        or receipt["zipSha256"] != job.baseline["artifacts"]["project.zip"]
        or count != job.baseline["deliveredObjects"]
        or count
        and (not receipt["accepted"] or count != receipt["exactObjects"])
    ):
        raise ValueError("wrong boundaries")
    return {row["key"]: row for row in data["functions"]}


class RecordedLayouts(layout.TargetLayouts):
    """Reuse the authenticated per-DIE header decisions, never reclassify types by spelling.

    Replay the production resolver in CU order. Require an identical visible record inventory
    before diagnosing a dropped field. Source of truth for closure is the archived, compiled header.
    """

    def __init__(self, cu, profile, manifest):
        layout.LayoutTypes.__init__(self, "so2src_")
        self.profile = profile
        self.records, self.nested = {}, {}
        self.origins = {r["die"]: r for k in ("systemTypes", "unprovenSystemTypes") for r in manifest[k]}
        self.unproven = {r["die"]: r for r in manifest["unprovenSystemTypes"]}
        self.includes, self.probes, self.missing = {}, [], {}
        for die in cu.iter_DIEs():
            if die.tag in layout.RECORDS | {"DW_TAG_enumeration_type"} and layout.attribute(die, "byte_size"):
                self.resolve(die)
        if self.manifest(cu)["types"] != manifest["types"]:
            raise ValueError("cannot replay original record decisions")


def probe(job, tu, records):
    """No drafts or placeholder bodies. Compile the unchanged header and measure its target layout."""
    plan = [dict(t, initializersOnly=True) for t in job.info["translationUnits"]]
    source = project_layout.snapshot(plan, ["" for _ in plan])
    flags = list(job.profile.get("cflags", []))
    if not job.profile.get("flagsKnown") and not any(f.startswith("-O") for f in flags):
        flags.append("-O2")
    runner = Runner.__new__(Runner)
    with TemporaryDirectory() as td:
        work = Path(td).resolve()
        path = work / "interface"
        path.mkdir()
        project_layout.materialize(path, source, plan)
        logs = runner.build_files(
            path,
            "",
            "-O2",
            tu["language"],
            profile=job.profile,
            flags=flags,
            stage="object",
            project=plan,
            target_object=tu["object"],
            measurement_phase="interface",
            metrics_dir=work,
        )
        syntax = logs[-1]["code"] == 0
        index = (
            declarations.index(path, source, tu, dict(job.profile, selectedFlags=flags)) if syntax else None
        )
        abi = abi_probe.measure(runner, work, source, tu, plan, job.profile, flags, job.graph, records)
    checks = defaultdict(set)
    for item in abi["checks"]:
        if item.get("ok"):
            checks[item["type"]].add(item["kind"])
    verified = {k for k, v in checks.items() if {"sizeof", "alignof"} <= v} if abi["ok"] else set()
    evidence = {
        "cu": tu.get("cuOffset"),
        "syntax": syntax,
        "indexed": index is not None,
        "abi": abi["ok"],
        "checks": len(abi["checks"]),
        "probeErrors": sorted({r["kind"] for r in abi["errors"]}),
    }
    return index, verified, evidence


INDIRECT = {"DW_TAG_reference_type", "DW_TAG_rvalue_reference_type", "DW_TAG_pointer_type"}
BODY = "offline-body-unavailable"
BROKEN = "declaration-or-layout-broken"
DROPPED = "record-dropped-unproven-field"
CLOSED = "closed-record-missing-method"
SYSTEM = "unproven-system-type-in-signature"


def cause(die, mechanism, **evidence):
    return {"mechanism": mechanism, **dwarf.ref(die), **evidence}


def type_issue(layouts, typ):
    """Follow aliases to the first unavailable provider. A checked public alias is sufficient."""
    visited = set()
    mode = "value"
    while typ and typ.offset not in visited:
        visited.add(typ.offset)
        if typ.offset in layouts.unproven:
            return cause(typ, "unproven-system-type", use=mode, reason=layouts.unproven[typ.offset]["reason"])
        if layouts.system(typ):
            return None
        if typ.tag in INDIRECT and mode == "value":
            mode = "pointer" if typ.tag == "DW_TAG_pointer_type" else "reference"
        if typ.tag not in layout.QUALIFIERS | INDIRECT | {"DW_TAG_array_type"}:
            break
        typ = dwarf.target(typ)
    if not typ:
        return None
    if typ.tag in layout.RECORDS:
        if not layouts.name(typ):
            return cause(
                typ,
                "template-record-name" if dwarf.template_arguments(typ) else "unrenderable-record-name",
                use=mode,
            )
        if mode == "value" and not layouts.resolve(typ):
            return cause(
                typ,
                "incomplete-record" if layout.attribute(typ, "declaration") else "unresolved-record-layout",
                use=mode,
            )
    return None


def slot(owner, member):
    """Bound a possible replacement interval, not a claim about access, alignment or ABI."""
    size = layout.attribute(owner, "byte_size")
    if (
        owner.tag == "DW_TAG_union_type"
        or member.tag != "DW_TAG_member"
        or not size
        or layout.attribute(member, "artificial")
    ):
        return None
    offsets = {}
    for other in owner.iter_children():
        if other.tag == "DW_TAG_inheritance":
            return None
        if other.tag != "DW_TAG_member" or layout.attribute(other, "declaration"):
            continue
        start = layout.attribute(other, "data_member_location")
        if (
            type(start) is not int
            or not 0 <= start < size
            or start in offsets
            or any(
                layout.attribute(other, k) is not None for k in ("bit_size", "bit_offset", "data_bit_offset")
            )
        ):
            return None
        offsets[start] = other
    boundaries = sorted(offsets) + [size]
    for start, end in itertools.pairwise(boundaries):
        field = offsets[start]
        target = dwarf.target(field)
        if target:
            width, _ = layout.TargetLayouts._dimensions(target)
            if width and start + width > end:
                return None
    left = layout.attribute(member, "data_member_location")
    if left not in offsets:
        return None
    return [left, min(b for b in boundaries if b > left)]


def record_issues(owner, layouts):
    """Mirror the emission gates in their evaluation order, then inventory *all* missing fields."""
    if layout.attribute(owner, "declaration") or not layout.attribute(owner, "byte_size"):
        return "record-incomplete", [cause(owner, "incomplete-record")]
    if not layouts.name(owner):
        return "record-name-unrenderable", [type_issue(layouts, owner)]
    if owner.get_parent().tag in layout.RECORDS and not layouts.resolve(owner.get_parent()):
        return "enclosing-record-unavailable", [cause(owner.get_parent(), "missing-enclosing-record")]
    issues = []
    for part in owner.iter_children():
        base = part.tag == "DW_TAG_inheritance"
        if not base and (
            part.tag != "DW_TAG_member"
            or layout.attribute(part, "artificial")
            or layout.attribute(part, "declaration")
        ):
            continue
        if layouts.target(part):
            continue
        typ = dwarf.target(part)
        failure = type_issue(layouts, typ) or cause(typ or part, "unresolved-field-type")
        failure.update(memberDie=part.offset, kind="base" if base else "field", opaqueSpan=slot(owner, part))
        if not base:
            failure["private"] = (
                layout.attribute(part, "accessibility", 3 if owner.tag == "DW_TAG_class_type" else 1) == 3
            )
        issues.append(failure)
    if issues:
        return DROPPED, issues
    for method in owner.iter_children():
        if (
            method.tag == "DW_TAG_subprogram"
            and layout.attribute(method, "virtuality")
            and not (layout.attribute(method, "artificial") or layouts.method(method, layout.spelling(owner)))
        ):
            return "record-virtual-signature", [cause(method, "unrenderable-virtual-method")]
    return "record-layout-unresolved", [cause(owner, "record-emission-failed")]


def signature_issues(decl, layouts):
    issues = []
    for param in [decl, *decl.iter_children()]:
        if param != decl and (
            param.tag != "DW_TAG_formal_parameter" or layout.attribute(param, "artificial")
        ):
            continue
        typ = dwarf.target(param)
        issue = type_issue(layouts, typ)
        if issue:
            issues.append(
                dict(issue, position="return" if param == decl else "parameter", parameterDie=param.offset)
            )
        elif typ and not layouts.signature_type(typ):
            issues.append(cause(typ, "signature-type-unrenderable", parameterDie=param.offset))
    return issues


def match_declaration(n, index):
    symbols = {n["name"], *n["aliases"]}
    sig = n.get("signature", {})
    mapped = dwarf.lifetime_symbols(sig.get("linkage"), sig.get("role"), declaration=True)
    if (mapped and not symbols <= mapped) or (not mapped and len(symbols) > 1):
        return "ambiguous"
    if not index:
        return "unindexed"
    matches = {
        (r["symbol"], r["type"], r["kind"])
        for rows in index["functions"].values()
        for r in rows
        if declarations.source_names(r) & symbols
    }
    if len(matches) > 1:
        return "ambiguous"
    return "matched" if matches else "absent"


def member(n, decl, layouts, index, verified, pending):
    owner = decl.get_parent()
    if owner.tag not in layout.RECORDS or n["memberOf"] != "type:" + dwarf.uid(owner):
        return "ambiguous-linkage", [], {}
    match = match_declaration(n, index)
    project = layouts.system(owner) is None
    emitted = owner.offset in layouts.records
    closed = emitted and project and index is not None and dwarf.qualified(owner) in index["records"]
    details = {
        "ownerDie": owner.offset,
        "closed": closed,
        "prototype": match,
        "ownerAbi": n["memberOf"] in verified,
        "systemOwner": not project,
    }
    if match == "ambiguous":
        return "ambiguous-linkage", [], details
    sig = signature_issues(decl, layouts)
    if project and not emitted:
        kind, issues = record_issues(owner, layouts)
        return kind, [*issues, *sig], details
    if closed and match == "absent":
        name = layout.spelling(decl)
        if dwarf.template_arguments(decl):
            reason = "template-method-name"
        elif name.startswith("operator"):
            reason = "operator-or-conversion"
        elif not layouts.method(decl, layout.spelling(owner)):
            reason = "signature-unrenderable"
        else:
            reason = "prototype-identity-mismatch"
        details["omission"] = reason
        return CLOSED, sig or [cause(decl, reason)], details
    if any(issue["mechanism"] == "unproven-system-type" for issue in sig):
        return SYSTEM, sig, details
    if not project:
        return "system-member-unresolved", sig or [cause(decl, "system-template-member")], details
    if sig:
        return "signature-type-unresolved", sig, details
    if not closed or match != "matched" or not details["ownerAbi"]:
        return "skeleton-unverified", [cause(owner, "incomplete-skeleton-evidence")], details
    if pending in {"unresolved-member-declaration", "no-offline-source", "no-offline-evidence"}:
        return BODY, [], details
    return pending or "unclassified", [], details


def diagnostics(job):
    rows = defaultdict(list)
    for line, raw in enumerate((job.folder / "schedule.jsonl").read_text().splitlines(), 1):
        entry = json.loads(raw)
        if entry["event"] != "blocked":
            continue
        feedback = entry.get("diagnostic") or {}
        primary = feedback.get("primary", {})
        for key in entry["functions"]:
            rows[key].append(
                {
                    "line": line,
                    "reason": entry["reason"],
                    "diagnostic": primary.get("reason"),
                    "providers": feedback.get("providers", []),
                }
            )
    return rows


def classify(n, di, layouts, index, verified, pending, schedule, state, link, conflicts):
    """Keep the direct declaration verdict independent of propagated, draft and link failures."""
    detail = pending.get("detail")
    ref = n.get("signatureRef")
    proof = {}
    decl = None
    if ref:
        die = di.get_DIE_from_refaddr(ref["die"])
        decl = list(dwarf.chain(die))[-1]
        if dwarf.ref(die) != {k: ref[k] for k in ("cu", "die")} or decl.tag != "DW_TAG_subprogram":
            raise ValueError("wrong signature origin")
        proof.update(signatureDie=die.offset, declarationDie=decl.offset, role=dwarf.role(decl))
    if state in ("EXACT_OBJECT", "EXACT_LIBRARY"):
        return "delivered", [], proof
    if source_batches.compiler_init(n["name"]):
        return (
            ("initializer-only-fallback" if link["initializerOnlyFallback"] else "initializer-unresolved"),
            [],
            proof,
        )
    if "ambiguous-signature" in conflicts or (n["aliases"] and not ref):
        return "ambiguous-linkage", [], proof
    if n.get("memberOf"):
        if not decl or layouts is None:
            return "no-dwarf-linkage-signature", [], proof
        kind, issues, evidence = member(n, decl, layouts, index, verified, detail)
        return kind, issues, proof | evidence
    hard = {p for row in schedule if row["reason"] == "unresolved-hard-layout" for p in row["providers"]}
    if hard:
        issues = []
        for key in sorted(hard):
            if not key.startswith("type:"):
                raise ValueError("unknown layout provider")
            typ = di.get_DIE_from_refaddr(int(key.split(":")[-1], 16))
            mechanism = (
                "emitted-enum-not-in-type-inventory"
                if layouts and typ.tag == "DW_TAG_enumeration_type" and typ.offset in layouts.definitions
                else "hard-provider-unavailable"
            )
            issues.append(cause(typ, mechanism))
        return "unresolved-hard-layout", issues, proof
    if detail == "no-dwarf-linkage-signature" or (not ref and detail == "interface-identity"):
        return "no-dwarf-linkage-signature", [], proof
    if decl and layouts:
        issues = signature_issues(decl, layouts)
        if issues:
            return (
                (
                    SYSTEM
                    if any(a["mechanism"] == "unproven-system-type" for a in issues)
                    else "signature-type-unresolved"
                ),
                issues,
                proof,
            )
    if detail:
        return detail, [], proof
    if schedule and schedule[-1]["reason"] == "definition-compile":
        return "definition-compile", [], proof
    return ("object-or-delivery-mismatch" if state else "unclassified"), [], proof


def impact(graph, keys, ids):
    providers = {"func:" + k for k in keys}
    users = graph_objects.dependents(graph, keys, declarations=True).keys() - keys
    callers = {
        e["to"]
        for e in graph["edges"]
        if e["from"] in providers
        and e["kind"] in ("call", "tail-jump")
        and e["confidence"] in ("confirmed", "preemptible")
    }
    return {
        "direct": sorted(ids[k] for k in keys),
        "callers": sorted(ids[k] for k in users if "func:" + k in callers),
        "downstream": sorted(ids[k] for k in users),
    }


def group_roots(graph, rows, ids, case):
    """Count each user once per cause. Multiple causes can share the same reverse closure."""
    direct = defaultdict(set)
    for key, row in rows.items():
        for issue in row["issues"]:
            direct[(issue["cu"], issue["die"], issue["mechanism"])].add(key)
    impacted = defaultdict(set)
    uncertain = set()
    roots = []
    by_id = {r["id"]: r for r in rows.values()}
    for num, ((cu, die, mechanism), keys) in enumerate(sorted(direct.items()), 1):
        root_id = f"{case}.R{num:03}"
        scope = impact(graph, keys, ids)
        if all(rows[k]["primary"] in {"system-member-unresolved", "skeleton-unverified"} for k in keys):
            uncertain.add(root_id)
        for fid in scope["direct"] + scope["downstream"]:
            impacted[fid].add(root_id)
        roots.append(
            {
                "root": root_id,
                "cu": cu,
                "die": die,
                "mechanism": mechanism,
                **scope,
            }
        )
    for fid, row in by_id.items():
        row["roots"] = sorted(impacted[fid])
        kind = row["primary"]
        if kind == BODY:
            row["ownDeclaration"] = BODY
            if impacted[fid]:
                row["primary"] = (
                    "upstream-declaration-unverified"
                    if impacted[fid] <= uncertain
                    else "upstream-declaration-blocked"
                )
        if row["issues"] and kind not in {
            "system-member-unresolved",
            "skeleton-unverified",
            "unresolved-hard-layout",
        }:
            row["status"] = BROKEN
        elif row["primary"].startswith("upstream-"):
            row["status"] = row["primary"]
        elif kind in {
            "ambiguous-linkage",
            "no-dwarf-linkage-signature",
            "system-member-unresolved",
            "skeleton-unverified",
            "unclassified",
        }:
            row["status"] = "unresolved"
        else:
            row["status"] = kind
    for item in roots:
        # This is a graph estimate of clearing the declaration gate, never a predicted object score.
        affected = sorted(item["direct"] + item["downstream"])
        item["affectedCount"] = len(affected)
        item["soleBlocker"] = [
            fid
            for fid in affected
            if item["root"] not in uncertain
            and by_id[fid]["roots"] == [item["root"]]
            and by_id[fid]["status"] in {BROKEN, "unresolved-hard-layout", "upstream-declaration-blocked"}
        ]
        item["unlockCount"] = len(item["soleBlocker"])
    return roots


def record_summary(rows):
    """One entry per dropped class, even if every method hits the same field."""
    owners = {}
    for row in rows.values():
        if row["primary"] != DROPPED:
            continue
        key = row["cu"], row["ownerDie"]
        fields = [a for a in row["issues"] if a.get("kind") == "field"]
        bases = [a for a in row["issues"] if a.get("kind") == "base"]
        owners.setdefault(
            key,
            {
                "cu": key[0],
                "die": key[1],
                "methods": [],
                "bases": len(bases),
                "fields": len(fields),
                "boundedPrivateFields": sum(a["private"] and a["bounded"] for a in fields),
            },
        )["methods"].append(row["id"])
    return list(owners.values())


def analyze(job, case):
    link = link_evidence(job)
    statuses = delivery(job)
    schedule = diagnostics(job)
    graph = job.graph
    keys = [u.get("key", u["name"]) for u in job.info["units"]]
    ids = {k: f"{case}.F{i:03}" for i, k in enumerate(keys, 1)}
    if len(ids) != len(keys) or set(ids) != {
        n["key"] for n in graph["entities"].values() if n["id"].startswith("func:")
    }:
        raise ValueError("non-bijective original inventory")
    rows, probes = {}, []
    with job.original.open("rb") as fp:
        elf = ELFFile(fp)
        di = elf.get_dwarf_info(follow_links=False) if elf.has_dwarf_info(strict=True) else None
        for tu in job.info["translationUnits"]:
            file = tu["source"]
            nodes = [
                graph["entities"]["func:" + k] for k in keys if graph["entities"]["func:" + k]["tu"] == file
            ]
            layouts, index, verified = None, None, set()
            if di and file in job.units and any(n["id"] in graph["pendingFunctions"] for n in nodes):
                cu = di.get_CU_at(tu["cuOffset"])
                manifest = job.units[file]
                layouts = RecordedLayouts(cu, dict(job.profile, language=tu["language"]), manifest)
                index, verified, evidence = probe(job, tu, manifest["types"])
                evidence.update(
                    recordCount=len(manifest["types"]),
                    measuredRecords=len(verified),
                    unprovenSystemTypes=len(layouts.unproven),
                )
                probes.append(evidence)
            for n in nodes:
                key = n["key"]
                pending = graph["pendingFunctions"].get(n["id"], {})
                conflicts = {c["reason"] for c in graph["conflicts"] if c["entity"] == n["id"]}
                kind, issues, evidence = classify(
                    n,
                    di,
                    layouts,
                    index,
                    verified,
                    pending,
                    schedule[key],
                    statuses.get(key, {}).get("status"),
                    link,
                    conflicts,
                )
                diag = [
                    {k: v for k, v in item.items() if k != "providers" and v is not None}
                    for item in schedule[key]
                ]
                # Publish DIE references and mechanism labels, never field byte ranges or private names.
                for issue in issues:
                    if "opaqueSpan" in issue:
                        issue["bounded"] = issue.pop("opaqueSpan") is not None
                rows[key] = {
                    "id": ids[key],
                    "cu": n.get("cu"),
                    "primary": kind,
                    "pending": pending.get("detail"),
                    "delivery": statuses.get(key, {}).get("status"),
                    "boundaryReason": statuses.get(key, {}).get("blocker"),
                    "diagnostics": diag,
                    "issues": issues,
                    **evidence,
                }
                if pending.get("root") and pending["root"] != key:
                    rows[key]["pendingRoot"] = ids[pending["root"]]
                if conflicts:
                    rows[key]["conflicts"] = sorted(conflicts)
    if set(rows) != set(ids) or sum(bool(row["pending"]) for row in rows.values()) != link["pending"]:
        raise ValueError("incomplete attribution")
    roots = group_roots(graph, rows, ids, case)
    by_category = defaultdict(set)
    for k, row in rows.items():
        if row["issues"]:
            by_category[row["primary"]].add(k)
    return {
        "id": case,
        "profile": job.profile["kind"],
        "result": job.baseline["status"],
        "link": link,
        "probes": probes,
        "droppedRecords": record_summary(rows),
        "categoryImpact": {kind: impact(graph, group, ids) for kind, group in sorted(by_category.items())},
        "functions": [rows[k] for k in keys],
    }, roots


def summarize(cases):
    functions = [f for c in cases for f in c["functions"]]
    records = [record for c in cases for record in c["droppedRecords"]]
    single = [r for r in records if not r["bases"] and r["fields"] == r["boundedPrivateFields"] == 1]

    def counts(items):
        return dict(sorted(Counter(items).items()))

    return {
        "libraries": len(cases),
        "functions": len(functions),
        "pending": sum(c["link"]["pending"] for c in cases),
        "links": counts(c["link"]["status"] for c in cases),
        "primary": counts(f["primary"] for f in functions),
        "byPending": counts(f["primary"] for f in functions if f["pending"]),
        "verifiedOwnDeclarationWithoutBody": sum(f.get("ownDeclaration") == BODY for f in functions),
        "recordLoss": {
            "records": len(records),
            "bases": sum(r["bases"] for r in records),
            "methodsWithMissingBase": sum(len(r["methods"]) for r in records if r["bases"]),
            "fields": sum(r["fields"] for r in records),
            "boundedPrivateFields": sum(r["boundedPrivateFields"] for r in records),
            "singleBoundedPrivateFieldRecords": len(single),
            "singleBoundedPrivateFieldMethods": sum(len(r["methods"]) for r in single),
        },
        "status": counts(f["status"] for f in functions),
    }


def run(runs, root):
    cases, roots = [], []
    for i, args in enumerate(known_inputs.inputs(BASELINE), 1):
        job = known_inputs.load(runs, root, *args)
        case, causes = analyze(job, f"K{i:02}")
        cases.append(case)
        roots.extend(causes)
        print(case["id"], summarize([case])["primary"], flush=True)
    roots.sort(key=lambda row: (-row["unlockCount"], -row["affectedCount"], row["root"]))
    return {
        "schema": 1,
        "source": "m6-p2-fixup/fresh.graph",
        "freshSha256": digest(BASELINE / "fresh.json"),
        "inputsSha256": digest(BASELINE / "inputs.json"),
        "modelCalls": 0,
        "summary": summarize(cases),
        "blink": summarize([c for c in cases if c["profile"] == "blink"]),
        "roots": roots,
        "cases": cases,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True, help="retained runs/fresh")
    parser.add_argument("--stage", type=Path, help="retain a new, known-only sysroot for regression")
    parser.add_argument("--out", type=Path, default=OUTPUT / "s1-blockers.json")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        root = (args.stage or Path(tmp) / "sysroot").resolve()
        runs = args.runs.resolve()
        known_inputs.stage(BASELINE, runs, root, read(OUTPUT / "seal.json")["environment"])
        save(args.out, run(runs, root))
