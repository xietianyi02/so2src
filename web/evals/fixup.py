"""Compare two sealed offline matrices. Optionally isolate old, hash-identified candidates again."""
import argparse
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from receipts import WEB, compare, digest, environment, external, extract, identity, pick, read, save
from offline_matrix import production
import elf_verify
from verifier import delivery


def require(value, message):
    if not value:
        raise ValueError(message)


def conflicts(baseline):
    for suite in read(baseline / "inputs.json")["suites"]:
        data = read(baseline / (suite + ".json"))
        for row in data["cases"]:
            for mode in data["totals"]:
                case = row[mode]
                checks = case.get("schedule", {}).get("prechecks", ())
                if (case.get("delivery", {}).get("referenceOnly") and case.get("candidateObjects")
                        and any(p.get("loadTraps") for p in checks)):
                    yield suite, row["input"], mode, case


def replay(run, case):
    """No search, compiler option selection, saved object or prior object verdict."""
    work = run / read(run / "receipt.json")["folder"]
    original = work / "original.so"
    archive = work / "candidate.zip"
    for name in ("candidate.zip", "index.json", "project.zip"):
        require(digest(work / name) == case["artifacts"][name], "baseline artifact mismatch " + name)
    expected = case["external"]["candidate"]
    require(digest(original) == expected["originalSha256"], "original mismatch")
    env = environment(work / "dependencies")
    with TemporaryDirectory() as temp:
        root = Path(temp)
        source, build, isolated, check = (root / name for name in ("source", "build", "isolated", "check"))
        extract(archive, source)
        candidate = external("verify_candidate.py", original, source, env=env)
        require(dict(candidate, zipSha256=digest(archive)) == expected, "candidate changed")
        fresh = external("rebuild.py", "--source", source, "--out", build, env=env)
        require(fresh["network"] is False and fresh["sha256"] == case["selectedElfSha256"], "different candidate ELF")
        info = read(work / "index.json")
        report = elf_verify.compare_with_functions(original, build / "candidate.so", info["units"],
                                                   object_path=build / "candidate.o")
        result = delivery.export(original, source, isolated, info, report, env)
        require(result["candidateObjects"] == candidate["exact"] and not result["wholeLibrary"],
                "candidate scope changed")
        proof = external("verify_boundaries.py", original, isolated, env=env)
        final = external("rebuild.py", "--source", isolated, "--out", check, env=env)
        require(proof["network"] is False and final["network"] is False and final["sha256"] == proof["sha256"]
                and result["exact"] == proof["exactObjects"], "unconfirmed delivery")
        independent = compare(original, check / "candidate.so", root, env)
        return dict(selectedAttempt=case["selectedAttempt"], previous=case["delivery"], candidate=expected,
                    candidateNetwork=fresh["network"], isolationRounds=result["isolationRounds"],
                    loadTraps=result["loadTraps"], blockers=dict(Counter(r["blocker"] for r in result["demotions"])),
                    manifestSha256=digest(isolated / "build-manifest.json"), external=proof, independent=independent)


def isolate_old(baseline, runs):
    cases = [dict(suite=s, input=n, mode=m, **replay(runs / s / n / m, c)) for s, n, m, c in conflicts(baseline)]
    require(cases, "no archived startup conflict")
    return dict(schema=1, mode="isolate-existing-candidate", modulesSha256=identity(production()), cases=cases)


def check_retry(old, item):
    """Bind the two rebuilds to the archived precheck, including its original ET_REL slots."""
    first, last = item["isolationRounds"][-2:]
    selected = last["selected"]
    reused = last["reusedBarriers"]
    require(selected and selected == sorted(set(selected)) == first["selected"] == last["proved"]
            and not first.get("proved") and not last.get("refused")
            and first["network"] is False and last["network"] is False and first["sha256"] != last["sha256"]
            and reused and first["retryWithExistingBarriers"] == sorted(reused)
            and first["refused"] == old["delivery"]["error"], "startup retry changed scope")
    blockers = dict(old["delivery"]["blockers"])
    require(blockers.pop("ISOLATION_FAILED", None) == len(selected) and blockers == item["blockers"],
            "startup retry changed withdrawals")
    conflicts = [failure for check in old["schedule"]["prechecks"] for failure in check.get("loadTraps", [])]
    for obj, barrier in reused.items():
        original = [f for f in conflicts if f["object"] == obj and f.get("reason") == "LOAD_TRAP_CONFLICT"
                    and f.get("objectSha256") == barrier["objectBefore"] and f["file"] == barrier["file"]
                    and barrier["key"] in f["affectedProviders"]]
        require(original and all(f["slots"] == original[0]["slots"] for f in original), "different startup input")
        existing, extra, confirmed = (barrier[k] for k in ("existing", "synthetic", "confirmed"))
        slots = original[0]["slots"]
        pure = [s for s in slots if s["pureTrap"]]
        fields = ("section", "offset", "target", "symbols", "pureTrap")
        require(len(pure) == 2 and all(pick(s, *fields) in pure for s in (existing, extra))
                and existing["target"] != extra["target"] and extra["array"] == ".init_array"
                and extra["symbols"] != existing["symbols"], "different startup registrations")
        retained = [pick(s, "symbols", "pureTrap") for s in slots if s != pick(extra, *fields)]
        require([pick(s, "symbols", "pureTrap") for s in barrier["retained"]] == retained
                and [s for s in barrier["retained"] if s["pureTrap"]] ==
                [pick(existing, "array", "symbols", "pureTrap")], "different retained registrations")
        require(obj in item["loadTraps"] and barrier["key"] not in selected and barrier["linked"] is True
                and existing["symbols"] == confirmed["symbols"] == [barrier["symbol"]]
                and existing["array"] == confirmed["array"] and confirmed["pureTrap"] is True
                and existing["target"][2] == confirmed["target"][2] > 0
                and barrier["objectBefore"] != barrier["objectAfter"], "unconfirmed startup barrier")


def check_barriers(baseline, receipt):
    require(receipt["modulesSha256"] == identity(production()), "different isolator version")
    expected = {(s, n, m): c for s, n, m, c in conflicts(baseline)}
    require(expected, "no archived startup conflict")
    for item in receipt["cases"]:
        old = expected.pop((item["suite"], item["input"], item["mode"]))
        candidate, proof, independent = item["candidate"], item["external"], item["independent"]
        require(candidate == old["external"]["candidate"] and item["previous"] == old["delivery"]
                and item["selectedAttempt"] == old["selectedAttempt"] and item["candidateNetwork"] is False,
                "different startup control")
        check_retry(old, item)
        last = item["isolationRounds"][-1]
        require(proof["network"] is False and last["sha256"] == proof["sha256"] == independent["rebuiltSha256"]
                and candidate["originalSha256"] == independent["originalSha256"] and proof["total"] == candidate["total"]
                and proof["exactObjects"] == len(last["proved"])
                and len(last["proved"]) + sum(item["blockers"].values()) == candidate["exact"], "startup scope")
    require(not expected, "missing startup controls")


def summary(run):
    return dict(**pick(run, "status", "abiEqual", "candidateObjects", "deliveredObjects",
                       "matchedInstructions", "originalInstructions", "firstBuiltElfSha256", "selectedElfSha256"),
                **pick(run["metrics"], "localTrials", "localAccepted", "compileTrials", "linkOnlyTrials"))


def comparison(baseline, current):
    for line in (baseline / "SHA256SUMS").read_text().splitlines():
        sha, name = line.split()
        require(Path(name).name == name and digest(baseline / name) == sha, "baseline ledger changed")
    require(digest(baseline / "inputs.json") == digest(current / "inputs.json"), "different manifest")
    sources, cases = {}, []
    for suite in read(current / "inputs.json")["suites"]:
        path = suite + ".json"
        before, after = read(baseline / path), read(current / path)
        sources[suite] = dict(before=digest(baseline / path), after=digest(current / path))
        require(before["totals"].keys() == after["totals"].keys(), "different evaluation modes")
        for a, b in zip(before["cases"], after["cases"], strict=True):
            fields = ("input", "originalSha256", "draftSha256", "functions")
            require(pick(a, *fields) == pick(b, *fields), "different library or draft")
            row = dict(suite=suite, **pick(a, *fields), runs={})
            for mode in after["totals"]:
                old, new = a[mode], b[mode]
                require(old["profile"] == new["profile"] and old["dependencies"] == new["dependencies"]
                        and old["metrics"]["modelCalls"] == new["metrics"]["modelCalls"] == 0,
                        "changed profile, dependencies or model budget")
                if old["originalInstructions"] is not None and new["originalInstructions"] is not None:
                    require(old["originalInstructions"] == new["originalInstructions"], "different denominator")
                if mode == "graph-paired":
                    require(a["pairedFirstElfEqual"] and b["pairedFirstElfEqual"]
                            and old["compiledFiles"] == new["compiledFiles"]
                            and old["firstBuiltElfSha256"] == new["firstBuiltElfSha256"], "unpaired comparison")
                if mode == "legacy":
                    require(all(old.get(k) == new.get(k) for k in
                            ("status", "selectedElfSha256", "candidateObjects", "deliveredObjects",
                             "matchedInstructions", "firstBuiltElfSha256")), "different legacy outcome")
                row["runs"][mode] = dict(before=summary(old), after=summary(new))
            cases.append(row)
    return dict(schema=1, beforeLedgerSha256=digest(baseline / "SHA256SUMS"), sources=sources,
                jobs=sum(len(c["runs"]) for c in cases), cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--baseline", type=Path, default=WEB.parent / "results/m6-p2")
    parser.add_argument("--old-runs", type=Path, help="Rebuild archived startup conflicts instead of comparing matrices")
    args = parser.parse_args()
    if args.old_runs:
        data = isolate_old(args.baseline, args.old_runs)
        check_barriers(args.baseline, data)
        save(args.folder / "barriers.json", data)
    else:
        save(args.folder / "comparison.json", comparison(args.baseline, args.folder))
