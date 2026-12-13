"""Check archived M6 receipts against their input inventory without relying on the private drafts."""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path

from collect_matrix import previous, totals
from offline_gates import ONLINE, validation_inputs
from offline_matrix import production
from receipts import WEB, digest, identity, pick, read, validate_action


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_run(suite, row, mode, event_counts):
    result = row[mode]
    key = (row["input"], mode)
    require(result["metrics"]["modelCalls"] == 0, ("offline request", key))
    if mode != "legacy":
        require(event_counts[key] == result["schedule"]["actionCount"], ("incomplete schedule", key))
    if suite == "fresh":
        require("draftSha256" not in result and result["protocolSha256"], ("draft in cold start", key))
    elif mode != "graph-paired":
        require(result["draftSha256"] == row["draftSha256"], ("draft identity", key))
    else:
        require(result["compiledFiles"] == row["legacy"]["compiledFiles"], ("unpaired control", key))
    project = result["external"].get("project", {})
    candidate = result["external"].get("candidate", {})
    require(result["deliveredObjects"] == project.get("exactObjects", 0), ("delivery mismatch", key))
    if project.get("accepted"):
        review = project["independent"]
        require(project["network"] is False and review["originalSha256"] == row["originalSha256"]
                and review["rebuiltSha256"] == project["sha256"], ("project receipt", key))
        if result["status"] == "passed":
            require(review["exact"] and review["boundariesConfirmed"] and result["delivery"]["wholeLibrary"]
                    and project["sha256"] == result["selectedElfSha256"], ("whole library", key))
    else:
        require(result["status"] != "passed" and (not project or project["rejection"]), ("invalid pass", key))
    if candidate:
        require(candidate["exact"] == result["candidateObjects"] and
                candidate["rebuiltSha256"] == result["selectedElfSha256"] and
                candidate["originalSha256"] == row["originalSha256"], ("candidate receipt", key))
    if result.get("selectedElfSha256"):
        comparison = result["differenceGroups"]
        for name in ("originalInstructions", "matchedInstructions"):
            require(sum(comparison[k][name] for k in ("initialization", "ordinary", "runtimeAndUnassigned"))
                    == result[name], ("different instruction denominator", key))
    else:
        require(result["matchedInstructions"] is None, ("instructions without a build", key))


def matrix(root, manifest, suite, stamp):
    data = read(root / (suite + ".json"))
    require(data["modulesSha256"] == stamp and data["manifestSha256"] == digest(manifest), "matrix inputs changed")
    inventory = read(manifest)
    originals = {r["input"]: r for r in inventory["suites"][suite]}
    inputs = {key: r["originalSha256"] for key, r in originals.items()}
    reference = WEB.parent / inventory["reference"] / {
        "drafts": "legacy-final.json", "first": "provider-first.json", "fresh": "graph-fresh.json"}[suite]
    require(data["referenceSha256"] == digest(reference), "changed reference")
    baseline = read(reference)
    cases = data["cases"]
    require(len(cases) == len(inputs) and {r["input"]: r["originalSha256"] for r in cases} == inputs,
            "different or missing inputs in " + suite)
    ledger = data["actionLedger"]
    path = root / (suite + "-actions.jsonl.gz")
    require(ledger["file"] == path.name and ledger["sha256"] == digest(path), "wrong action ledger")
    counts, lines = Counter(), set()
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for text in stream:
            row = json.loads(text)
            event = row["event"]
            job = (row["input"], row["run"])
            line = (*job, event["line"])
            require(line not in lines and row["input"] in inputs and row["run"] in data["totals"], line)
            lines.add(line)
            if event["event"] == "action":
                validate_action(event)
                require(event["actualCost"]["modelCalls"] == 0, "external model request")
                counts[job] += 1
    require(sum(counts.values()) == ledger["actions"] and len(lines) == ledger["records"], "missing action")
    expected = {"legacy", "graph"} | {"drafts": {"graph-paired"}, "first": {"graph-target"}}.get(suite, set())
    require(expected == data["totals"].keys(), "missing control")
    for mode in expected:
        require(totals([row[mode] for row in cases]) == data["totals"][mode], ("different totals", mode))
    for row in cases:
        original = originals[row["input"]]
        require(row["previous"] == previous(suite, baseline, original), "different previous metrics")
        require(row.get("draftSha256") == original.get("draftSha256"), "different draft")
        for mode in expected:
            check_run(suite, row, mode, counts)
        if suite == "drafts":
            for k in ("candidateObjects", "deliveredObjects", "matchedInstructions"):
                require(row["legacy"][k] >= row["previous"]["legacy"][k], ("legacy regression", row["input"], k))
    return dict(jobs=len(cases) * len(expected), actions=ledger["actions"])


def supplemental(root, manifest, tests):
    """Additional historical receipts accompany the published ledger only."""
    stages = root / "stage-tests.json"
    if stages.exists():
        rows = read(stages)["stages"]
        require([r["stage"] for r in rows] == [f"P2-S{n}" for n in range(1, 6)], "stage coverage")
        require(all(r["passed"] == len(r["tests"]) > 0 and not r["skipped"] for r in rows), "stage test counts")
        require(sorted(t for r in rows for t in r["tests"]) == tests["addedTests"], "different staged tests")
    earlier = root / "before.json"
    if not earlier.exists():
        return
    controls = read(earlier)
    require(controls["modulesSha256"] == identity(controls["modules"])
            and controls["manifestSha256"] == digest(manifest), "different intermediate inputs")
    for suite, expected in read(manifest)["suites"].items():
        prior = controls["suites"][suite]
        for a, b in zip(prior["cases"], expected, strict=True):
            require(all(a.get(k) == b.get(k) for k in ("input", "originalSha256", "draftSha256", "functions")),
                    "different intermediate case")
            require(all(a[k]["metrics"]["modelCalls"] == 0 for k in prior["totals"]), "intermediate provider call")


def check(root):
    gates = read(root / "gates.json")
    stamp = identity(production())
    require(gates["modulesSha256"] == stamp == identity(gates["modules"]), "production version differs")
    require(gates["validationInputs"] == validation_inputs(), "different validation inventory")
    require(set(gates["python"]) == {"web", "elf-inspector"}, "missing Python suite")
    for folder, row in gates["python"].items():
        require(row["passed"] == sum(row["byModule"].values()) > 0 and not row["skipped"]
                and row["excluded"] == ([ONLINE] if folder == "web" else []), "Python gate")
    require(set(gates["node"]) == {"web/tests/usage.test.mjs", "elf-inspector/tests/elf.test.cjs"}, "Node suites")
    scripts = {str(p.relative_to(WEB.parent)): True for p in (WEB / "static").glob("*.js")}
    require(scripts and scripts == gates["syntax"] and gates["ruff"] == "All checks passed!", "syntax or lint")
    for row in gates["node"].values():
        require(row["pass"] == row["tests"] and not row["skipped"], "Node gate")
    packages = gates["archives"]
    require(len(packages) == len({r["package"] for r in packages}) == 8, "incomplete archive list")
    for row in packages:
        archive = WEB.parent / "results/issue-2-m4" / row["package"]
        require(row["network"] is False and row["independentExact"] is True
                and row["sourceZipSha256"] == digest(archive) and row["verifierSha256"] == digest(WEB / "independent_verify.py"),
                "unconfirmed archive")
    loop = read(root / "loopback-p2.json")
    require(loop["modulesSha256"] == stamp and loop["externalModelCalls"] == 0, "loopback mode")
    for name, sha in loop["fixtures"].items():
        require(sha == digest(WEB / "tests" / name), "different loopback fixture")
    cases = loop["cases"]
    require(len({r["case"] for r in cases}) == len(cases) == loop["totals"]["cases"] == loop["totals"]["passed"]
            and sum(len(r["loopbackRequests"]) for r in cases) == loop["totals"]["requests"], "loopback totals")
    repeat = loop.get("repeat")
    require(repeat and repeat["totals"] == loop["totals"], "missing or different second HTTP run")
    for case, other in zip(loop["cases"], repeat["cases"], strict=True):
        require(identity(pick(case, *repeat["fields"])) == other["inputsAndOutputsSha256"]
                and case["external"]["independent"] == other["independent"], "different second run")
    for case in loop["cases"]:
        receipt = case["external"]
        require(receipt["network"] is False and receipt["independent"]["exact"]
                and receipt["independent"]["originalSha256"] == case["originalSha256"]
                and receipt["sha256"] == case["attempts"][-1]["candidateSha"], case["case"])
        actions = [e for e in case["trace"] if e["event"] == "action"]
        for event in actions:
            validate_action(event)
        require(Counter(a["actionKind"] for a in actions) == case["actionCounts"] and
                sum(e["actualCost"]["modelCalls"] for e in actions) == len(case["loopbackRequests"]),
                "partial loopback trace")
    manifest = root / "inputs.json"
    supplemental(root, manifest, gates["python"]["web"])
    if (root / "comparison.json").exists() or (root / "barriers.json").exists():
        from fixup import check_barriers, comparison
        baseline = WEB.parent / "results/m6-p2"
        require(read(root / "comparison.json") == comparison(baseline, root), "different fixup comparison")
        check_barriers(baseline, read(root / "barriers.json"))
    return {suite: matrix(root, manifest, suite, stamp) for suite in read(manifest)["suites"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(check(parser.parse_args().folder)))
