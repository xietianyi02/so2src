"""Offline compiler ablation using a private measured draft. Never a fresh-ELF result."""

import argparse
import itertools
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import project_layout
import toolchains
from evals.receipts import digest, identity, read
from stage_runtime import execute
from synthesis import cluster, graph_objects
from toolchains.build import BuildStages


class ObjectBuilder(BuildStages):
    _execute = staticmethod(execute)


def probe(job, snapshot):
    (case,) = read(job / "summary.json")["cases"]
    folder = job / case["directory"]
    if folder.resolve().parent != job.resolve() or os.environ.get("SO2SRC_SOURCE_MODE") != "evidence":
        raise ValueError("use a private completed job in offline mode")
    info = read(folder / "index.json")
    results = Path(__file__).resolve().parents[2] / "results"
    base = read(results / "m6-p3" / "s1-blockers.json")
    manifest = results / "m6-p2-fixup/inputs.json"
    pins = read(manifest)["suites"]["fresh"]
    (known,) = [
        (pin, entry)
        for pin, entry in zip(pins, base["cases"], strict=True)
        if pin["originalSha256"] == info["sha256"] and pin["profile"]["kind"] == "blink"
    ]
    pin, entry = known
    root = Path(os.environ["SO2SRC_LIBRARY_DIR"]).resolve()
    original = root / pin.get("name", Path(pin["original"]).name)
    if (
        original.resolve().parent != root
        or digest(manifest) != base["inputsSha256"]
        or case["inputSha256"] != info["sha256"]
        or digest(original) != info["sha256"]
    ):
        raise ValueError("input identity mismatch")
    graph = read(folder / "dependency-graph.json")
    schedule = map(json.loads, (folder / "schedule.jsonl").read_text().splitlines())
    (config,) = [event for event in schedule if event["event"] == "configuration"]
    draft = read(snapshot)
    (trial,) = [
        row for row in map(json.loads, (folder / "cluster-ledger.jsonl").read_text().splitlines()) if row["sequence"] == draft["sequence"]
    ]
    frozen = cluster.Snapshot(interfaces=draft["interfaces"], definitions=draft["definitions"])
    plan = info["translationUnits"]
    frozen.render(plan, config["ordered"])
    if (
        project_layout.versions(frozen.files) != trial["files"]
        or graph["originalSha256"] != info["sha256"]
        or trial["configuration"] != config["configuration"]
    ):
        raise ValueError("draft does not reproduce the committed source inputs")
    ids = {
        u.get("key", u["name"]): row["id"] for u, row in zip(info["units"], entry["functions"], strict=True)
    }
    profile = toolchains.select(info)
    if profile["kind"] != pin["profile"]["kind"] or profile.get("flagsKnown"):
        raise ValueError("expected a target with inferred codegen options")
    initial = config["flags"]
    extra = [flag for flag in toolchains.graph_flags(profile) if flag not in initial]
    results = []
    for n in range(len(extra) + 1):
        for added in itertools.combinations(extra, n):
            with TemporaryDirectory() as tmp:
                work = Path(tmp)
                project_layout.materialize(work, frozen.files, plan)
                logs = ObjectBuilder().build_files(
                    work,
                    info["soname"],
                    "-O2",
                    info["language"],
                    profile=profile,
                    flags=[*initial, *added],
                    stage="object",
                    project=plan,
                    metrics_dir=work,
                )
                if logs[-1]["code"]:
                    raise ValueError("target object build failed")
                observations, _ = graph_objects.audit(
                    original, work, graph, info["units"], set(trial["observations"]), {}
                )
                if not added and observations != trial["observations"]:
                    raise ValueError("baseline measurements could not be reproduced")
                results.append(
                    {
                        "added": list(added),
                        "objectProven": sorted(
                            ids[k] for k, v in observations.items() if v["status"] == "OBJECT_PROVEN"
                        ),
                        "observationsSha256": identity(observations),
                    }
                )
    return {
        "source": "historical-draft",
        "id": entry["id"],
        "sequence": trial["sequence"],
        "snapshotSha256": identity(trial["files"]),
        "selected": sorted(ids[k] for k in trial["observations"]),
        "results": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job", type=Path)
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.job, args.snapshot), indent=2))
