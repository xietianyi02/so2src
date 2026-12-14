"""Authenticate retained fresh graph jobs and stage a development sysroot with no business pool."""

import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path[:0] = [str(p) for p in Path(__file__).resolve().parents[:2]]
import blink_toolchain
import run_metrics
import target_paths
import toolchains
from receipts import digest, identity, read


@dataclass
class Job:
    case: dict
    baseline: dict
    folder: Path
    original: Path
    info: dict
    graph: dict
    units: dict
    profile: dict
    metrics: dict
    report: dict


def inputs(baseline):
    fresh = read(baseline / "fresh.json")
    manifest = baseline / "inputs.json"
    cases = read(manifest)["suites"]["fresh"]
    if (
        fresh["suite"] != "fresh"
        or fresh["sourceMode"] != "evidence"
        or fresh["mode"] != "offline-known-elf"
        or digest(manifest) != fresh["manifestSha256"]
        or fresh["totals"]["graph"]["modelCalls"]
        or len(cases) != fresh["totals"]["graph"]["inputs"]
    ):
        raise ValueError("expected a complete offline fresh suite")
    by_name = {row["input"]: row for row in fresh["cases"]}
    if len(by_name) != len(cases) or set(by_name) != {x["input"] for x in cases}:
        raise ValueError("incomplete case inventory")
    for case in cases:
        entry = by_name[case["input"]]
        if any(case[k] != entry[k] for k in ("originalSha256", "functions")) or "draft" in case:
            raise ValueError("case mismatch")
        yield case, entry["graph"], fresh["modulesSha256"]


def local(root, name):
    path = root / name
    if Path(name).is_absolute() or ".." in Path(name).parts or path.resolve() != path:
        raise ValueError("non-local input")
    return path


def copy(source, target, expected):
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        shutil.copyfile(source, target)
    if digest(target) != expected:
        raise ValueError("different bytes for known input")


def stage(baseline, runs, root, environment):
    """One known-only replacement sysroot for tests, harness, and header probes."""
    root.mkdir(mode=0o700)
    system = target_paths.sysroot()
    headers = {}
    for path in sorted((system / "usr/include").rglob("*")):
        if path.is_file():
            if not path.resolve().is_relative_to((system / "usr/include").resolve()):
                raise ValueError("outside header tree")
            rel = str(path.relative_to(system))
            headers[rel] = digest(path)

    if identity(headers) != environment["headers"]["sysroot"]["sha256"]:
        raise ValueError("header drift")
    # Preserve the case-sensitive header namespace even on a case-folding development volume.
    (root / "usr").mkdir()
    (root / "usr/include").symlink_to((system / "usr/include").resolve(), target_is_directory=True)
    profile = blink_toolchain.discover(
        {
            "comments": ["Linker: " + environment["linker"]],
            "producers": [environment["compiler"].replace("clang ", "clang version ")],
            "usesCRT": True,
        },
        toolchains.default_data(),
    )
    if (
        not profile
        or profile["compiler"] != environment["compiler"]
        or profile["linker"] != environment["linker"]
    ):
        raise ValueError("incompatible target toolchain")
    for name in profile["lockedInputs"]["sysroot"]:
        path = system / name
        headers[name] = digest(path)
        copy(path, root / name, headers[name])
    if identity(headers) != environment["lockedInputs"]["sysroot"]["sha256"]:
        raise ValueError("target runtime drift")
    for case, result, _ in inputs(baseline):
        folder = local(runs, case["input"] + "/graph/input")
        name = case.get("name", Path(case["original"]).name)
        original = local(folder, name)
        copy(original, local(root / "vast/lib", name), case["originalSha256"])
        needed = blink_toolchain.needed(original)
        if set(needed) != set(result["dependencies"]):
            raise ValueError("dependency inventory drift")
        for lib in needed:
            dep = result["dependencies"][lib]
            if dep["origin"] != "toolchain-sysroot":
                copy(local(folder, lib), local(root / "usr/lib64", lib), dep["sha256"])
    os.environ.update(
        SO2SRC_SYSROOT=str(root),
        SO2SRC_LIBRARY_DIR=str(root / "vast/lib"),
        SO2SRC_LIBDIR=str(root / "usr/lib64"),
        SO2SRC_SOURCE_MODE="evidence",
    )


def load(runs, root, case, row, modules):
    base = local(runs, case["input"] + "/graph")
    receipt = read(base / "receipt.json")
    folder = local(base, receipt["folder"])
    if (
        receipt["suite"] != "fresh"
        or receipt["scheduler"] != "graph"
        or receipt["sourceMode"] != "evidence"
        or receipt["modulesSha256"] != modules
        or receipt["inputSha256"] != identity(case)
        or receipt["status"] != row["status"]
        or (folder / "draft-input.json").exists()
        or digest(folder.parent / "protocol.json") != row["protocolSha256"]
        or any(digest(local(folder, k)) != v for k, v in row["artifacts"].items())
    ):
        raise ValueError("fresh evidence drift")
    info = read(folder / "index.json")
    graph = read(folder / "dependency-graph.json")
    plan = read(folder / "declaration-plan.json")
    report = read(folder / "report.json")
    metrics = read(folder / "metrics.json")
    profile = next(e["payload"]["toolchain"] for e in report["events"] if e["stage"] == "evidence")
    original = local(root / "vast/lib", case.get("name", Path(case["original"]).name))
    if (
        metrics["modelCalls"]
        or metrics["pendingCalls"]
        or plan["factsSha256"] != graph["factsSha256"]
        or graph["factsSha256"] != row["schedule"]["factsSha256"]
        or set(graph["pendingFunctions"]) != set(row["schedule"]["pendingKeys"])
        or {digest(original), info["sha256"], graph["originalSha256"], plan["originalSha256"]}
        != {case["originalSha256"]}
        or len(info["units"]) != case["functions"]
    ):
        raise ValueError("unbound evidence")
    for key, value in (("index.json", info), ("declaration-plan.json", plan["units"]), ("profile", profile)):
        if run_metrics.identity(value) != graph["sources"][key]["contentSha256"]:
            raise ValueError("changed graph source")
    if profile["kind"] == "blink":
        old = Path(profile["sysroot"])
        profile["sysroot"] = str(root)
        profile["targetIncludeRoots"] = [
            str(root / Path(p).relative_to(old)) if Path(p).is_relative_to(old) else p
            for p in profile["targetIncludeRoots"]
        ]
    return Job(case, row, folder, original, info, graph, plan["units"], profile, metrics, report)
