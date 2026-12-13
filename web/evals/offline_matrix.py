"""Run a digest-pinned offline matrix, with separate workspaces per source, input and scheduler."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import subprocess
import sys

from receipts import WEB, digest, identity, read, save, valid_input
from elf_verify import dynamic_contract


def production():
    files = [*WEB.glob("*.py"), WEB / "evals/refine.py", WEB / "requirements.txt"]
    for name in ("synthesis", "toolchains", "permuter", "forensics", "verifier"):
        files.extend((WEB / name).glob("*.py"))
    return {str(p.relative_to(WEB)): digest(p) for p in sorted(files)}


def path(row, key):
    x = Path(os.path.expandvars(row[key])).expanduser()
    return (WEB.parent / x).resolve()


def check_inputs(case):
    if digest(path(case, "original")) != case["originalSha256"]:
        raise ValueError("original mismatch " + case["input"])
    if "archiveSha256" in case and digest(path(case, "draft")) != case["archiveSha256"]:
        raise ValueError("archive mismatch " + case["input"])
    for key in ("catalog", "dependencies", "draft"):
        if key in case and not path(case, key).exists():
            raise FileNotFoundError(path(case, key))


def prepare(case, src):
    """Do not expose prior runs via the ELF input directory."""
    src.mkdir()
    original = path(case, "original")
    local = src / case.get("name", original.name)
    if local.parent != src:
        raise ValueError("non-local library name")
    shutil.copyfile(original, local)
    deps = path(case, "dependencies") if "dependencies" in case else original.parent
    for name in dynamic_contract(original)["needed"]:
        if Path(name).name != name or name in ("", ".", "..", local.name):
            raise ValueError("invalid dynamic dependency")
        sibling = (deps / name).resolve()
        if sibling.is_file() and sibling.parent == deps:
            shutil.copyfile(sibling, src / name)
    return local


def paired_input(case, dest, *, create):
    """Replay exactly the sources sent to the first legacy build, with no compiled files or old proofs."""
    base = dest.parent / "legacy"
    saved = read(base / "receipt.json")
    if (saved["inputSha256"] != identity(case) or saved["modulesSha256"] != identity(production())
            or saved["scheduler"] != "legacy"):
        raise ValueError("different legacy input")
    run = base / saved["folder"]
    inputs = read(run / "draft-input.json")
    if inputs["draftSha256"] != case["draftSha256"] or inputs["originalSha256"] != case["originalSha256"]:
        raise ValueError("wrong input provenance")
    trial = dest / "input" / "attempt-1"
    if create:
        trial.mkdir(parents=True)
        for rel in ("index.json", "original.so"):
            shutil.copyfile(run / rel, trial.parent / rel)
        for name in ("project.json", "units.json", *inputs["compiledFiles"]):
            if not valid_input(name):
                raise ValueError("invalid first-build path")
            src = run / "attempt-1" / name
            if name in inputs["compiledFiles"] and digest(src) != inputs["compiledFiles"][name]:
                raise ValueError("first-build source changed")
            (trial / name).parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(src, trial / name)
    source = dict(case, draft=str(trial), draftSha256=inputs["compiledSha256"])
    source.pop("archiveSha256", None)
    return source


def run(case, config, dest, *, target=False, paired=False):
    # No upstream provider configuration, pinned compiler inputs or workspace are shared implicitly.
    mode = config["scheduler"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("SO2SRC_") or
           k in ("SO2SRC_SYSROOT", "SO2SRC_BLINK_ROOT")}
    env.update(SO2SRC_SCHEDULER=mode, SO2SRC_TOOL_FIRST="1", SO2SRC_SOURCE_MODE="evidence", SO2SRC_LOCAL_TRIALS="4")
    if "dependencies" in case:
        env["SO2SRC_LIBDIR"] = str(path(case, "dependencies"))
    if "catalog" in case:
        env["SO2SRC_TOOLCHAINS"] = str(path(case, "catalog"))
    out = dest / "output"
    if "draft" in case:
        args = [WEB / "evals/refine.py", path(case, "draft"), "--out", out]
        if "archiveSha256" in case:
            args.extend(["--original", path(case, "original")])
        if target:
            args.extend(["--headers", "target"])
        elif paired:
            args.extend(["--headers", "snapshot"])
    else:
        local = prepare(case, dest / "input")
        args = [WEB / "harness.py", "--input", local, "--output", out]
    with (dest / "job.log").open("w") as log:
        proc = subprocess.run([sys.executable, "-B", *args], cwd=WEB.parent, env=env, stdout=log,
                              stderr=subprocess.STDOUT, timeout=7200)
    if "draft" in case:
        if proc.returncode:
            raise RuntimeError(str(dest / "job.log"))
        folder, = (out / "runs").glob("*/draft-input.json")
        info = read(folder)
        if (info["draftSha256"] != case["draftSha256"] or info["originalSha256"] != case["originalSha256"]
                or info["archiveSha256"] != case.get("archiveSha256")
                or info["headerContract"]["scheduler"] != mode):
            raise ValueError("draft protocol mismatch " + str(folder))
        folder = folder.parent
        status = read(folder / "report.json")["status"]
    else:
        if proc.returncode not in (0, 1):
            raise RuntimeError(str(dest / "job.log"))
        protocol = read(out / "protocol.json")
        row, = read(out / "summary.json")["cases"]
        if (protocol["inputs"] != [case["originalSha256"]] or protocol["sourceMode"] != "evidence"
                or protocol["scheduler"] != mode or row["status"] not in ("passed", "blocked", "partial")
                or any(digest(WEB / k) != v for k, v in protocol["modules"].items())):
            raise ValueError("fresh protocol mismatch " + str(dest))
        folder = out / row["directory"]
        status = row["status"]
    calls = folder / "model-calls.jsonl"
    if read(folder / "metrics.json")["modelCalls"] or (calls.exists() and calls.stat().st_size):
        raise ValueError("model request in offline run")
    if identity(production()) != config["modulesSha256"]:
        raise ValueError("production files changed during evaluation")
    save(dest / "receipt.json", dict(config, status=status, folder=str(folder.relative_to(dest)),
                                     exitCode=proc.returncode, logSha256=digest(dest / "job.log")))
    return status


def launch(args, suite, case):
    check_inputs(case)
    digest_before = identity(production())
    modes = list(args.scheduler or ("legacy", "graph"))
    if args.target and "graph" in modes and "draft" in case:
        modes.append("graph-target")
    if args.paired:
        if "draft" not in case:
            raise ValueError("paired replay requires an existing draft")
        modes = ["graph-paired"]
    for mode in modes:
        folder = args.out / suite / case["input"] / mode
        config = dict(suite=suite, sourceMode="evidence", scheduler=mode.split("-")[0], target=mode == "graph-target",
                      toolFirst=True, localTrialsPerFunction=4, inputSha256=identity(case), modulesSha256=digest_before)
        if (folder / "receipt.json").is_file():
            saved = read(folder / "receipt.json")
            if not all(saved[k] == v for k, v in config.items()):
                raise ValueError("cannot reuse a different protocol " + str(folder))
            continue
        folder.mkdir(parents=True)
        print("start", suite, case["input"], mode, flush=True)
        source = paired_input(case, folder, create=True) if args.paired else case
        status = run(source, config, folder, target=config["target"], paired=args.paired)
        print(status, suite, case["input"], mode, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--suite", action="append")
    parser.add_argument("--case", action="append")
    parser.add_argument("--scheduler", choices=("legacy", "graph"), action="append")
    parser.add_argument("--target", action="store_true", help="also run a separate graph target-header experiment")
    parser.add_argument("--paired", action="store_true", help="graph control using the first legacy build files")
    parser.add_argument("--jobs", type=int, default=1, help="concurrent independent inputs, never concurrent graph actions")
    args = parser.parse_args()
    args.out = args.out.resolve()
    suites = read(args.manifest)["suites"]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for name in args.suite or suites:
            tasks = [pool.submit(launch, args, name, case) for case in suites[name]
                     if not args.case or case["input"] in args.case]
            if not tasks:
                raise ValueError("no matching cases")
            for task in tasks:
                task.result()
