"""Run the repository's offline regression gates and retain only independently checked results."""
import argparse
from collections import Counter
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from receipts import WEB, digest, identity, save


ROOT = WEB.parent
ONLINE = "test_harness.HarnessRegression.test_end_to_end_corpus_against_first_blind_run"


def flatten(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from flatten(test)
        else:
            yield test


def python_tests(folder, output):
    root = ROOT / folder
    os.chdir(root)
    sys.path.insert(0, str(root))
    tests = list(flatten(unittest.defaultTestLoader.discover("tests")))
    excluded = [t.id() for t in tests if t.id() == ONLINE]
    if excluded != ([ONLINE] if root == WEB else []):
        raise ValueError("unexpected online blind-test inventory")
    included = [t for t in tests if t.id() not in excluded]
    names = [t.id() for t in included]
    if not names or len(set(names)) != len(names):
        raise ValueError("empty or duplicate Python inventory")
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(included))
    if (not result.wasSuccessful() or result.skipped or result.expectedFailures
            or result.testsRun != len(included)):
        raise SystemExit(1)
    save(output, dict(passed=result.testsRun, skipped=0, excluded=excluded, inventorySha256=identity(sorted(names)),
                      byModule=dict(sorted(Counter(k.split(".")[0] for k in names).items())),
                      addedTests=sorted(k for k in names if k.startswith("test_m6_p2_"))))


def execute(*args):
    return subprocess.run(args, cwd=ROOT, text=True, capture_output=True, check=True).stdout.strip()


def node_tests(path):
    text = execute("node", "--test", "--test-reporter=tap", path)
    totals = {k: int(n) for k, n in re.findall(r"^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$", text, re.M)}
    if not totals.get("tests") or totals["tests"] != totals["pass"] or any(
            totals[k] for k in ("fail", "cancelled", "skipped", "todo")):
        raise ValueError("incomplete node run " + text[-500:])
    return totals


def validation_inputs():
    tests = [p for base in (WEB, ROOT / "elf-inspector") for p in (base / "tests").glob("*")
             if p.suffix in (".py", ".cjs", ".mjs")]
    tests.extend((WEB / "static").glob("*.js"))
    tests.extend((WEB / "evals").glob("*.py"))
    tests.extend((ROOT / "elf-inspector").glob("*.py"))
    tests.extend((ROOT / "elf-inspector/dist").glob("*.js"))
    return {str(p.relative_to(ROOT)): digest(p) for p in sorted(tests)}


def gates(args):
    from offline_matrix import production
    source = production()
    inventory = validation_inputs()
    tools = dict(python=platform.python_version(), node=execute("node", "--version"), ruff=execute("ruff", "--version"),
                 packages={k: version(k) for k in ("pyelftools", "ziglang", "libclang", "iced-x86", "pypcode",
                                                   "z3-solver", "tree-sitter", "langgraph")})
    if image := os.environ.get("SO2SRC_TEST_OCI_IMAGE"):
        tools["ociImageId"] = execute("docker", "image", "inspect", "--format", "{{.Id}}", image)
    else:
        raise ValueError("set SO2SRC_TEST_OCI_IMAGE to exercise the real OCI tests")
    results = dict(schema=1, modulesSha256=identity(source), modules=source, validationInputs=inventory,
                   versions=tools, python={}, node={}, syntax={})
    with TemporaryDirectory() as tmp:
        for folder in ("web", "elf-inspector"):
            result = Path(tmp) / "suite.json"
            subprocess.run([sys.executable, "-B", Path(__file__).resolve(), "--python", folder,
                            "--out", result], cwd=ROOT, check=True)
            results["python"][folder] = json.loads(result.read_text())
    for path in ("web/tests/usage.test.mjs", "elf-inspector/tests/elf.test.cjs"):
        results["node"][path] = node_tests(path)
    for path in sorted((WEB / "static").glob("*.js")):
        execute("node", "--check", path)
        results["syntax"][str(path.relative_to(ROOT))] = True
    if not results["syntax"]:
        raise ValueError("missing static sources")
    results["ruff"] = execute("ruff", "check", "--select", "F,E9", "web", "elf-inspector")
    suites = [arg for suite in args.suite for arg in ("--suite", suite)]
    replay = execute(sys.executable, "-I", WEB / "evals/replay.py", args.archive.resolve(), *suites)
    rows = json.loads(replay)
    if (len(rows) != args.expect_archives or len({row["package"] for row in rows}) != len(rows)
            or not all(r["network"] is False and r["independentExact"] is True for r in rows)):
        raise ValueError("missing or unverified archive")
    if source != production() or inventory != validation_inputs():
        raise ValueError("test inputs changed during verification")
    results.update(archives=rows, suites=args.suite)
    save(args.out, results)
    print(json.dumps(dict(python=sum(v["passed"] for v in results["python"].values()),
                          node=sum(v["pass"] for v in results["node"].values()),
                          syntax=len(results["syntax"]), ruff=results["ruff"], archives=len(rows))))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--suite", action="append", default=[])
    parser.add_argument("--expect-archives", type=int, default=8)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--python", choices=["web", "elf-inspector"], help=argparse.SUPPRESS)
    options = parser.parse_args()
    os.environ["SO2SRC_SOURCE_MODE"] = "evidence"
    if options.python:
        python_tests(options.python, options.out.resolve())
    elif options.archive and options.suite:
        try:
            gates(options)
        except subprocess.CalledProcessError as exc:
            print(exc.stdout or "", exc.stderr or "", file=sys.stderr)
            raise
    else:
        parser.error("--archive and --suite required")
