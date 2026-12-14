"""Run the workbench on pinned ELF inputs, export source, rebuild it and audit every instruction."""

import argparse
import dependency_graph
import local_search
import model_agent
from synthesis import model_budget
import run_metrics
from datetime import datetime, timezone
import json
import os
import target_paths
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from zipfile import ZipFile
from rebuild import valid_input

from elf_verify import dynamic_contract
from executor import Runner, ZIG, write_json
from independent_verify import mappings, sha256
from workbench import Workspace


def cases_for(args):
    if args.input:
        return [
            dict(
                path=args.input.resolve(),
                sha256=sha256(args.input),
                group="single",
                tags=[],
            )
        ]
    suite = json.loads(args.suite.read_text())
    if suite["schema"] != 1 or not suite["cases"]:
        raise ValueError("无效的评测清单")
    seen = set()
    cases = []
    known_inputs = {}
    catalog = os.environ.get("SO2SRC_TOOLCHAINS")
    if catalog and (suite.get("blind") or any(c["group"] == "holdout" for c in suite["cases"])):
        known_inputs = json.loads(Path(catalog).read_text()).get("inputs", {})
    for entry in suite["cases"]:
        root = entry.get("root", "suite")
        if root not in ("suite", "library"):
            raise ValueError("未知的样本根目录 " + str(root))
        folder = target_paths.library_dir() if root == "library" else args.suite.parent
        path = (folder / entry["path"]).resolve()
        fingerprint = sha256(path)
        if fingerprint != entry["sha256"] or fingerprint in seen:
            raise ValueError("输入指纹不符或重复 " + str(path))
        if entry.get("recipe") not in (None, "generic"):
            raise ValueError("评测只支持通用还原路径")
        if (suite.get("blind") and entry["group"] != "holdout") or (entry["group"] == "holdout" and fingerprint in known_inputs):
            raise ValueError("盲测只接受无预置构建记录的留出样本")
        seen.add(fingerprint)
        cases.append(dict(entry, path=path))
    return cases


def run_case(case, output, workspace, runner, completed_job=None):
    started = monotonic()
    path = case["path"]
    output.mkdir()
    result = dict(
        name=path.name,
        inputSha256=case["sha256"],
        group=case["group"],
        recipe=runner.recipe_name,
        tags=case["tags"],
        workerStatus="failed",
        status="failed",
        matchedBytes=0,
        originalBytes=0,
    )
    try:
        if case["group"] == "single":
            for name in dynamic_contract(path)["needed"]:
                if Path(name).name == name:
                    sibling = (path.parent / name).resolve()
                    if sibling.parent == path.parent and sibling.is_file() and sibling != path:
                        with sibling.open("rb") as lib:
                            workspace.import_file(name, lib, sibling.stat().st_size)
        result["originalBytes"] = sum(len(v[2]) for v in mappings(path).values())
        with path.open("rb") as stream:
            item = workspace.import_file(path.name, stream, path.stat().st_size)
        if item["id"] != "input-" + case["sha256"]:
            raise ValueError("导入时输入指纹变化")
        if completed_job is None:
            batch = workspace.create_batch(dict(name=path.name, start=True, libs=[item["id"]]))
            runner.work(until_empty=True)
            job = next(j for j in workspace.store.summaries() if j["batch"] == batch["id"])
        else:
            job = completed_job
        result.update(
            workerStatus=job["state"], status=job["state"], reason=job["reason"]
        )
        run = runner.root / job["id"]
        result["metrics"] = run_metrics.read(run)
        for ledger in ("activity.jsonl", "model-calls.jsonl", model_budget.FILE, "metrics.json", "function-evidence.json",
                       "analysis-evidence.json", "init-evidence.json", "dependency-provenance.json",
                       "provider-types.json", "index.json", "dependency-graph.json", "schedule.jsonl",
                       "draft-input.json", "declaration-plan.json", "abi-probes.jsonl", "cluster-ledger.jsonl",
                       "initializer-candidates.json", "full-proposal.json", "full-proposal.zip"):
            if (run/ledger).exists():
                shutil.copyfile(run/ledger, output/ledger)
        if (run / "dependency-graph.json").exists() and (run / "evidence.json").is_file():
            shutil.copyfile(run / "evidence.json", output / "evidence.json")
        if os.environ.get("SO2SRC_KEEP_OBJECTS") == "1" and (run / "compiler-differences").is_dir():
            shutil.copytree(run / "compiler-differences", output / "compiler-differences",
                            dirs_exist_ok=True)
        if (run / "report.json").exists():
            shutil.copyfile(run / "report.json", output / "report.json")
            turn = json.loads((run / "report.json").read_text()).get("selectedAttempt")
            for name in ("source-map.json", "repair.json"):
                diagnostic = run / f"attempt-{turn}" / name
                if diagnostic.is_file():
                    shutil.copyfile(diagnostic, output / name)
        if (run / "candidate.zip").is_file():
            shutil.copyfile(run / "candidate.zip", output / "candidate.zip")
        if (run / "project.zip").is_file():
            shutil.copyfile(run / "project.zip", output / "project.zip")
            src = output / "src"
            src.mkdir()
            with ZipFile(output / "project.zip") as archive:
                for name in archive.namelist():
                    if name.endswith((".so", ".o")) or name in (
                        "report.json",
                        "instructions.jsonl",
                        "independent.json",
                        "independent-instructions.jsonl",
                    ):
                        continue
                    reference = name.removeprefix("unrecovered/")
                    if not valid_input(reference) or (reference != name and not reference.endswith((".c", ".cpp", ".h", ".hpp"))):
                        raise ValueError("无效的源码包条目")
                    (src / name).parent.mkdir(parents=True, exist_ok=True)
                    (src / name).write_bytes(archive.read(name))
            if (src / "build-manifest.json").is_file():
                env = dict(
                    PATH=os.environ.get("PATH", "/usr/bin:/bin"),
                    ZIG=os.environ.get("SO2SRC_REPLAY_ZIG", str(ZIG)),
                )
                for k in (
                    "SO2SRC_BLINK_ROOT",
                    "SO2SRC_SYSROOT",
                    "SO2SRC_LIBDIR",
                    "DOCKER_HOST",
                    "DOCKER_CONTEXT",
                    "DOCKER_CONFIG",
                    "HOME",
                    "CLANG",
                ):
                    if k in os.environ:
                        env[k] = os.environ[k]
                env.setdefault(
                    "SO2SRC_SYSROOT",
                    str(target_paths.sysroot()),
                )
                env.setdefault(
                    "SO2SRC_LIBDIR", str(Path(env["SO2SRC_SYSROOT"]) / "usr/lib64")
                )
                if (run / "dependencies").is_dir():
                    env["SO2SRC_LIBDIR"] = str(run / "dependencies")
                replay_python = os.environ.get("SO2SRC_REPLAY_PYTHON", sys.executable)
                process = subprocess.run(
                    [
                        replay_python,
                        "-I",
                        src / "rebuild.py",
                        "--out",
                        output / "rebuilt",
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=240,
                )
                (output / "rebuild.log").write_text(process.stdout + process.stderr)
                if process.returncode == 0:
                    result["rebuild"] = json.loads(process.stdout.splitlines()[-1])
                    oracle = Path(__file__).with_name("independent_verify.py")
                    check = subprocess.run(
                        [
                            replay_python,
                            "-I",
                            oracle,
                            path,
                            output / "rebuilt/candidate.so",
                            "--ledger",
                            output / "instructions.jsonl",
                        ],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=240,
                    )
                    if not check.stdout.strip():
                        raise ValueError("独立验证器失败 " + check.stderr[-500:])
                    audit = json.loads(check.stdout)
                    if (
                        audit["originalSha256"] != case["sha256"]
                        or audit["rebuiltSha256"] != result["rebuild"]["sha256"]
                    ):
                        raise ValueError("独立复验输入与冻结的输入或复建产物摘要不同")
                    if check.returncode != (0 if audit["exact"] else 1):
                        raise ValueError("独立验证器返回状态不一致")
                    write_json(output / "independent.json", audit)
                    result.update(
                        matchedBytes=audit["matchedBytes"],
                        independentExact=audit["exact"],
                    )
                    if not audit["exact"] and job["state"] == "passed":
                        result.update(status="failed", reason="独立指令复验失败")
                elif job["state"] == "passed":
                    result.update(
                        status="failed", reason="交付包复建失败，见 rebuild.log"
                    )
        if result["status"] == "passed" and not result.get("independentExact"):
            result.update(status="failed", reason="缺少独立复验结果")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        result.update(status="failed", reason=str(exc))
    result["seconds"] = round(monotonic() - started, 3)
    write_json(output / "result.json", result)
    return result


def aggregate(rows):
    size = sum(r["originalBytes"] for r in rows)
    matched = sum(r["matchedBytes"] for r in rows)
    passed = sum(r["status"] == "passed" for r in rows)
    return dict(
        libraries=len(rows),
        metrics=run_metrics.aggregate(rows),
        passed=passed,
        passRate=passed / len(rows),
        matchedBytes=matched,
        originalBytes=size,
        byteCoverage=matched / size if size else None,
        seconds=round(sum(r["seconds"] for r in rows), 3),
    )


def regressions(rows, baseline):
    old = {r["inputSha256"]: r for r in baseline["cases"]}
    new = {r["inputSha256"]: r for r in rows}
    if old.keys() != new.keys():
        raise ValueError("基线与当前评测输入不一致")
    rank = {"failed": 0, "blocked": 1, "partial": 2, "passed": 3}
    return [
        r["name"]
        for key, r in new.items()
        if rank[r["status"]] < rank[old[key]["status"]]
        or r["matchedBytes"] < old[key]["matchedBytes"]
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--input", type=Path)
    inputs.add_argument("--suite", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--baseline", type=Path, help="用相同输入的历史 summary.json 检查退化"
    )
    args = parser.parse_args()
    cases = cases_for(args)
    dest = args.output.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        parser.error("输出目录必须为空")
    web = Path(__file__).resolve().parent
    modules = [
        "executor.py",
        "dependency_graph.py",
        "scheduler.py",
        "evals/refine.py",
        "run_metrics.py",
        "run_progress.py",
        "model_context.py",
        "function_evidence.py",
        "clang_frontend.py",
        "stage_runtime.py",
        "target_paths.py",
        "source_safety.py",
        "leaf_probe.py",
        "model_agent.py",
        "diagnostics.py",
        "elf_verify.py",
        "function_diff.py",
        "block_diff.py",
        "local_search.py",
        "obj_verify.py",
        "function_repair.py",
        "source_batches.py",
        "project_layout.py",
        "function_discovery.py",
        "dwarf_header_gen.py",
        "blink_toolchain.py",
        "init_evidence.py",
        "forensics/itanium_ast.cpp",
        "initializer_alignment.py",
        "layout_align.py",
        "link_gc.py",
        "weak_binding.py",
        "alias_types.py",
        "provider_types.py",
        "batch_dependencies.py",
        "run_store.py",
        "workbench.py",
        "rebuild.py",
        "independent_verify.py",
        "verify_boundaries.py",
        "verify_candidate.py",
        "source_view.py",
        "harness.py",
        "requirements.txt",
    ]
    for package in ("forensics", "toolchains", "permuter", "verifier", "synthesis"):
        modules.extend(str(p.relative_to(web)) for p in sorted((web/package).glob("*.py")))
    offline = os.environ.get("SO2SRC_SOURCE_MODE") == "evidence"
    write_json(
        dest / "protocol.json",
        dict(
            started=datetime.now(timezone.utc).isoformat(),
            toolFirst=run_metrics.enabled(),
            scheduler=dependency_graph.scheduler(),
            graphVersion=dependency_graph.VERSION,
            sourceMode="evidence" if offline else model_agent.provider(),
            localTrialsPerFunction=local_search.budget() if run_metrics.enabled() else 0,
            model=None if offline else model_agent.configuration()[1],
            reasoningEffort=None if offline else model_agent.reasoning_effort(),
            maxTurns=Runner.limit,
            modelLimits=model_budget.limits(),
            functionRounds=max(1, int(os.environ.get("SO2SRC_FUNCTION_ROUNDS", "8"))),
            suiteSha256=sha256(args.suite) if args.suite else None,
            catalogSha256=(
                sha256(Path(os.environ["SO2SRC_TOOLCHAINS"]))
                if os.environ.get("SO2SRC_TOOLCHAINS")
                else None
            ),
            inputs=[c["sha256"] for c in cases],
            modules={n: sha256(web / n) for n in modules},
        ),
    )
    started = monotonic()
    rows = []
    with TemporaryDirectory(prefix="so2src-eval-") as temp:
        root = Path(temp)
        library = root / "library"
        library.mkdir()
        workspace = Workspace(library, root / "data")
        workspace.debug_directories = {case["path"].parent for case in cases}
        for case in cases:
            with case["path"].open("rb") as stream:
                workspace.import_file(
                    case["path"].name, stream, case["path"].stat().st_size
                )
        runner = Runner(workspace)
        try:
            jobs = {}
            if len(cases) > 1:
                batch = workspace.create_batch(dict(name=args.suite.stem, start=True,
                    libs=["input-"+case["sha256"] for case in cases]))
                runner.work(until_empty=True)
                jobs = {j["lib"]:j for j in workspace.store.summaries() if j["batch"] == batch["id"]}
            for case in cases:
                directory = case["path"].name + "-" + case["sha256"][:12]
                print("运行", case["path"].name, flush=True)
                row = run_case(case, dest / directory, workspace, runner, jobs.get("input-"+case["sha256"]))
                rows.append(dict(row, directory=directory))
                print(row["status"], row.get("reason", ""), flush=True)
        finally:
            runner.lock.close()
    groups = {
        g: aggregate([r for r in rows if r["group"] == g])
        for g in sorted({r["group"] for r in rows})
    }
    tags = {
        g: {
            t: aggregate([r for r in rows if r["group"] == g and t in r["tags"]])
            for t in sorted({t for r in rows if r["group"] == g for t in r["tags"]})
        }
        for g in groups
    }
    baseline = json.loads(args.baseline.read_text()) if args.baseline else None
    losses = regressions(rows, baseline) if baseline is not None else []
    write_json(
        dest / "summary.json",
        dict(schema=1, groups=groups, tags=tags, cases=rows, regressions=losses,
             wallSeconds=round(monotonic() - started, 3), metrics=run_metrics.aggregate(rows),
             metricDeltas=run_metrics.deltas(rows, baseline) if baseline is not None else []),
    )
    if args.baseline:
        return int(bool(losses) or any(r["status"] == "failed" for r in rows))
    return 0 if all(r["status"] == "passed" for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
