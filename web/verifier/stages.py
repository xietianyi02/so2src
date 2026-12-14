"""Verify, replay in isolation and publish the strongest candidate."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import target_paths
from verifier import consumers, delivery, opaque
import shutil
import sys
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile

import layout_align
import project_layout
import rebuild as package
import run_metrics
from synthesis import model_settings
import toolchains
import verify_candidate
from elf_verify import (
    compare,
    compare_with_functions,
    digest,
    dynamic_contract,
    load_data_checks,
)
from independent_verify import verify as independent_verify
from stage_runtime import ROOT, ZIG, execute, read_json, write_json
from synthesis import model_budget


def _cutoff_replay(work, stage, env, ledger):
    """Only publish cutoff claims after a fresh process has independently replayed them."""
    if not ledger["exact"] and not ledger["wholeLibrary"]:
        return None
    original = work / "original.so"
    with run_metrics.replay_trial(work, "cutoff", len(package.project_units(stage)) or 1):
        if not ledger["exact"]:
            # A whole library may have no individual object claims.
            from verify_boundaries import replay
            with TemporaryDirectory() as tmp:
                folder = Path(tmp)
                receipt = replay(stage, folder, env)
                candidate = folder / "candidate.so"
                result = independent_verify(original, candidate, folder / "audit.jsonl")
                if (not result["exact"] or dynamic_contract(original) != dynamic_contract(candidate)
                        or not load_data_checks(original, candidate)["compatible"]):
                    raise ValueError("整库复验失败")
                return dict(receipt, exactObjects=0, wholeLibrary=True)
        process = execute([sys.executable, "-I", ROOT / "verify_boundaries.py", original, stage], work,
                          env=env, timeout=300)
        if process["code"]:
            raise ValueError("熔断后的包外复验未通过")
        result = json.loads(process["stdout"])
        if result["network"] is not False or result["exactObjects"] != ledger["exact"]:
            raise ValueError("熔断后的包外复验证据不一致")
        return result


class VerificationStages:
    def verify(self, s):
        out = self.attempt(s)
        work = self.folder(s)
        index = read_json(work / "index.json")
        report = compare_with_functions(
            work / "original.so", out / "candidate.so", index["units"], out / "instructions.jsonl",
            out / "candidate.o",
        )
        original_abi = dynamic_contract(work / "original.so")
        candidate_abi = dynamic_contract(out / "candidate.so")
        report["abiEqual"] = original_abi == candidate_abi
        report["abiDifferences"] = {
            k: dict(original=original_abi[k], candidate=candidate_abi[k])
            for k in original_abi
            if original_abi[k] != candidate_abi[k]
        }
        report["sourceUnitsComplete"] = (
            set(read_json(out / "units.json")) == {u.get("key", u["name"]) for u in index["units"]}
            and report["abiEqual"]
            and all(u["encodingEqual"] for u in report["units"])
        )
        report["ledgerTurn"] = s["turn"]
        report["dataChecks"] = load_data_checks(
            work / "original.so", out / "candidate.so"
        )
        match = (
            report["exact"]
            and report["sourceUnitsComplete"]
            and report["dataChecks"]["compatible"]
        )
        from function_repair import FUNCTION_ROUNDS, rank, store_verdict
        store_verdict(out, index["units"], s.get("language", "c"), report)
        if report["executableMappingsEqual"] and not report["boundariesConfirmed"]:
            report["boundaryAudit"] = independent_verify(
                work / "original.so", out / "candidate.so", out / "independent-instructions.jsonl"
            )
        score = rank(report, match)
        report["score"] = score
        # Search diagnostics are computed after the verdict and its rank.
        if run_metrics.enabled() or s.get("scheduler") == "graph":
            from synthesis import comparison
            groups = comparison.groups(work / "original.so", out / "candidate.so", index["units"], report)
            report["differenceGroups"] = groups
            plan = package.project_units(out)
            if plan and all((out / t["object"]).is_file() for t in plan):
                report["orders"] = comparison.orders(work, out, plan, read_json(out / "source-map.json"),
                    read_json(out / "toolchain.json"), report["units"][:len(index["units"])])
            run_metrics.schedule(work, "comparison", turn=s["turn"], differenceGroups=groups,
                                 orders=report.get("orders"))
        write_json(out / "verify.json", report)
        previous_score = s.get("score", [])
        if not isinstance(previous_score, list) or (previous_score and len(previous_score) != len(score)):
            previous_score = []
            if s.get("best"):
                best_path = self.attempt(s, s["best"]) / "verify.json"
                if best_path.is_file():
                    historical = read_json(best_path)
                    if "functionSummary" in historical:
                        if "bindingDifferences" not in historical and (best_path.parent / "candidate.so").is_file():
                            historical["bindingDifferences"] = layout_align.binding_differences(
                                work / "original.so", best_path.parent / "candidate.so")
                        previous_score = rank(historical, historical["exact"] and historical["sourceUnitsComplete"]
                                              and historical["dataChecks"]["compatible"])
        better = score > previous_score or (score == previous_score and report["executableMappingsEqual"])
        reason = (
            "整库指令地址与编码一致"
            if match
            else f"原库 {report['originalInstructions']} 条中有 {report['unmatchedOriginal']} 条指令待匹配"
        )
        feedback = reason + " · " + json.dumps(report["ranges"][:3], ensure_ascii=False)
        changes = dict(
            status="matched" if match else "partial", reason=reason, feedback=feedback
        )
        partial = s.get("partialGraph")
        if partial:
            changes.update(status="partial", reason="部分定义仍被阻断 · " + partial["reason"])
        if partial or not match:
            selected = set(read_json(out / "units.json"))
            if partial:
                selected.difference_update(partial["missing"])
            source_rows = [u for u in report["units"][:len(index["units"])] if u["key"] in selected]
            active = [u for u in source_rows if not u.get("object_exact")
                      and ("object" in u or u["classification"] in
                           ("body-difference", "reference-unresolved", "unpaired"))]
            names = [u["key"] for u in active if s.get("functionRounds", {}).get(u["key"], 0) < FUNCTION_ROUNDS]
            if "boundaryAudit" in report and not report["boundaryAudit"]["exact"]:
                audit = report["boundaryAudit"]
                changes.update(halt=True, reason=(
                    f"映射字节相同，独立验证器的指令边界待确认 · "
                    f"{audit['matchedBytes']} / {audit['originalBytes']} 字节"
                ))
            elif partial and (not names or partial.get("stopped") or (model_budget.summary(work) or {}).get("stop")):
                # Never run whole-library layout recovery with missing definitions.
                changes.update(halt=True)
            elif names:
                changes.update(diagnosis=dict(action="repair-functions", names=names))
            elif not active:
                changes.update(diagnosis=dict(action="repair-layout"))
            elif run_metrics.enabled() and any(u.get("object_exact") for u in source_rows):
                # Keep space available while function sizes are still changing.
                # When their budgets are spent, test an RX anchor once, even
                # for a partial candidate, without relaxing the final verdict.
                changes.update(diagnosis=dict(action="repair-layout", anchorOnly=True))
            else:
                changes.update(halt=True, reason="待修函数已用尽其局部预算")
        if better:
            changes.update(best=s["turn"], score=score)
        return changes, report

    def export_files(self, out):
        plan = package.project_units(out)
        if plan:
            return ["build.sh", "CMakeLists.txt", "project.json", *project_layout.inputs(plan),
                    *layout_align.auxiliary_files(out)]
        return self.source_files

    def package_inputs(self, s, out):
        kind = self.recipe_name
        names = [
            n
            for n in self.export_files(out)
            if (out / n).is_file()
        ]
        env = dict(os.environ, ZIG=str(ZIG))
        env.setdefault("SO2SRC_SYSROOT", str(target_paths.sysroot()))
        versions = {}
        linked = (
            read_json(out / "linked.json") if (out / "linked.json").exists() else []
        )
        env["SO2SRC_LIBDIR"] = str(self.library_dir(out))
        profile = (
            read_json(out / "toolchain.json")
            if (out / "toolchain.json").exists()
            else {}
        )
        if profile.get("kind") == "blink":
            kind, versions = "blink", {k:profile[k] for k in ("compiler","linker")}
        elif profile.get("kind") in ("native", "sysroot"):
            if profile["kind"] == "sysroot":
                env["SO2SRC_SYSROOT"] = profile["sysroot"]
            kind, versions = profile["kind"], {
                "compiler": profile["compiler"],
                "linker": profile["ld"],
            }
        elif profile.get("kind") == "oci":
            kind, versions = "oci", {
                "image": profile["imageId"],
                "compiler": profile.get("cc", "gcc"),
            }
        else:
            versions = versions or dict(toolchains.host_versions(), Zig="0.14.1")
        spec = package.manifest(
            out, names, kind, versions, env, linked, profile=profile
        )
        write_json(out / "build-manifest.json", spec)
        return env

    def clean(self, s):
        work, out = self.folder(s), self.attempt(s)
        clean = work / "clean"
        if clean.exists():
            shutil.rmtree(clean)
        env = self.package_inputs(s, out)
        with run_metrics.replay_trial(work, "clean", len(package.project_units(out)) or 1) as trial:
            log = execute(
                [sys.executable, ROOT / "rebuild.py", "--source", out, "--out", clean],
                work,
                timeout=240,
                env={k: env[k] for k in ("ZIG", "SO2SRC_SYSROOT", "SO2SRC_LIBDIR")},
            )
            trial["ok"] = not log["code"]
        result = (
            compare(work / "original.so", clean / "candidate.so")
            if log["code"] == 0
            else {}
        )
        ok = result.get("exact", False) and digest(clean / "candidate.so") == digest(
            out / "candidate.so"
        )
        audit = {}
        if result:
            audit = independent_verify(
                work / "original.so",
                clean / "candidate.so",
                clean / "independent-instructions.jsonl",
            )
            write_json(clean / "independent.json", audit)
            ok = ok and audit["exact"]
        return dict(
            status="passed" if ok else "partial",
            reason=(
                "隔离源码复建通过"
                if ok
                else "隔离源码复建失败 · " + log["stderr"][-400:]
            ),
        ), dict(commands=[log], comparison=result, independent=audit, ok=ok)

    def initializer_candidate(self, state):
        """Measure proven static definitions if a complete C++ TU could not be compiled."""
        work = self.folder(state)
        if not (work/"index.json").exists() or not (work/"init-evidence.json").exists():
            return None
        index = read_json(work/"index.json")
        ledger = read_json(work/"init-evidence.json")["initializers"]
        plan, snippets, names = [], [], []
        for tu in index["translationUnits"]:
            bodies = []
            for address in tu["addresses"]:
                initializer = ledger.get(hex(address), {})
                for inc in initializer.get("sourceIncludes", []):
                    bodies.append(f'#include "{inc["header"]}"')
                if initializer.get("sourceIncludes"):
                    names.append(initializer["name"])
            if bodies:
                plan.append(dict(tu, initializersOnly=True))
                snippets.append("\n".join(bodies)+"\n")
        if not plan:
            return None
        run_metrics.record(work, "fallback", phase="isolation", reason="initializer-only")
        run_metrics.milestone(work, "initializerOnlyFallback", turn=state.get("turn", 0) + 1)
        turn = 1 + max((int(p.name.split("-")[-1]) for p in work.glob("attempt-[0-9]*")),default=0)
        out = self.attempt(state,turn)
        out.mkdir()
        project_layout.materialize(out, project_layout.snapshot(plan, snippets), plan)
        profile = state["profile"]
        flags = list(profile.get("cflags", ()))
        if not any(f.startswith("-O") for f in flags):
            flags.append("-O2")
        if profile.get("compilerHints",{}).get("gotCalls") and "-fplt" not in flags and "-fno-plt" not in flags:
            flags.append("-fno-plt")
        linked = self.dependencies(state,index["dependencies"])
        logs = self.build_files(out,index["soname"],"-O2","c++",linked=linked,profile=profile,
                                flags=flags,needed=index["dependencies"],project=plan, metrics_dir=work,
                                measurement_phase="isolation")
        if logs[-1]["code"]:
            self.store.event(state["job"],"initializer-candidate",turn,"初始化定义试编失败",dict(commands=logs))
            return None
        write_json(out/"units.json",names)
        trial = dict(state,turn=turn,best=turn,language="c++")
        measured, report = self.verify(trial)
        result, audit = self.clean(trial)
        self.store.event(state["job"],"initializer-candidate",turn,"已独立复建可证明的静态初始化定义",
                         dict(commands=logs, independent=audit["independent"], matchedBytes=report["matchedBytes"],
                              originalStatus=state["status"], originalReason=state["reason"]))
        if measured["status"] == "matched" and result["status"] == "passed":
            return dict(trial, **result)
        return dict(trial, status="partial", partialInitialization=True,
                    reason="部分静态初始化定义已复建 · "+state["reason"])

    def publish(self, s):
        work = self.folder(s)
        work.mkdir(exist_ok=True)
        turn = s.get("best") or s.get("turn")
        # A blocked online generation must stay blocked. Do not replace the
        # job with a deterministic initializer-only compilation at publication.
        if (model_settings.workbench is None and s.get("scheduler") != "graph"
                and s["status"] != "passed" and s.get("profile")
                and (not turn or not (self.attempt(s, turn) / "candidate.so").exists())):
            partial = self.initializer_candidate(s)
            if partial:
                s, turn = partial, partial["turn"]
        state = s["status"] if s["status"] in {"blocked", "passed"} else "partial"
        if state == "passed" and not (work / "clean/independent.json").is_file():
            # A checkpoint created before independent replay may resume at publish.
            checked, _ = self.clean(dict(s, turn=turn))
            state = checked["status"]
            s = {**s, "reason": checked["reason"]}
        report = dict(
            status=state,
            reason=s["reason"],
            selectedAttempt=turn,
            job=s["job"],
            events=[e for e in self.store.detail(s["job"])["events"] if e["stage"] != "publish" or e["finished"]],
        )
        if turn and (self.attempt(s, turn) / "verify.json").exists():
            report["comparison"] = read_json(self.attempt(s, turn) / "verify.json")
            if state == "partial" and not s.get("partialInitialization") and not s["reason"].startswith(
                ("隔离源码复建失败", "映射字节相同")
            ):
                v = report["comparison"]
                report["reason"] = (
                    f"最佳第 {turn} 轮 · {v['instructions']} / {v['originalInstructions']} 条同址同编码，{v['unmatchedOriginal']} 条待匹配"
                )
        if s.get("partialGraph"):
            report["partialGraph"] = s["partialGraph"]
            report["reason"] += " · 待补定义 " + str(len(s["partialGraph"]["missing"]))
        budget = model_budget.summary(work)
        if budget:
            report["modelBudget"] = budget
            if budget["stop"]:
                report["reason"] += " · 模型停发 " + budget["stop"]
        receipt = work / "dependency-provenance.json"
        if receipt.exists():
            report["dependencyInputs"] = read_json(receipt)
            provisional = any(r["origin"] == "stub" for r in report["dependencyInputs"].values())
            if provisional and state == "passed":
                state = report["status"] = "partial"
                report["reason"] = "源码复建通过，等待使用批内真实重建依赖复验"
        if state != "passed" and s.get("scheduler") == "graph":
            # A complete build may run out of repair budget without ever
            # producing a compiler error or an explicit generation block.
            run_metrics.milestone(work, "firstBlocker", turn=s.get("turn", 0), stage="publish",
                                  reason=report["reason"][:400])
        files = ["report.json"]
        if turn and any(
            (self.attempt(s, turn) / name).exists()
            for name in self.export_files(self.attempt(s, turn)) if name.endswith((".c", ".cpp"))
        ):
            path = self.attempt(s, turn)
            if not (path / "build-manifest.json").exists():
                try:
                    self.package_inputs(s, path)
                except (OSError, KeyError, ValueError) as exc:
                    report["missingBuildDependency"] = str(exc)
            env = dict(os.environ, ZIG=str(ZIG), SO2SRC_LIBDIR=str(self.library_dir(path)))
            env.setdefault("SO2SRC_SYSROOT", str(s.get("profile", {}).get("sysroot") or target_paths.sysroot()))
            stage = work / "delivery.new"
            if stage.exists():
                shutil.rmtree(stage)
            if state == "passed":
                try:
                    original_info = read_json(work / "index.json")
                    opaque.check(work / "original.so", path, original_info, read_json(path / "build-manifest.json"),
                                 [u.get("key", u["name"]) for u in original_info["units"]])
                except (ValueError, OSError, KeyError, consumers.LibClangABIError, subprocess.SubprocessError) as exc:
                    state = report["status"] = "partial"
                    report["reason"] = "未证字段消费检查失败 · " + str(exc)
            ledger = delivery.export(
                work / "original.so", path, stage, read_json(work / "index.json"),
                report.get("comparison", {}), env, whole=state == "passed", files=self.export_files(path), metrics_dir=work,
            )
            report["boundaries"] = {k: ledger[k] for k in ("exact", "total", "wholeLibrary", "error") if k in ledger}
            if budget and budget["stop"]:
                try:
                    report["cutoffReplay"] = _cutoff_replay(work, stage, env, ledger)
                except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
                    report.update(status="partial", reason=str(exc), cutoffReplay=None)
                    report.pop("boundaries")
                    report["metrics"] = run_metrics.snapshot(work, finish=True)
                    write_json(work / "report.json", report)
                    shutil.rmtree(stage)
                    return dict(status="partial", reason=str(exc)), dict(files=files, metrics=report["metrics"])
            # A complete draft can still be useful if isolating it changes codegen
            # or fails entirely. Keep its proofs and inputs out of project.zip.
            if (state == "partial" and (path / "build-manifest.json").is_file()
                    and not s.get("partialInitialization") and not s.get("partialGraph") and report.get("comparison")
                    and any(u.get("object_exact") for u in report["comparison"]["units"])):
                try:
                    with run_metrics.replay_trial(work, "candidate", len(package.project_units(path)) or 1):
                        report["candidate"] = verify_candidate.publish(work / "original.so", path, work, env)
                    files.append("candidate.zip")
                except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
                    report["candidateError"] = str(exc)
            report["metrics"] = run_metrics.snapshot(work, finish=True)
            write_json(work / "report.json", report)
            tmp = work / "project.zip.new"
            with ZipFile(tmp, "w", ZIP_DEFLATED) as z:
                for entry in sorted(stage.rglob("*")):
                    if entry.is_file():
                        z.write(entry, entry.relative_to(stage).as_posix())
                if state == "passed":
                    for name in ("candidate.so", "independent.json", "independent-instructions.jsonl"):
                        z.write(work / "clean" / name, name)
                for filename, base in (
                    ("types.json", work),
                    ("init-evidence.json", work),
                    ("function-evidence.json", work),
                    ("analysis-evidence.json", work),
                    ("provider-types.json", work),
                    ("instructions.jsonl", self.attempt(s, turn)),
                ):
                    if (base / filename).exists():
                        z.write(base / filename, filename)
                z.write(work / "report.json", "report.json")
            if (work / "delivery").exists():
                shutil.rmtree(work / "delivery")
            stage.replace(work / "delivery")
            tmp.replace(work / "project.zip")
            files.extend(["boundaries.json", "project.zip"])
        else:
            report["metrics"] = run_metrics.snapshot(work, finish=True)
            write_json(work / "report.json", report)
        return dict(status=state, reason=report["reason"]), dict(
            files=files, selectedAttempt=turn, status=state, metrics=report["metrics"], boundaries=report.get("boundaries"),
            candidate=report.get("candidate")
        )
