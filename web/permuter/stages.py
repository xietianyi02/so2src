"""Rank candidate compiler options on representative functions."""

import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

import leaf_probe
import obj_verify
import project_layout
import run_metrics
import toolchains
from elf_verify import (
    compare_with_functions,
)


class ProbeStages:
    def sweep_flags(self, out, profile, flags, build, units, project=()):
        from function_repair import rank as snapshot_rank
        original = out.parent / "original.so"
        leaves = leaf_probe.representatives(units)
        selected = {u.get("key", u["name"]) for u in leaves}
        full_source = project_layout.draft(out)
        if len(project) > 1:
            micro_source = full_source
        else:
            micro_source = leaf_probe.translation_unit(full_source, selected, profile.get("language", "c"))
        candidates = list(toolchains.variants(profile))
        # If a strong signal is only visible in a caller outside the leaf set,
        # the observed option remains first among otherwise equal leaf scores.
        if any(profile.get("compilerHints", {}).values()):
            candidates = [*candidates[:1], flags, *candidates[1:]]
        else:
            candidates.insert(0, flags)
        variants = list(dict.fromkeys(tuple(v) for v in candidates))
        trials = []
        with TemporaryDirectory(dir=out) as temp:
            def probe(item):
                number, options = item
                folder = Path(temp) / str(number)
                folder.mkdir()
                start = monotonic()
                project_layout.materialize(folder, micro_source.decode(), project)
                logs = build(folder, list(options), stage="object")
                narrowed = micro_source != full_source
                if narrowed and logs[-1]["code"]:
                    # An omitted body can be required by a compiler attribute or macro.
                    project_layout.materialize(folder, full_source.decode(), project)
                    logs = build(folder, list(options), stage="object")
                    narrowed = False
                record = dict(flags=list(options), stage="object", reducedSource=narrowed,
                              functions=[u["name"] for u in leaves])
                if logs[-1]["code"]:
                    record["error"] = logs[-1]["stderr"][-1500:]
                    if logs[-1].get("reusedFrontendError"):
                        record["reusedFrontendError"] = True
                else:
                    bodies = obj_verify.probe(original, folder / "candidate.o", units, selected)
                    record["objectScore"] = leaf_probe.score(bodies, leaves)
                record["objectSeconds"] = round(monotonic() - start, 4)
                run_metrics.record(out.parent, "workDone")
                return folder, record, logs

            run_metrics.record(out.parent, "workPlan", scope="flags", total=len(variants))
            with ThreadPoolExecutor(max_workers=3) as pool:
                measured = list(pool.map(probe, enumerate(variants)))
            trials.extend(record for _, record, _ in measured)
            best = None
            failure = measured[0]
            finalists = list(leaf_probe.finalists(measured))
            run_metrics.record(out.parent, "workPlan", scope="links", total=len(finalists))
            for folder, record in finalists:
                record["stage"] = "link"
                start = monotonic()
                if record["reducedSource"]:
                    project_layout.materialize(folder, full_source.decode(), project)
                    logs = build(folder, record["flags"], stage="full")
                else:
                    logs = build(folder, record["flags"], stage="link")
                record["linkSeconds"] = round(monotonic() - start, 4)
                if logs[-1]["code"]:
                    record["error"] = logs[-1]["stderr"][-1500:]
                    failure = folder, record, logs
                else:
                    comparison = compare_with_functions(original, folder / "candidate.so", units,
                                                        object_path=folder / "candidate.o")
                    score = snapshot_rank(comparison, comparison["exact"])
                    record.update(linkScore=score, matchedBytes=comparison["matchedBytes"])
                    if best is None or score > best[0]:
                        best = score, folder, logs
                run_metrics.record(out.parent, "workDone")
            if best:
                _, folder, logs = best
            else:
                folder, _, logs = failure
            generated = ["build.sh", "linked.json", "toolchain.json", "candidate.o", "candidate.so", "headers.d"]
            if project:
                generated.extend(["project.json", "CMakeLists.txt"])
                project_layout.materialize(out, full_source.decode(), project)
                generated.extend(tu["object"] for tu in project)
                generated.extend(str(Path(tu["object"]).with_suffix(".d")) for tu in project)
            for name in generated:
                if (folder / name).is_file():
                    (out / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(folder / name, out / name)
        return logs, trials
