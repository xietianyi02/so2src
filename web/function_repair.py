"""Measure independent source edits before merging them into the next compilable snapshot."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import difflib
import os
import shutil

from elftools.elf.elffile import ELFFile

import layout_align
import clang_frontend
import obj_verify
import run_metrics
import local_search
import link_gc
import source_batches
import project_layout
from permuter import placement
from rebuild import project_units
from elf_verify import compare_with_functions
from stage_runtime import read_json, write_json
from source_safety import safe_source

FUNCTION_ROUNDS = max(1, int(os.environ.get("SO2SRC_FUNCTION_ROUNDS", 8)))


def exact_body(row):
    if "object" in row:
        return row["object_exact"]
    return row["classification"] in ("same-address", "moved", "pc-relative-only")


def rank(report, match=False):
    units = report["units"][: report["functionSummary"]["total"]]
    return [
        int(match),
        sum(
            u["originalBytes"]
            for u in units
            if u.get("object_exact")
            or u["classification"] in ("same-address", "moved", "pc-relative-only")
        ),
        -len(report.get("bindingDifferences", {})),
        report.get("instructions", 0),
        sum(u.get("object", {}).get("alignment", {}).get("alignedEncodings", 0)
            for u in units if not u.get("object_exact")),
        sum(u.get("matchedAtOffset", 0) for u in units),
        report["matchedBytes"],
        sum(report.get("dataChecks", {}).get("sections", {}).values())
        + int(report.get("dataChecks", {}).get("relocationsEqual", False)),
    ]


def quality(row):
    obj = row.get("object", {})
    return dict(
        exact=exact_body(row),
        sizeGap=abs(
            row["originalBytes"] - obj.get("objectBytes", row["candidateBytes"])
        ),
        matched=obj.get("matchedInstructions", row.get("matchedAtOffset", 0)),
        unmatchedBytes=row["originalBytes"] - obj.get("matchedBytes", 0),
        structuralGap=obj.get("alignment", {}).get("structuralGap"),
        aligned=obj.get("alignment", {}).get("alignedEncodings"),
        incorrectReferences=sum(not r["equal"] for r in obj.get("relocations", ())),
    )


def improves(before, after):
    if after["exact"] != before["exact"]:
        return after["exact"]
    old = (before["sizeGap"], -before["matched"], before["unmatchedBytes"])
    new = (after["sizeGap"], -after["matched"], after["unmatchedBytes"])
    if before.get("structuralGap") is not None:
        if after.get("structuralGap") is None:
            return False
        old += (before["structuralGap"], -before["aligned"], before["incorrectReferences"])
        new += (after["structuralGap"], -after["aligned"], after["incorrectReferences"])
        if new[1:] == old[1:]:
            return False  # shrinking alone did not recover any additional evidence
    return new != old and all(x <= y for x, y in zip(new, old))


def source_map(out, units, language):
    path = out / "source-map.json"
    source = project_layout.draft(out)
    fingerprint = sha256(source).hexdigest()
    plan = project_units(out)
    cpp = any(tu["language"] == "c++" for tu in plan) if plan else language == "c++"
    saved = read_json(path) if path.is_file() else {}
    valid = saved.get("sha256") == fingerprint
    if valid and (not cpp or saved.get("cppRangeVersion") == 2):
        return saved
    snippets = project_layout.parts(source.decode(), plan) if plan else [source.decode()]
    spans, regions, duplicate, pinned = {}, {}, set(), set()
    complete = True
    offset = 0
    for i, snippet in enumerate(snippets):
        tu = plan[i] if plan else dict(language=language, addresses=[u.get("address") for u in units])
        names = {}
        for unit in units:
            if unit.get("address") in tu["addresses"]:
                names.setdefault(unit["name"], []).append(unit.get("key", unit["name"]))
        raw = snippet.encode()
        header_end = len(raw)
        records = []
        if tu["language"] == "c++":
            profile = read_json(out / "toolchain.json") if (out / "toolchain.json").is_file() else {}
            current = tu if plan else dict(tu, source="candidate.c")
            roots = clang_frontend.tree(out, current, profile)
            complete &= bool(roots)
            prefix = (out / current["source"]).stat().st_size - len(raw)
            records = clang_frontend.definitions(roots, prefix, raw)
            # A pre-build map can carry explicit fragment boundaries. Never
            # infer overloaded names from an incomplete syntax tree.
            if not roots and valid:
                for key, (lo, hi) in saved.get("functions", {}).items():
                    if offset <= lo < hi <= offset + len(raw):
                        spans[key] = [lo, hi]
                        header_end = min(header_end, lo - offset)
                        pinned.add(key)
        else:
            tree = source_batches.parse(snippet, tu["language"])
            for node in source_batches.descendants(tree, "function_definition"):
                records.append((source_batches.declarator_name(node), node.start_byte,
                                node.end_byte, node.parent.type != "translation_unit"))
        for name, start, end, fixed in records:
            header_end = min(header_end, start)
            if len(names.get(name, ())) != 1:
                continue
            key = names[name][0]
            if key in spans:
                duplicate.add(key)
            spans[key] = [offset + start, offset + end]
            if fixed:
                pinned.add(key)
        for keys in names.values():
            for key in keys:
                regions[key] = [offset, offset + header_end]
        offset += len(snippet.encode()) + len(project_layout.SEPARATOR.encode())
    for name in duplicate:
        spans.pop(name)
    result = dict(sha256=fingerprint, functions=spans, interfaces=regions,
                  sharedBytes=min((a for a, b in spans.values()), default=len(source)))
    if cpp:
        result["pinned"] = sorted(pinned - duplicate)
        if complete:
            result["cppRangeVersion"] = 2
    if valid and "frozen" in saved:
        result["frozen"] = saved["frozen"]
    return result



def splice(raw, mapping, replacements, order=None):
    """Splice only indexed definitions, keeping intervening declarations and comments."""
    parts = []
    spans = {}
    cursor = length = 0
    slots = sorted(mapping["functions"], key=lambda name: mapping["functions"][name][0])
    for slot, name in zip(slots, order or slots, strict=True):
        start, end = mapping["functions"][slot]
        left, right = mapping["functions"][name]
        gap = raw[cursor:start]
        body = replacements.get(name, raw[left:right])
        parts.extend((gap, body))
        length += len(gap)
        spans[name] = [length, length + len(body)]
        length += len(body)
        cursor = end
    parts.append(raw[cursor:])
    source = b"".join(parts)
    updated = dict(mapping, functions=spans, sha256=sha256(source).hexdigest())
    if "interfaces" in mapping:
        # Each interface precedes its TU's first body. Earlier units can grow
        # when an edit is accepted, even if this TU's own text was untouched.
        from bisect import bisect_right
        ends, deltas = [], [0]
        for slot, name in zip(slots, order or slots, strict=True):
            old_start, old_end = mapping["functions"][slot]
            start, end = spans[name]
            ends.append(old_end)
            deltas.append(deltas[-1] + (end-start) - (old_end-old_start))
        updated["interfaces"] = {name: [p+deltas[bisect_right(ends, p)] for p in bounds]
                                 for name, bounds in mapping["interfaces"].items()}
    return source, updated



def initializer_difference(row):
    # Show the first instruction-shape change even when earlier RIP targets
    # have moved. The independent byte comparison remains authoritative.
    import re

    window = []
    assembly = row.get("object", {}).get("assembly", [])
    for index, pair in enumerate(assembly):

        def instruction(side):
            return (pair.get(side) or {}).get("instruction", "")

        if re.sub(r"\[[^]]+\]", "[mem]", instruction("original")) != re.sub(
            r"\[[^]]+\]", "[mem]", instruction("candidate")
        ):
            window = [
                [
                    p["offset"],
                    (p.get("original") or {}).get("instruction"),
                    (p.get("candidate") or {}).get("instruction"),
                ]
                for p in assembly[max(0, index - 6) : index + 18]
            ]
            break
    return dict(quality=quality(row), firstInstructionDifferences=window)


def initializer_preamble(work, prior, project, unit, raw, mapped, symbol, before, history):
    """Localize compiler-emitted startup to non-local definitions before the first indexed body."""
    import init_evidence
    import model_agent
    from elf_verify import inspect

    index = project.index(unit)
    parts = project_layout.parts(raw.decode(), project)
    offset = sum(len(part.encode()) + len(project_layout.SEPARATOR.encode()) for part in parts[:index])
    stop = offset + len(parts[index].encode())
    spans = [lo for lo, _ in mapped["functions"].values() if offset <= lo < stop]
    if not spans:
        return
    stop = min(spans)
    if offset == stop:
        return
    original = read_json(work / "init-evidence.json")
    path = prior / "candidate.so"
    candidate = init_evidence.collect(path, inspect(path)["units"])

    def effects(ledger):
        found = next(((k, v) for k, v in ledger["initializers"].items() if v["name"] == symbol), None)
        if not found:
            return {}
        address, fn = found
        runs = init_evidence.factory_runs(fn)
        # The immutable source headers already contain the calls and both stores.
        # Preserve their position and endpoints in this comparison as a single row.
        reduced = list(fn["events"])
        for run in reversed(runs):
            a, b = run[0], run[-1]
            reduced[a["start"] : b["end"]] = [
                dict(
                    pc=fn["events"][a["start"]]["pc"],
                    write={
                        "factoryRun": a["function"],
                        "first": a["symbol"],
                        "last": b["symbol"],
                        "count": len(run),
                    },
                    value=None,
                )
            ]
        return init_evidence.compact(
            dict(initializers={address: dict(fn, events=reduced)}, relativeTables=[]), [address]
        )

    old = raw[offset:stop]
    request = dict(
        phase="initializer-preamble",
        symbol=symbol,
        previous=old.decode(),
        expected=effects(original),
        observed=effects(candidate),
        comparison=before,
        rejectedAttempts=history,
        file=unit["source"],
        requiredHeaders=list(unit.get("extraHeaders", {})),
        typeDeclarations=unit["headerText"],
    )
    text, call = model_agent.generate(request, log_path=work / "model-calls.jsonl")
    replacement = (
        safe_source(
            text, declarations=True, language=unit["language"], **project_layout.source_policy(project)
        )
        .encode()
        .rstrip()
        + b"\n\n"
    )
    source = raw[:offset] + replacement + raw[stop:]
    delta = len(replacement) - len(old)

    def shift(pos):
        if offset < pos < stop:
            return offset + len(replacement.rstrip())
        return pos + delta if pos >= stop else pos

    mapped = dict(
        mapped,
        sha256=sha256(source).hexdigest(),
        sharedBytes=shift(mapped["sharedBytes"]),
        functions={k: [shift(a), shift(b)] for k, (a, b) in mapped["functions"].items()},
        interfaces={k: [shift(a), shift(b)] for k, (a, b) in mapped.get("interfaces", {}).items()},
    )
    return source, mapped, call


def store_verdict(out, units, language, report):
    mapping = source_map(out, units, language)
    mapping["frozen"] = [u["key"] for u in report["units"] if u.get("object_exact")]
    write_json(out / "source-map.json", mapping)


def layout_variants(raw, mapping, config, units, original, candidate, profile, *, anchor_only=False):
    project = project_units(candidate.parent)
    if run_metrics.enabled():
        anchor = link_gc.anchor_trial(original, candidate, profile, config)
        if anchor:
            yield "按原库首个可执行节地址对齐 .text", raw, mapping, anchor
    if anchor_only:
        return
    for label, source, options in layout_align.trials(raw, config, original, candidate, profile, project,
                                                      units=units if run_metrics.enabled() else ()):
        yield label, source, mapping, options
    by_address = {u.get("key", u["name"]): u["address"] for u in units}
    slots = sorted(mapping["functions"], key=lambda n: mapping["functions"][n][0])
    # Reorder only within each compiled file.
    order = []
    cursor = 0
    for part in raw.split(project_layout.SEPARATOR.encode()):
        local = [n for n in slots if cursor <= mapping["functions"][n][0] < cursor+len(part)]
        fixed = set(mapping.get("pinned", ()))
        movable = iter(sorted((n for n in local if n not in fixed), key=lambda n: by_address[n]))
        order.extend(n if n in fixed else next(movable) for n in local)
        cursor += len(part) + len(project_layout.SEPARATOR.encode())
    ordered, remapped = splice(raw, mapping, {}, order)
    if slots != order:
        yield "定义按原库地址排序", ordered, remapped, config
    with original.open("rb") as a, candidate.open("rb") as b:
        old, new = ELFFile(a), ELFFile(b)

        def exports(elf):
            tab = elf.get_section_by_name(".dynsym")
            return (
                {s.name for s in tab.iter_symbols() if s["st_shndx"] != "SHN_UNDEF"}
                if tab
                else set()
            )

        expected, actual = exports(old), exports(new)
        style = ",".join(
            n
            for n in ("sysv", "gnu")
            if old.get_section_by_name(".hash" if n == "sysv" else ".gnu.hash")
            is not None
        )
    replacements = {}
    for name in (expected ^ actual) & remapped["functions"].keys():
        start, end = remapped["functions"][name]
        body = ordered[start:end]
        visibility = b"default" if name in expected else b"hidden"
        if b'visibility("' not in body:
            replacements[name] = (
                b'__attribute__((visibility("' + visibility + b'"))) ' + body
            )
    if replacements:
        source, index = splice(ordered, remapped, replacements)
        yield "按动态符号表对齐可见性", source, index, config
    for flag in (
        "-fno-toplevel-reorder",
        "-fno-reorder-functions",
        "-ffunction-sections",
    ):
        if flag not in config["flags"]:
            yield "验证编译单元排序 " + flag, ordered, remapped, dict(
                config, flags=[*config["flags"], flag]
            )
    if style:
        flag = "--hash-style=" + ("both" if "," in style else style)
        if profile["kind"] in ("native", "sysroot", "oci") and profile.get(
            "linkDriver", "ld" not in profile
        ):
            flag = "-Wl," + flag
        if flag not in config["ldflags"]:
            yield "按 ELF 哈希节重链", ordered, remapped, dict(
                config, ldflags=[*config["ldflags"], flag]
            )


def repair_round(runner, state):
    import model_agent
    work, prior = runner.folder(state), runner.attempt(state)
    turn = state["turn"] + 1
    out = runner.attempt(state, turn)
    out.mkdir(exist_ok=True)
    info = read_json(work / "index.json")
    units = info["units"]
    evidence = {u.get("key", u["name"]): u for u in read_json(work / "evidence.json")}
    previous = read_json(prior / "verify.json")
    rows = {u.get("key", u["name"]): u for u in previous["units"][: len(units)]}
    language = state.get("language", "c")
    mapping = source_map(prior, units, language)
    raw = project_layout.draft(prior)
    profile = state["profile"]
    built = read_json(prior / "toolchain.json")
    config = dict(flags=built["selectedFlags"], ldflags=built.get("ldflags", []), layout=built.get("layout", {}))
    original = work / "original.so"
    libraries = runner.library_dir(prior)
    linked = read_json(prior / "linked.json")
    frozen = set(mapping.get("frozen", []))
    history = {k: list(v) for k, v in state.get("rejectedAttempts", {}).items()}
    rounds = dict(state.get("functionRounds", {}))
    tried_layout = list(state.get("layoutTrials", []))
    selected = state["diagnosis"].get("names", [])
    project = info.get("translationUnits", [])
    owners = {a: tu for tu in project for a in tu["addresses"]}

    def measure(source, options, target=None):
        with TemporaryDirectory(dir=out) as temporary:
            folder = Path(temporary)
            project_layout.materialize(folder, source.decode(), project)
            args = (
                folder,
                info["soname"],
                state.get("opt", "-O2"),
                language,
                state.get("framePointer", False),
                linked,
                dict(profile, ldflags=options["ldflags"], layout=options.get("layout", {})),
                options["flags"],
                libraries,
                info["dependencies"],
            )
            place_inputs = options.pop("placeInputs", False)
            link_only = options.pop("linkOnly", False)
            if link_only:
                if source != raw or target is not None or place_inputs or options["flags"] != config["flags"]:
                    raise ValueError("仅链接试验不能改变源码或编译参数")
                for tu in project:
                    obj = tu["object"]
                    shutil.copyfile(prior / obj, folder / obj)
                    dep = Path(obj).with_suffix(".d")
                    if (prior / dep).is_file():
                        shutil.copyfile(prior / dep, folder / dep)
            if place_inputs:
                logs = runner.build_files(*args, stage="object", project=project, metrics_dir=work)
                if logs[-1]["code"]:
                    return None, logs[-1]["stderr"][-1800:]
                if not placement.place(original, folder, project, options):
                    return None, "没有可单独定位的函数节"
            if target is not None:
                target_object = None
                owner = owners.get(int(rows[target]["address"], 16))
                if owner and len(project) > 1:
                    target_object = owner["object"]
                    for tu in project:
                        obj = tu["object"]
                        if obj != target_object:
                            shutil.copyfile(prior / obj, folder / obj)
                            depfile = Path(obj).with_suffix(".d")
                            if (prior / depfile).is_file():
                                shutil.copyfile(prior / depfile, folder / depfile)
                logs = runner.build_files(*args, stage="object", project=project, target_object=target_object, metrics_dir=work)
                if logs[-1]["code"]:
                    return None, logs[-1]["stderr"][-1800:]
                objects = obj_verify.probe(original, folder / "candidate.o", units, frozen | {target})
                broken = sorted(n for n in frozen if not objects.get(n, {}).get("object_exact"))
                if broken:
                    run_metrics.record(work, "frozen", functions=broken, stage="object", turn=turn)
                    return None, dict(stage="object", brokenFrozen=broken)
                body = objects.get(target)
                if body:
                    trial_quality = quality(dict(rows[target], object=body, object_exact=body["object_exact"]))
                    if not improves(quality(rows[target]), trial_quality):
                        return None, dict(trial_quality, stage="object")
                # An unpaired target may still have measurable linked instructions.
            stage = "link" if target is not None or place_inputs or link_only else "full"
            logs = runner.build_files(*args, stage=stage, project=project, metrics_dir=work)
            if logs[-1]["code"]:
                return None, logs[-1]["stderr"][-1800:]
            report = compare_with_functions(
                original,
                folder / "candidate.so",
                units,
                object_path=folder / "candidate.o",
            )
            exact = {u["key"] for u in report["units"] if u.get("object_exact")}
            if frozen - exact:
                run_metrics.record(work, "frozen", functions=sorted(frozen - exact), stage="linked", turn=turn)
                return None, dict(stage="linked", brokenFrozen=sorted(frozen - exact))
            if report["exact"]:
                from elf_verify import load_data_checks
                report["dataChecks"] = load_data_checks(original, folder / "candidate.so")
            return report, ""

    def acceptable(report, names):
        if report is None:
            return False
        measured = {u["key"]: u for u in report["units"][: len(units)]}
        return all(measured[n].get("object_exact") for n in frozen) and all(
            improves(quality(rows[n]), quality(measured[n])) for n in names
        )

    # Build at most one AST per physical TU per round. The draft is a
    # concatenation, but Clang offsets are local to a file including its header.
    from threading import Lock
    trees, tree_lock = {}, Lock()
    materialized = project_units(prior)

    def context_for(unit, start):
        tu = unit if materialized else {"language": language, "source": "candidate.c"}
        path = tu["source"]
        with tree_lock:
            if path not in trees:
                offset = 0
                body = raw
                if materialized:
                    for owner, part in zip(materialized, project_layout.parts(raw.decode(), materialized), strict=True):
                        body = part.encode()
                        if owner["source"] == path:
                            break
                        offset += len(body) + len(project_layout.SEPARATOR.encode())
                source = (prior / path).read_bytes()
                roots = clang_frontend.tree(prior, tu, built) if source.endswith(body) else []
                trees[path] = roots, len(source) - len(body) - offset
            roots, shift = trees[path]
        return roots, shift + start

    def repair(name):
        unit = owners.get(int(rows[name]["address"], 16), {})
        lang = unit.get("language", language)
        lo, hi = mapping.get("interfaces", {}).get(name, [0, mapping["sharedBytes"]])
        shared = raw[lo:hi].decode()
        before = quality(rows[name])
        failures = []
        start, end = mapping["functions"][name]
        context = dict(
            comparison=rows[name],
            rejectedAttempts=history.get(name, []),
            baseline=before,
            attempt=turn,
        )
        known = {f["code_sha256"] for f in history.get(name, [])}
        def evaluate(variants, local=False):
            best = None
            tried = 0
            for variant in variants:
                hypothesis = variant["hypothesis"]
                fragment = variant["source"].strip()
                fingerprint = sha256(fragment.encode()).hexdigest()
                summary = None
                try:
                    fragment = source_batches.definition(
                        safe_source(fragment, language=lang, **project_layout.source_policy(project)), evidence[name]["name"], lang, set()
                    ).encode()
                    fingerprint = sha256(fragment).hexdigest()
                    if fingerprint in known:
                        continue
                    known.add(fingerprint)
                    if fragment == raw[start:end]:
                        summary = dict(before, reason="定义未改变")
                    else:
                        if local:
                            if tried >= local_search.budget():
                                break
                            run_metrics.record(work, "localTrial", turn=turn, function=name, hypothesis=hypothesis)
                            tried += 1
                        source, _ = splice(raw, mapping, {name: fragment})
                        report, error = measure(source, config, target=name)
                        if report:
                            row = next(u for u in report["units"] if u["key"] == name)
                            summary = quality(row)
                            if acceptable(report, [name]) and (
                                not best or improves(best[2], summary)
                            ):
                                best = (fragment, hypothesis, summary)
                                if summary["exact"]:
                                    break
                                continue
                        else:
                            summary = error if isinstance(error, dict) else dict(buildError=error)
                except ValueError as exc:
                    summary = dict(error=str(exc))
                failures.append(
                    dict(
                        attempt=turn,
                        hypothesis=hypothesis,
                        code_sha256=fingerprint,
                        resulting_diff_summary=summary,
                    )
                )
            return best

        variants = (dict(source=code.decode(), hypothesis=label) for label, code in
                    local_search.candidates(raw[start:end], lang, rows[name],
                        context=context_for(unit, start) if local_search.enabled(rows[name]) else None))
        best = evaluate(variants, local=True)
        if best or offline:
            return best, failures, dict(provider="local", hypothesis=best[1] if best else None)
        context["rejectedAttempts"] = [*context["rejectedAttempts"], *failures]
        try:
            proposal, call = runner.generate_source(
                work,
                [evidence[name]],
                raw[start:end].decode(),
                context,
                dict(profile, language=lang, cflags=config["flags"]),
                shared,
            )
        except ValueError as exc:
            return (
                None,
                [
                    dict(
                        attempt=turn,
                        hypothesis="生成或源码检查失败",
                        code_sha256=None,
                        resulting_diff_summary=dict(error=str(exc)),
                    )
                ],
                {},
            )
        variants = [
            dict(source=proposal, hypothesis=call["hypothesis"]),
            *call.pop("alternatives", []),
        ]
        best = evaluate(variants)
        return best, failures, call

    source, mapped, options = raw, mapping, config
    calls, accepted = {}, {}
    binding_selected = False
    if state["diagnosis"]["action"] == "repair-functions" and project:
        for hypothesis, trial, settings in layout_align.trials(
                raw, config, original, prior / "candidate.so", profile, project, before_body_repair=True,
                units=units if run_metrics.enabled() else ()):
            if any(prefix + hypothesis in tried_layout for prefix in ("对象试编 ", "绑定试编 ")):
                continue
            tried_layout.append("对象试编 " + hypothesis)
            report, _ = measure(trial,settings)
            if acceptable(report,[]) and rank(report,report["exact"]) > rank(previous,previous["exact"]):
                source,options,binding_selected = trial,settings,True
                break
    if state["diagnosis"]["action"] == "repair-layout":
        for hypothesis, trial, trial_map, settings in layout_variants(
            raw, mapping, config, units, original, prior / "candidate.so", profile,
            anchor_only=state["diagnosis"].get("anchorOnly", False),
        ):
            if hypothesis in tried_layout:
                continue
            tried_layout.append(hypothesis)
            report, _ = measure(trial, settings)
            if acceptable(report, []) and (
                rank(report, report["exact"]) > rank(previous, previous["exact"])
                or report["allocatedSectionsEqual"]
                and not previous["allocatedSectionsEqual"]
            ):
                source, mapped, options = trial, trial_map, settings
                break
        else:
            return dict(
                status="partial",
                halt=True,
                layoutTrials=tried_layout,
                reason="布局候选已复编，剩余差异见逐地址账本",
            ), dict(layoutTrials=tried_layout)
    elif not binding_selected:
        offline = os.environ.get("SO2SRC_SOURCE_MODE") == "evidence"
        names = [
            n
            for n in selected
            if n in mapping["functions"] and n in evidence and n not in frozen
        ]
        startup = [n for n in selected if n in evidence and n not in frozen and
                   evidence[n]["name"].startswith("_GLOBAL__sub_I_") and
                   int(rows[n]["address"],16) in owners and (work / "init-evidence.json").is_file()]
        if offline:
            startup = []
        if not names and not startup:
            return (
                dict(
                    status="partial", halt=True, reason="待修定义没有可验证的源码范围"
                ),
                {},
            )
        unavailable = {}
        def tracked_repair(name):
            try:
                return repair(name)
            finally:
                run_metrics.record(work, "workDone")

        run_metrics.record(work, "workPlan", scope="repairs", total=len(names))
        with ThreadPoolExecutor(max_workers=max(1, min(4, len(names)))) as pool:
            futures = {name: pool.submit(tracked_repair, name) for name in names}
            for name, future in futures.items():
                rounds[name] = rounds.get(name, 0) + 1
                try:
                    best, failures, call = future.result()
                except model_agent.CodexUnavailable as exc:
                    # A failed request must not discard other measured edits.
                    unavailable[name] = str(exc)
                    calls[name] = dict(error=str(exc))
                    continue
                history.setdefault(name, []).extend(failures)
                calls[name] = call
                if best:
                    accepted[name] = best
        if offline and not accepted:
            return dict(status="partial", halt=True, reason="已用尽离线源码证据"), dict(calls=calls, rejectedAttempts=history)
        if unavailable and len(unavailable) == len(names) and not startup:
            return dict(status="partial", halt=True, reason=next(iter(unavailable.values()))), dict(calls=calls)
        edits = {n: v[0] for n, v in accepted.items()}
        source, mapped = splice(raw, mapping, edits)
        if len(edits) > 1:
            combined, _ = measure(source, config)
            if not acceptable(combined, edits):
                # Shared-TU optimization can couple otherwise independent edits.
                merged = {}
                for name, fragment in edits.items():
                    trial = dict(merged, **{name: fragment})
                    trial_source, trial_map = splice(raw, mapping, trial)
                    report, error = measure(trial_source, config)
                    if acceptable(report, trial):
                        merged = trial
                    else:
                        _, hypothesis, _ = accepted.pop(name)
                        summary = (
                            next(
                                (
                                    quality(u)
                                    for u in report["units"]
                                    if u["key"] == name
                                ),
                                {},
                            )
                            if report
                            else {}
                        )
                        history[name].append(
                            dict(
                                attempt=turn,
                                hypothesis=hypothesis,
                                code_sha256=sha256(fragment).hexdigest(),
                                resulting_diff_summary=dict(
                                    summary,
                                    reason=error or "合并后回退或已冻结函数变化",
                                ),
                            )
                        )
                source, mapped = splice(raw, mapping, merged)

        if not accepted and startup:
            name = startup[0]
            unit = owners[int(rows[name]["address"], 16)]
            rounds[name] = rounds.get(name, 0) + 1
            try:
                candidate = initializer_preamble(
                    work,
                    prior,
                    project,
                    unit,
                    raw,
                    mapping,
                    evidence[name]["name"],
                    initializer_difference(rows[name]),
                    history.get(name, []),
                )
                if candidate:
                    trial, offsets, calls[name] = candidate
                    report, error = measure(trial, config, target=name)
                    if acceptable(report, [name]):
                        source, mapped = trial, offsets
                        accepted[name] = (None, "按原库初始化账本修复静态对象定义和顺序")
                    else:
                        history.setdefault(name, []).append(
                            dict(
                                attempt=turn,
                                stage="initializer",
                                code_sha256=sha256(trial).hexdigest(),
                                resulting_diff_summary=error or "未改善",
                            )
                        )
            except (ValueError, model_agent.CodexUnavailable) as exc:
                history.setdefault(name, []).append(
                    dict(attempt=turn, stage="initializer", error=str(exc), code_sha256=None)
                )
    for name in accepted:
        if calls.get(name, {}).get("provider") == "local":
            run_metrics.record(work, "localAccepted", turn=turn, function=name)
    project_layout.materialize(out, source.decode(), project)
    write_json(out / "source-map.json", mapped)
    write_json(out / "units.json", read_json(prior / "units.json"))
    write_json(out / "repair-build.json", options)
    record = dict(
        calls=calls,
        acceptedHypotheses={n: v[1] for n, v in accepted.items()},
        rejectedAttempts=history,
        functionRounds=rounds,
        layoutTrials=tried_layout,
    )
    write_json(out / "repair.json", record)
    diff = "".join(
        difflib.unified_diff(
            raw.decode().splitlines(True), source.decode().splitlines(True)
        )
    )
    changes = dict(
        turn=turn,
        diagnosis={},
        status="running",
        rejectedAttempts=history,
        functionRounds=rounds,
        layoutTrials=tried_layout,
        reason="本轮修复已逐函数试编",
    )
    # The public event carries the measured hypotheses alongside the immutable source snapshot.
    return changes, dict(
        record, diff=diff, agent="函数修复与本地试编", functions=list(accepted)
    )
