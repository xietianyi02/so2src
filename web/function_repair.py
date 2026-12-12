"""Measure independent source edits before merging them into the next compilable snapshot."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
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


def location(path, files, start, end):
    return dict(file=path, sha256=files[path], span=[start, end])


def fragment(source, record):
    path = record["file"]
    start, end = record["span"]
    raw = source.get(path)
    if (raw is None or sha256(raw).hexdigest() != record["sha256"]
            or not 0 <= start <= end <= len(raw)):
        raise ValueError("过期或越界的源码范围 " + path)
    return raw[start:end]


def source_map(out, units, language):
    """Re-index physical files. Never carry a range through a changed include environment."""
    path = out / "source-map.json"
    source = project_layout.draft(out)
    files = project_layout.versions(source)
    fingerprint = project_layout.fingerprint(source)
    plan = project_units(out) or [dict(language=language, source="candidate.c",
                                      addresses=[u.get("address") for u in units])]
    saved = read_json(path) if path.is_file() else {}
    profile = read_json(out / "toolchain.json") if (out / "toolchain.json").is_file() else {}
    valid = (saved.get("schema") == 2 and saved.get("files") == files
             and saved.get("sha256") == fingerprint)
    spans, regions, duplicate, pinned, unresolved = {}, {}, set(), set(), []
    for tu in plan:
        file = tu["source"]
        raw = source[file]
        names = {}
        for unit in units:
            if unit.get("address") in tu["addresses"]:
                names.setdefault(unit["name"], []).append(unit.get("key", unit["name"]))
        records = []
        if tu["language"] == "c++":
            roots = clang_frontend.tree(out, tu, profile)
            records = clang_frontend.definitions(roots, 0, raw)
            if not roots:
                unresolved.append(file)
                # Explicit per-symbol fragments from generation are usable only
                # against the same bytes and only if Clang could not parse this TU.
                if valid:
                    for name, keys in names.items():
                        if len(keys) != 1:
                            continue
                        ref = saved.get("functions", {}).get(keys[0])
                        if ref and ref["file"] == file and fragment(source, ref):
                            records.append((name, *ref["span"], True))
        else:
            tree = source_batches.parse(raw.decode(), tu["language"])
            for node in source_batches.descendants(tree, "function_definition"):
                records.append((source_batches.declarator_name(node), node.start_byte,
                                node.end_byte, node.parent.type != "translation_unit"))
        header_end = min((row[1] for row in records), default=len(raw))
        for name, start, end, fixed in records:
            if len(names.get(name, ())) != 1:
                continue
            key = names[name][0]
            if key in spans:
                duplicate.add(key)
            spans[key] = location(file, files, start, end)
            if fixed:
                pinned.add(key)
        for keys in names.values():
            for key in keys:
                regions[key] = location(file, files, 0, header_end)
    for name in duplicate:
        spans.pop(name)
        regions.pop(name)
    result = dict(schema=2, sha256=fingerprint, files=files, functions=spans,
                  interfaces=regions, pinned=sorted(pinned - duplicate), unresolved=unresolved)
    if valid and "frozen" in saved:
        result["frozen"] = saved["frozen"]
    return result


def _validate(source, mapping):
    if (mapping.get("schema") != 2 or mapping["files"] != project_layout.versions(source)
            or mapping["sha256"] != project_layout.fingerprint(source)):
        raise ValueError("过期的源码映射，请先重新解析编译单元")


def _updated(source, mapping, functions, interfaces):
    files = project_layout.versions(source)
    def rebase(records):
        return {key: location(ref["file"], files, *ref["span"]) for key, ref in records.items()}
    return dict(mapping, files=files, sha256=project_layout.fingerprint(source),
                functions=rebase(functions), interfaces=rebase(interfaces))


def splice(raw, mapping, replacements, order=None):
    """Splice only indexed definitions. A qualified edit must belong to that TU."""
    _validate(raw, mapping)
    spans = mapping["functions"].copy()
    edits = {}
    for target, body in replacements.items():
        key = target[1] if isinstance(target, tuple) else target
        if (key not in spans or key in edits or not isinstance(body, bytes)
                or isinstance(target, tuple) and spans[key]["file"] != target[0]):
            raise ValueError(f"源码编辑与声明身份不符 {target!r}")
        body.decode()
        edits[key] = body
    source = raw.copy()
    if order and set(order) - raw.keys():
        raise ValueError("重排目标文件不存在")
    for file in {ref["file"] for ref in spans.values()}:
        slots = sorted((n for n, ref in spans.items() if ref["file"] == file),
                       key=lambda key: spans[key]["span"])
        names = (order or {}).get(file, slots)
        if (sorted(names) != sorted(slots)
                or any(a != b and a in mapping.get("pinned", ()) for a, b in zip(slots, names))):
            raise ValueError("不可跨文件或移动固定定义")
        if names == slots and not edits.keys() & set(slots):
            continue
        cursor = 0
        data = bytearray()
        for slot, name in zip(slots, names, strict=True):
            start, end = mapping["functions"][slot]["span"]
            if cursor > start or start >= end:
                raise ValueError("定义范围重叠")
            data.extend(raw[file][cursor:start])
            body = fragment(raw, mapping["functions"][name])
            begin = len(data)
            data.extend(edits.get(name, body))
            spans[name] = dict(spans[name], span=[begin, len(data)])
            cursor = end
        data.extend(raw[file][cursor:])
        source[file] = bytes(data)
    return source, _updated(source, mapping, spans, mapping["interfaces"])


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

    _validate(raw, mapped)
    file = unit["source"]
    spans = [ref["span"][0] for ref in mapped["functions"].values() if ref["file"] == file]
    # Keep the generated project include outside the editable preamble.
    offset = len(project_layout.include(unit)) if raw[file].startswith(project_layout.include(unit)) else 0
    if not spans or min(spans) <= offset:
        return
    stop = min(spans)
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

    old = raw[file][offset:stop]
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
        typeDeclarations=raw[unit["header"]].decode(),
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
    source = {**raw, file: raw[file][:offset] + replacement + raw[file][stop:]}
    delta = len(replacement) - len(old)

    def shift(pos):
        if offset < pos < stop:
            return offset + len(replacement.rstrip())
        return pos + delta if pos >= stop else pos

    def adjusted(refs):
        return {key: dict(ref, span=list(map(shift, ref["span"]))) if ref["file"] == file else ref
                for key, ref in refs.items()}

    mapped = _updated(source, mapped, adjusted(mapped["functions"]), adjusted(mapped["interfaces"]))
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
    order = {}
    fixed = set(mapping.get("pinned", ()))
    for file in sorted({ref["file"] for ref in mapping["functions"].values()}):
        spans = mapping["functions"]
        local = sorted((n for n in spans if spans[n]["file"] == file), key=lambda n: spans[n]["span"])
        movable = iter(sorted((n for n in local if n not in fixed), key=lambda n: by_address[n]))
        names = [n if n in fixed else next(movable) for n in local]
        if names != local:
            order[file] = names
    ordered, remapped = splice(raw, mapping, {}, order)
    if order:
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
        body = fragment(ordered, remapped["functions"][name])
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
    profile = state["profile"]
    built = read_json(prior / "toolchain.json")
    config = dict(flags=built["selectedFlags"], ldflags=built.get("ldflags", []), layout=built.get("layout", {}))
    original = work / "original.so"
    libraries = runner.library_dir(prior)
    linked = read_json(prior / "linked.json")
    frozen = {name for name, row in rows.items() if row.get("object_exact")}
    history = {k: list(v) for k, v in state.get("rejectedAttempts", {}).items()}
    rounds = dict(state.get("functionRounds", {}))
    tried_layout = list(state.get("layoutTrials", []))
    selected = state["diagnosis"].get("names", [])
    project = info.get("translationUnits", [])
    owners = {a: tu for tu in project for a in tu["addresses"]}
    raw = project_layout.draft(prior, legacy_plan=project)
    if project and not project_units(prior):
        # Convert older single-file attempts at the load boundary only.
        with TemporaryDirectory(dir=out) as temporary:
            project_layout.materialize(Path(temporary), raw, project)
            write_json(Path(temporary) / "toolchain.json", built)
            mapping = source_map(Path(temporary), units, language)
    else:
        mapping = source_map(prior, units, language)

    def measure(source, options, target=None):
        with TemporaryDirectory(dir=out) as temporary:
            folder = Path(temporary)
            project_layout.materialize(folder, source, project)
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

    # Context offsets are absolute within the single file Clang parsed.
    from threading import Lock
    trees, tree_lock = {}, Lock()

    def context_for(unit, start):
        tu = unit or {"language": language, "source": "candidate.c"}
        path = tu["source"]
        with tree_lock:
            if path not in trees:
                if (prior / path).is_file() and (prior / path).read_bytes() == raw[path]:
                    trees[path] = clang_frontend.tree(prior, tu, built)
                else:
                    with TemporaryDirectory(dir=out) as temp:
                        project_layout.materialize(Path(temp), raw, project)
                        trees[path] = clang_frontend.tree(Path(temp), tu, built)
        return trees[path], start

    def repair(name):
        unit = owners.get(int(rows[name]["address"], 16), {})
        lang = unit.get("language", language)
        shared = fragment(raw, mapping["interfaces"][name]).decode()
        before = quality(rows[name])
        failures = []
        ref = mapping["functions"][name]
        start, end = ref["span"]
        current_body = raw[ref["file"]][start:end]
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
                    if fragment == current_body:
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
                    local_search.candidates(current_body, lang, rows[name],
                        context=context_for(unit, start) if local_search.enabled(rows[name]) else None))
        best = evaluate(variants, local=True)
        if best or offline:
            return best, failures, dict(provider="local", hypothesis=best[1] if best else None)
        context["rejectedAttempts"] = [*context["rejectedAttempts"], *failures]
        try:
            proposal, call = runner.generate_source(
                work,
                [evidence[name]],
                current_body.decode(),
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
                for name, replacement in edits.items():
                    trial = dict(merged, **{name: replacement})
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
                                code_sha256=sha256(replacement).hexdigest(),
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
                                code_sha256=project_layout.fingerprint(trial),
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
    project_layout.materialize(out, source, project)
    if mapped["files"] != project_layout.versions(source):
        # Layout operators can also change declarations, invalidating all old spans.
        mapped = source_map(out, units, language)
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
    diff = project_layout.diff(raw, source, turn)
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
