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
from forensics import source_lines
from rebuild import project_units
from elf_verify import compare_with_functions
from stage_runtime import read_json, write_json
from source_safety import safe_source
from synthesis import model_budget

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
            for decl in clang_frontend.definition_nodes(roots, 0, raw):
                # Clang reports the complete-object constructor/destructor.
                # An ELF may expose just its base variant. Never index a
                # shared physical body twice or substitute variants in proof.
                owners = decl.symbols.intersection(names)
                symbol = next(iter(owners)) if len(owners) == 1 else None
                records.append((symbol, decl.start, decl.end, decl.pinned or symbol != decl.mangled))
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
    # For a converted checkpoint there are no native TU objects yet. Preserve
    # its definition-order trial before speculating about input sections.
    native_objects = all((candidate.parent / tu["object"]).is_file() for tu in project)
    if order and not native_objects:
        yield "定义按原库地址排序", ordered, remapped, config
    for label, source, options in layout_align.trials(raw, config, original, candidate, profile, project,
                                                      units=units if run_metrics.enabled() else ()):
        yield label, source, mapping, options
    if order and native_objects:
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


def search_window(runner, state, info, prior, raw, mapping, rows, history, measure, acceptable,
                  *, graph_requests=None, input_version=None):
    """Bind local operators and ordinary model repairs to exactly one immutable baseline."""
    work, turn = runner.folder(state), state["turn"] + 1
    out = work if graph_requests else runner.attempt(state, turn)
    language, profile = state.get("language", "c"), state["profile"]
    built = read_json(prior / "toolchain.json")
    config = dict(flags=built["selectedFlags"], ldflags=built.get("ldflags", []), layout=built.get("layout", {}))
    linked = read_json(prior / "linked.json")
    libraries = runner.library_dir(prior)
    project = info.get("translationUnits", [])
    owners = {a: tu for tu in project for a in tu["addresses"]}
    linkage = {u.get("key", u["name"]): u["name"] for u in info["units"]}
    evidence = {u.get("key", u["name"]): u for u in read_json(work / "evidence.json")}
    offline = os.environ.get("SO2SRC_SOURCE_MODE") == "evidence"
    # Context offsets are absolute within the single file Clang parsed.
    from threading import Lock
    trees, tree_lock = {}, Lock()
    line_tables, line_lock = {}, Lock()

    def locations_for(unit, source, fingerprint):
        """Compile a throwaway DWARF companion once per TU snapshot on demand.

        A line-table build is counted as compiler work, never as an AST trial.
        It cannot replace a normal object in a measurement or the delivery.
        """
        path = unit.get("source", "candidate.c")
        obj = unit.get("object", "candidate.o")
        key = fingerprint, path
        with line_lock:
            if key not in line_tables:
                if profile["kind"] == "blink":
                    debug = ["-debug-info-kind=line-tables-only", "-dwarf-version=4",
                             "-fdebug-compilation-dir=.", "-dwarf-column-info"]
                else:
                    debug = ["-gline-tables-only" if profile["kind"] == "host" else "-g1",
                             "-gdwarf-4", "-gcolumn-info"]
                with TemporaryDirectory(dir=out) as temp:
                    folder = Path(temp)
                    project_layout.materialize(folder, source, project)
                    probe = dict(profile, ldflags=config["ldflags"], layout=config["layout"])
                    logs = runner.build_files(folder, info["soname"], state.get("opt", "-O2"), language,
                                              state.get("framePointer", False), linked, probe,
                                              [*config["flags"], *debug], libraries, info["dependencies"],
                                              stage="object", project=project, target_object=unit.get("object"),
                                              metrics_dir=work, measurement_phase="local")
                    line_tables[key] = ({} if logs[-1]["code"] else
                                        source_lines.read(folder / obj, path, source[path]))
            return line_tables[key]

    def context_for(unit, source):
        tu = unit or {"language": language, "source": "candidate.c"}
        path = tu["source"]
        if source is raw and (prior / path).is_file() and (prior / path).read_bytes() == source[path]:
            with tree_lock:
                if path not in trees:
                    trees[path] = clang_frontend.tree(prior, tu, built)
            return trees[path]
        # Every accepted step changes the physical file. Rebuild the AST even
        # if subsequent edits happen to be at the same source offset.
        with TemporaryDirectory(dir=out) as temp:
            project_layout.materialize(Path(temp), source, project)
            layout_align.materialize(Path(temp), config["layout"])
            return clang_frontend.tree(Path(temp), tu, built)

    spent = run_metrics.local_trials(work)
    inputs = input_version or run_metrics.identity(dict(files=mapping["files"], build=built,
                                       dependencies=linked, project=project))

    def greedy(name, unit, lang, failures, known):
        current, index, row = raw, mapping, rows[name]
        score = quality(row)
        steps = []
        mapped = []
        used = spent[name]
        trials = 0
        limit = local_search.budget()
        best = None
        seen = {sha256(fragment(raw, index["functions"][name])).hexdigest()}
        while True:
            alignment = row.get("object", {}).get("alignment", {})
            if score["exact"]:
                stop = "object-exact"
                break
            if not run_metrics.enabled():
                stop = "disabled"
                break
            if used + trials >= limit:
                stop = "budget-exhausted"
                break
            if not local_search.applicable(row, lang):
                stop = "gate-rejected"
                break
            ref = index["functions"][name]
            body = fragment(current, ref)
            roots = context_for(unit, current)
            start, _ = ref["span"]
            located = clang_frontend.locate_definition(roots, current[ref["file"]], ref["span"],
                                                        {linkage[name], name})
            if not located or unit and unit["source"] != ref["file"]:
                stop = "unlocated"
                break
            progress = False
            attempted = False
            context = ([located.declaration], start)
            def locations():
                version = alignment.get("candidateVersion")
                table = locations_for(unit, current, index["sha256"]) if version else {}
                points = table.get((linkage[name], version), ())
                if not mapped or mapped[-1]["snapshot"] != index["sha256"]:
                    mapped.append(dict(snapshot=index["sha256"], version=version, points=len(points),
                                       file=ref["file"], span=ref["span"], mangled=located.mangled))
                return points

            for operator, label, candidate in local_search.proposals(body, lang, row, context=context, locations=locations):
                if used + trials >= limit:
                    break
                digest = sha256(candidate).hexdigest()
                try:
                    checked = safe_source(candidate.decode(), language=lang, **project_layout.source_policy(project))
                    candidate = source_batches.definition(checked, linkage[name], lang, set()).encode()
                    digest = sha256(candidate).hexdigest()
                    if digest in seen or digest in known:
                        continue
                    seen.add(digest)
                    known.add(digest)
                    trial, updated = splice(current, index, {(ref["file"], name): candidate})
                    trials += 1
                    attempted = True
                    run_metrics.record(work, "localTrial", turn=turn, function=name, operator=operator,
                                       hypothesis=label, step=len(steps) + 1, input=index["sha256"],
                                       candidate=updated["sha256"], before=score)
                    report, error = measure(trial, config, target=name, baseline=score, phase="local")
                    if report:
                        after = next(u for u in report["units"] if u["key"] == name)
                        summary = quality(after)
                        if improves(score, summary) and acceptable(report, [name]):
                            steps.append(dict(operator=operator, hypothesis=label, before=score, after=summary,
                                              input=index["sha256"], candidate=updated["sha256"]))
                            current, index, row, score = trial, updated, after, summary
                            best = (candidate, label, summary)
                            progress = True
                            break
                    else:
                        summary = error if isinstance(error, dict) else dict(buildError=error)
                except ValueError as exc:
                    summary = dict(error=str(exc))
                failures.append(dict(attempt=turn, operator=operator, hypothesis=label,
                                     code_sha256=digest, inputVersion=inputs, resulting_diff_summary=summary))
            if not progress:
                stop = ("budget-exhausted" if used + trials >= limit else
                        "no-improvement" if attempted else "no-safe-variant")
                break
        outcome = dict(function=name, reason=stop, trials=trials, spent=used + trials, limit=limit,
                       steps=steps, lineEvidence=mapped, eligibleOperators=alignment.get("eligibleOperators", {}),
                       globalRejections=alignment.get("globalRejections", []),
                       rejectionReasons=alignment.get("rejectionReasons", {}))
        run_metrics.record(work, "localDecision", turn=turn, **outcome)
        return best, outcome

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
        known = {f.get("code_sha256") for f in history.get(name, []) if f.get("inputVersion") == inputs}
        best, decision = greedy(name, unit, lang, failures, known)
        if best or offline:
            return best, failures, dict(provider="local", hypothesis=best[1] if best else None, decision=decision)

        def evaluate(variants):
            best = None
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
                        code_sha256=fingerprint, inputVersion=inputs,
                        resulting_diff_summary=summary,
                    )
                )
            return best

        context["rejectedAttempts"] = [*context["rejectedAttempts"], *failures]
        try:
            request_profile = dict(profile, language=lang, cflags=config["flags"])
            if graph_requests is not None:
                request_profile["graphContext"] = graph_requests.context(name)
                request_profile["translationUnit"] = dict(file=ref["file"], typeDeclarations=raw[unit["header"]].decode())
            proposal, call = runner.generate_source(
                work,
                [evidence[name]],
                current_body.decode(),
                context,
                request_profile,
                shared,
            )
            if graph_requests is not None:
                graph_requests.confirm()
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

    return repair, locations_for, context_for


def repair_round(runner, state):
    if state.get("scheduler") == "graph":
        from scheduler import repair
        return repair(runner, state)
    work, prior = runner.folder(state), runner.attempt(state)
    info = read_json(work / "index.json")
    project = info.get("translationUnits", [])
    raw = project_layout.draft(prior, legacy_plan=project)
    if project and (not project_units(prior) or not all((prior / name).is_file() for name in raw)):
        # All AST consumers (including upstream layout trials) must see the
        # same imported files. The historic attempt stays read-only.
        with TemporaryDirectory(dir=work) as temporary:
            converted = Path(temporary)
            project_layout.materialize(converted, raw, project)
            for name in ("candidate.so", "toolchain.json", "verify.json", "units.json", "linked.json"):
                shutil.copyfile(prior / name, converted / name)
            layout_align.materialize(converted, read_json(converted / "toolchain.json").get("layout", {}))
            return _repair_snapshot(runner, state, info, converted, raw)
    return _repair_snapshot(runner, state, info, prior, raw)


def _repair_snapshot(runner, state, info, prior, raw):
    import model_agent
    work = runner.folder(state)
    turn = state["turn"] + 1
    out = runner.attempt(state, turn)
    out.mkdir(exist_ok=True)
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
    linkage = {u.get("key", u["name"]): u["name"] for u in units}
    mapping = source_map(prior, units, language)
    reusable_objects = all((prior / tu["object"]).is_file() for tu in project)

    def measure(source, options, target=None, *, baseline=None, phase="repair"):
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
            link_only = options.pop("linkOnly", False) and reusable_objects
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
                logs = runner.build_files(*args, stage="object", project=project, metrics_dir=work, measurement_phase=phase)
                if logs[-1]["code"]:
                    return None, logs[-1]["stderr"][-1800:]
                if not placement.place(original, folder, project, options):
                    return None, "没有可单独定位的函数节"
            if target is not None:
                target_object = None
                owner = owners.get(int(rows[target]["address"], 16))
                if owner and len(project) > 1 and reusable_objects:
                    target_object = owner["object"]
                    for tu in project:
                        obj = tu["object"]
                        if obj != target_object:
                            shutil.copyfile(prior / obj, folder / obj)
                            depfile = Path(obj).with_suffix(".d")
                            if (prior / depfile).is_file():
                                shutil.copyfile(prior / depfile, folder / depfile)
                logs = runner.build_files(*args, stage="object", project=project, target_object=target_object,
                                          metrics_dir=work, measurement_phase=phase)
                if logs[-1]["code"]:
                    return None, logs[-1]["stderr"][-1800:]
                objects = obj_verify.probe(original, folder / "candidate.o", units, frozen | {target})
                broken = sorted(n for n in frozen if not objects.get(n, {}).get("object_exact"))
                if broken:
                    run_metrics.record(work, "frozen", phase=phase, functions=broken, stage="object", turn=turn)
                    return None, dict(stage="object", brokenFrozen=broken)
                body = objects.get(target)
                if baseline is not None and not body:
                    return None, dict(stage="object", reason="unpaired-object")
                if body:
                    trial_quality = quality(dict(rows[target], object=body, object_exact=body["object_exact"]))
                    if not improves(baseline or quality(rows[target]), trial_quality):
                        return None, dict(trial_quality, stage="object")
                # An unpaired target may still have measurable linked instructions.
            stage = "link" if target is not None or place_inputs or link_only else "full"
            logs = runner.build_files(*args, stage=stage, project=project, metrics_dir=work, measurement_phase=phase)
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
                run_metrics.record(work, "frozen", phase=phase, functions=sorted(frozen - exact), stage="linked", turn=turn)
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

    inputs = run_metrics.identity(dict(files=mapping["files"], build=built, dependencies=linked, project=project))
    repair, _, _ = search_window(runner, state, info, prior, raw, mapping, rows, history, measure, acceptable,
                                  input_version=inputs)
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
                for row in report["units"]:
                    if row.get("key") in selected:
                        run_metrics.record(work, "localDecision", turn=turn, function=row["key"],
                                           reason="upstream-resolved" if row.get("object_exact") else "upstream-retry",
                                           hypothesis=hypothesis)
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
        init_file = work / "init-evidence.json"
        initializers = read_json(init_file).get("initializers", {}) if init_file.is_file() else {}
        for name in sorted(set(selected) - set(names) - set(startup)):
            address = rows.get(name, {}).get("address")
            compiler_entry = (linkage.get(name, "").startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init"))
                              and initializers.get(address, {}).get("name") == linkage[name])
            run_metrics.record(work, "localDecision", turn=turn, function=name,
                               address=address, evidence="init-evidence.json" if compiler_entry else None,
                               reason="upstream-resolved" if name in frozen else
                               "generated-initializer" if compiler_entry else "unlocated")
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
                except (model_agent.CodexUnavailable, model_budget.Stop) as exc:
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
            for step in calls[name]["decision"]["steps"]:
                run_metrics.record(work, "localAccepted", turn=turn, function=name, **step)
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
    run_metrics.schedule(work, "repair-selected", turn=turn, priorVersion=inputs,
                         accepted=record["acceptedHypotheses"], frozen=sorted(frozen),
                         files=mapped["files"], configuration=run_metrics.identity(options))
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
