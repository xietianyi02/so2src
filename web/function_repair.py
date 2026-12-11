"""Measure independent source edits before merging them into the next compilable snapshot."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import difflib
import json
import os

from elftools.elf.elffile import ELFFile

import obj_verify
import model_agent
import source_batches
import project_layout
from rebuild import project_units
from elf_verify import compare_with_functions, digest
from executor import read_json, safe_source, write_json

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
        sum(u.get("matchedAtOffset", 0) for u in units),
        report["matchedBytes"],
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
    )


def improves(before, after):
    if after["exact"] != before["exact"]:
        return after["exact"]
    old = (before["sizeGap"], -before["matched"], before["unmatchedBytes"])
    new = (after["sizeGap"], -after["matched"], after["unmatchedBytes"])
    return new != old and all(x <= y for x, y in zip(new, old))


def source_map(out, units, language):
    path = out / "source-map.json"
    source = project_layout.draft(out)
    fingerprint = sha256(source).hexdigest()
    if path.is_file():
        saved = read_json(path)
        if saved["sha256"] == fingerprint:
            return saved
    plan = project_units(out)
    snippets = project_layout.parts(source.decode(), plan) if plan else [source.decode()]
    spans, regions, duplicate = {}, {}, set()
    offset = 0
    for i, snippet in enumerate(snippets):
        tu = plan[i] if plan else dict(language=language, addresses=[u.get("address") for u in units])
        names = {u["name"]: u.get("key", u["name"]) for u in units if u.get("address") in tu["addresses"]}
        tree = source_batches.parse(snippet, tu["language"])
        header_end = len(snippet.encode())
        for node in source_batches.descendants(tree, "function_definition"):
            header_end = min(header_end, node.start_byte)
            name = source_batches.declarator_name(node)
            if name in names:
                name = names[name]
                if name in spans:
                    duplicate.add(name)
                spans[name] = [offset+node.start_byte, offset+node.end_byte]
        for name in names.values():
            regions[name] = [offset, offset+header_end]
        offset += len(snippet.encode()) + len(project_layout.SEPARATOR.encode())
    for name in duplicate:
        spans.pop(name)
    return dict(sha256=fingerprint, functions=spans, interfaces=regions,
                sharedBytes=min((a for a, b in spans.values()), default=len(source)))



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


def store_verdict(out, units, language, report):
    mapping = source_map(out, units, language)
    mapping["frozen"] = [u["key"] for u in report["units"] if u.get("object_exact")]
    write_json(out / "source-map.json", mapping)


def layout_variants(raw, mapping, config, units, original, candidate, profile):
    by_address = {u.get("key", u["name"]): u["address"] for u in units}
    slots = sorted(mapping["functions"], key=lambda n: mapping["functions"][n][0])
    # Reorder only within each compiled file.
    order = []
    cursor = 0
    for part in raw.split(project_layout.SEPARATOR.encode()):
        local = [n for n in slots if cursor <= mapping["functions"][n][0] < cursor+len(part)]
        order.extend(sorted(local, key=lambda n: by_address[n]))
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
        if profile["kind"] in ("native", "oci") and profile.get(
            "linkDriver", "ld" not in profile
        ):
            flag = "-Wl," + flag
        if flag not in config["ldflags"]:
            yield "按 ELF 哈希节重链", ordered, remapped, dict(
                config, ldflags=[*config["ldflags"], flag]
            )


def repair_round(runner, state):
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
    config = dict(flags=built["selectedFlags"], ldflags=built.get("ldflags", []))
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
                dict(profile, ldflags=options["ldflags"]),
                options["flags"],
                libraries,
                info["dependencies"],
            )
            if target is not None:
                logs = runner.build_files(*args, stage="object", project=project)
                if logs[-1]["code"]:
                    return None, logs[-1]["stderr"][-1800:]
                objects = obj_verify.probe(original, folder / "candidate.o", units, frozen | {target})
                broken = sorted(n for n in frozen if not objects.get(n, {}).get("object_exact"))
                if broken:
                    return None, dict(stage="object", brokenFrozen=broken)
                body = objects.get(target)
                if body:
                    trial_quality = quality(dict(rows[target], object=body, object_exact=body["object_exact"]))
                    if not improves(quality(rows[target]), trial_quality):
                        return None, dict(trial_quality, stage="object")
                # An unpaired target may still have measurable linked instructions.
            logs = runner.build_files(*args, stage="link" if target is not None else "full", project=project)
            if logs[-1]["code"]:
                return None, logs[-1]["stderr"][-1800:]
            report = compare_with_functions(
                original,
                folder / "candidate.so",
                units,
                object_path=folder / "candidate.o",
            )
            return report, ""

    def acceptable(report, names):
        if report is None:
            return False
        measured = {u["key"]: u for u in report["units"][: len(units)]}
        return all(measured[n].get("object_exact") for n in frozen) and all(
            improves(quality(rows[n]), quality(measured[n])) for n in names
        )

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
        known = {f["code_sha256"] for f in history.get(name, [])}
        best = None
        for variant in variants:
            hypothesis = variant["hypothesis"]
            fragment = variant["source"].strip()
            fingerprint = sha256(fragment.encode()).hexdigest()
            summary = None
            try:
                fragment = source_batches.definition(
                    safe_source(fragment, language=lang), evidence[name]["name"], lang, set()
                ).encode()
                fingerprint = sha256(fragment).hexdigest()
                if fingerprint in known:
                    continue
                known.add(fingerprint)
                if fragment == raw[start:end]:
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
                    code_sha256=fingerprint,
                    resulting_diff_summary=summary,
                )
            )
        return best, failures, call

    source, mapped, options = raw, mapping, config
    calls, accepted = {}, {}
    if state["diagnosis"]["action"] == "repair-layout":
        for hypothesis, trial, trial_map, settings in layout_variants(
            raw, mapping, config, units, original, prior / "candidate.so", profile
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
    else:
        if os.environ.get("SO2SRC_SOURCE_MODE") == "evidence":
            return dict(status="partial", halt=True, reason="已用尽离线源码证据"), {}
        names = [
            n
            for n in selected
            if n in mapping["functions"] and n in evidence and n not in frozen
        ]
        if not names:
            return (
                dict(
                    status="partial", halt=True, reason="待修定义没有可验证的源码范围"
                ),
                {},
            )
        try:
            with ThreadPoolExecutor(max_workers=min(4, len(names))) as pool:
                for name, (best, failures, call) in zip(
                    names, pool.map(repair, names), strict=True
                ):
                    rounds[name] = rounds.get(name, 0) + 1
                    history.setdefault(name, []).extend(failures)
                    calls[name] = call
                    if best:
                        accepted[name] = best
        except model_agent.CodexUnavailable as exc:
            return dict(status="partial", halt=True, reason=str(exc)), dict(calls=calls)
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
        record, diff=diff, agent="Codex 函数修复与本地试编", functions=list(accepted)
    )
