"""Re-run a previous source draft through fresh evidence, build, repair and verification."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from elftools.common.exceptions import DWARFError, ELFError

WEB = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(WEB))

from executor import Runner
from forensics import draft_aliases
from layout_align import helper_name
import dependency_graph
import project_layout
import rebuild
import run_metrics
from source_batches import declarator_name, descendants, parse
from stage_runtime import read_json, write_json
from synthesis import versions
from synthesis.action_ledger import Ledger, writes
from workbench import Workspace


def restore_imports(source, helper):
    """Undo simple generated C++ forwarders before searching bindings again.

    A previous mixed PLT/GOT build may have moved a direct call into an
    auxiliary TU. Replaying just its callers would invent unresolved imports.
    Require the actual helper definition, prototype, and direct call sites.
    """
    tree = parse(source, "c++")
    edits = []
    for fn in descendants(parse(helper, "c++"), "function_definition"):
        wrapper = declarator_name(fn) or ""
        match = re.fullmatch(r"so2src_(import|optional)_(\w+)", wrapper, re.ASCII)
        if not match:
            continue
        target = match[2].encode()
        body = fn.child_by_field_name("body")
        if not body or fn.has_error or not fn.text.startswith(b"__attribute__((always_inline)) "):
            raise ValueError("无法确认归档转发函数 " + wrapper)
        prototype = fn.text[:body.start_byte - fn.start_byte].split(b" ", 1)[1].strip() + b";"
        mode = match[1]
        if mode == "optional":
            valid = (prototype == b"void " + wrapper.encode() + b"();"
                     and body.text == b"{ if (" + target + b") " + target + b"(); }")
            if not valid and target.endswith(b"_present"):
                mode, target = "present", target.removesuffix(b"_present")
                valid = (prototype == b"bool " + wrapper.encode() + b"();"
                         and body.text == b"{ return " + target + b" != nullptr; }")
            elif not valid and target.endswith(b"_invoke"):
                mode, target = "invoke", target.removesuffix(b"_invoke")
                valid = (prototype == b"void " + wrapper.encode() + b"();"
                         and body.text == b"{ " + target + b"(); }")
        else:
            params = re.findall(rb"\bso2src_arg_\d+\b", prototype)
            call = target + b"(" + b", ".join(params) + b"); }"
            valid = body.text in (b"{ return " + call, b"{ " + call)
        decls = [d.parent for d in descendants(tree, "declaration")
                 if d.parent.type == "linkage_specification" and d.parent.text == b'extern "C" ' + prototype]
        if not valid or len(decls) != 1 or not any(
            declarator_name(d) == target.decode() for d in descendants(tree, "declaration")
        ):
            raise ValueError("归档转发声明或目标不一致 " + wrapper)
        decl, = decls
        edits.append((decl.start_byte, decl.end_byte, b""))
        for n in descendants(tree, "identifier"):
            if n.text != wrapper.encode() or decl.start_byte <= n.start_byte < decl.end_byte:
                continue
            call = n.parent
            if call.type != "call_expression" or call.child_by_field_name("function") != n:
                raise ValueError("归档转发函数存在间接引用 " + wrapper)
            if mode != "import" and call.child_by_field_name("arguments").text != b"()":
                raise ValueError("弱导入参数不一致 " + wrapper)
            if mode == "present":
                if call.parent.type != "condition_clause" or call.parent.parent.type != "if_statement":
                    raise ValueError("弱导入判空无法单独还原 " + wrapper)
                edits.append((call.start_byte, call.end_byte, target))
            elif mode == "optional":
                if call.parent.type != "expression_statement" or call.parent.parent.type != "compound_statement":
                    raise ValueError("弱导入调用无法单独还原 " + wrapper)
                edits.append((n.start_byte, n.end_byte, b"if (" + target + b") " + target))
            else:
                edits.append((n.start_byte, n.end_byte, target))
    raw = source.encode()
    limit = len(raw)
    for a, b, text in sorted(edits, reverse=True):
        if b > limit:
            raise ValueError("归档转发调用区间重叠")
        raw = raw[:a] + text + raw[b:]
        limit = a
    return raw.decode()


def archive_sources(archive, dest):
    """Read only the manifest, TU plan and checked source bodies of a trusted archive."""
    with ZipFile(archive) as z:
        if len(z.namelist()) != len(set(z.namelist())):
            raise ValueError("重复的归档条目")
        remaining = 64 * 1024 * 1024

        def read(name):
            nonlocal remaining
            remaining -= z.getinfo(name).file_size
            if remaining < 0:
                raise ValueError("草稿过大")
            return z.read(name)

        inputs = json.loads(read("build-manifest.json"))["inputs"]

        def copy(name):
            raw = read(name)
            if sha256(raw).hexdigest() != inputs.get(name):
                raise ValueError("草稿文件摘要不符 " + name)
            file = dest / name
            file.parent.mkdir(parents=True, exist_ok=True)
            with file.open("xb") as output:
                output.write(raw)

        copy("project.json")
        headers = set()
        for tu in rebuild.project_units(dest):
            name = tu["source"]
            if not (rebuild.valid_input(name) and name.startswith("src/") and name.endswith((".cpp", ".c"))):
                raise ValueError("无效的草稿路径 " + name)
            copy(name)
            for header in ([tu["header"]] if "header" in tu else []) + list(tu.get("extraHeaders", ())):
                if not (rebuild.valid_input(header) and header.startswith("include/") and header.endswith((".h", ".hpp"))):
                    raise ValueError("无效的草稿路径 " + header)
                if header not in headers:
                    copy(header)
                    headers.add(header)
            if tu.get("language") == "c++":
                helper = helper_name(tu["object"], "c++")
                if helper in inputs:
                    copy(helper)


def header_mode(requested, scheduler):
    if requested is None:
        return "snapshot" if scheduler == "graph" else "legacy-inferred"
    if requested == "snapshot" or requested == "target" and scheduler == "graph":
        return requested
    raise ValueError("重新推导 TargetLayouts 头需要 SO2SRC_SCHEDULER=graph")


def header_diagnostic(log, mode):
    """Classify compiler diagnostics only. Never infer conflicts by parsing the C++ text."""
    messages = list(dict.fromkeys(line.strip()[:500] for stream in ("diagnosticStart", "stderr")
                                 for line in (log.get(stream) or "").splitlines()
                                 if "error:" in line or ": note:" in line))
    conflicts = ("redefinition", "conflicting", "conflicts with", "redeclared", "redeclaration",
                 "different exception specifier", "cannot be overloaded", "already defined")
    missing = ("no type named", "no member named", "undeclared identifier", "unknown type name",
               "not declared", "does not name a type")
    errors = [m for m in messages if "error:" in m]
    duplicate = next((m for m in errors if any(k in m for k in conflicts)), None)
    unresolved = next((m for m in errors if any(k in m for k in missing)), None)
    kind = ("header-redeclaration-conflict" if duplicate else
            "missing-declaration" if unresolved else "draft-build-failed")
    return dict(mode=mode, kind=kind, primary=duplicate or unresolved or next(iter(errors), ""),
                missing=unresolved, diagnostics=messages[:16])


class DraftRunner(Runner):
    # Direct callers specify their own header contract. Only the default
    # graph replay entry point opts into a single diagnosed retry.
    repair_headers = False

    def retained_headers(self, plan):
        old = rebuild.project_units(self.draft)
        identity = lambda tu: (tu["source"], tu["language"], tu["addresses"])
        if not old or list(map(identity, old)) != list(map(identity, plan)):
            raise ValueError("本次取证与草稿的编译单元或函数归属不一致")
        for tu in plan:
            tu["headerContract"] = self.headers
        if self.headers != "snapshot":
            return {}
        source = project_layout.draft(self.draft)
        return {tu["source"]: dict(header=tu["header"], headerText=source[tu["header"]].decode(),
                                   extraHeaders={p: source[p].decode() for p in tu.get("extraHeaders", ())},
                                   unsupportedTypes=tu.get("unsupportedTypes", [])) for tu in old}

    def source(self, s):
        if s["turn"]:
            return super().source(s)
        info = read_json(self.folder(s) / "index.json")
        project = info["translationUnits"]
        old = rebuild.project_units(self.draft)
        source = project_layout.draft(self.draft)
        digest = project_layout.fingerprint(source)
        saved = {k: v for k, v in source.items() if k not in {tu["source"] for tu in old}}
        active = project_layout.headers(project)
        if self.headers == "snapshot" and saved != active:
            raise ValueError("已登记的历史头文件与编译计划不一致")
        contract = dict(mode=self.headers, scheduler=s.get("scheduler", "legacy"),
                        graphGeneration=False, original=project_layout.versions(saved),
                        compiled=project_layout.versions(active),
                        changed=sorted(k for k in active.keys() | saved.keys() if active.get(k) != saved.get(k)))
        inputs = dict(schema=1, mode="offline-draft-replay", originalSha256=info["sha256"],
                      archiveSha256=self.archive_digest, draftSha256=digest,
                      projectSha256=rebuild.digest(self.draft / "project.json"),
                      draftFiles=project_layout.versions(source), helperFiles={}, headerContract=contract)
        source = {**active, **{tu["source"]: source[tu["source"]] for tu in project}}
        for tu in project:
            if tu["language"] != "c++":
                continue
            helper = self.draft / helper_name(tu["object"], "c++")
            if helper.is_file() and not helper.is_symlink():
                name = tu["source"]
                inputs["helperFiles"][helper.name] = rebuild.digest(helper)
                source[name] = restore_imports(source[name].decode(), helper.read_text()).encode()
        out = self.attempt(s, 1)
        out.mkdir()
        project_layout.materialize(out, source, project)
        if self.from_archive:
            if {a for tu in old for a in tu["addresses"]} != {u["address"] for u in info["units"]}:
                raise ValueError("归档草稿没有覆盖全部取证函数")
            names = [u.get("key", u["name"]) for u in info["units"]]
        else:
            names = read_json(self.draft / "units.json")
        write_json(out / "units.json", names)
        inputs.update(compiledSha256=project_layout.fingerprint(source), compiledFiles=project_layout.versions(source),
                      translationUnits=[t["source"] for t in project], units=names)
        write_json(self.folder(s) / "draft-input.json", inputs)
        run_metrics.schedule(self.folder(s), "draft-headers", **contract)
        return dict(turn=1, language=info["language"], opt="-O2"), dict(
            agent="离线复用历史草稿", headerContract=contract,
            draftSha256=digest, sha256=project_layout.fingerprint(source), functions=names
        )

    def compile_attempt(self, s, out, index, opt, linked):
        logs, trials = super().compile_attempt(s, out, index, opt, linked)
        if (s["turn"] != 1 or not self.repair_headers or not logs[-1]["code"]
                or s.get("scheduler") != "graph"):
            return logs, trials
        failure = header_diagnostic(logs[-1], self.headers)
        plan = index["translationUnits"]
        if failure["kind"] != "missing-declaration" or not (requests := draft_aliases.missing(failure, plan)):
            return logs, trials
        work, source = out.parent, project_layout.draft(out)
        inputs = read_json(work / "draft-input.json")
        contract = inputs["headerContract"]
        if (inputs["compiledFiles"] != project_layout.versions(source)
                or index["sha256"] != rebuild.digest(work / "original.so")):
            raise ValueError("草稿头修复的输入已过期")
        record = contract["repair"] = dict(failure=failure, requested=requests, accepted=False,
                                            beforeSha256=inputs["compiledSha256"])
        profile = s["profile"]
        deps = versions.target_inputs(work, profile)
        built = read_json(out / "toolchain.json")
        ledger = Ledger(work, 1, profile, built, deps)
        scope = dict(translationUnits=sorted(requests), relink=False, recheck="dwarf-alias-and-target-layout")
        trigger = dict(requested=requests, diagnostic=failure, originalSha256=index["sha256"])
        with ledger.action("probe-draft-alias", sorted(requests), trigger, source, verification=scope) as action:
            if not action:
                return logs, trials
            try:
                trial, evidence = draft_aliases.recover(work / "original.so", plan, source, requests, profile)
                checks, rejected = draft_aliases.probe(built, evidence)
                record.update(evidence=evidence, probes=checks, proposedSha256=project_layout.fingerprint(trial))
                for check in checks:
                    run_metrics.record(work, "headerProbe", phase="interface", **check)
                if rejected or not checks or not checks[-1]["ok"]:
                    raise ValueError("target-alias-probe")
            except (ValueError, KeyError, DWARFError, ELFError) as exc:
                record.update(reason=str(exc)[:300])
                write_json(work / "draft-input.json", inputs)
                action.finish("rejected", record["reason"], checks=record.get("probes", []))
                return logs, trials
            action.finish("proposed", evidence=evidence, checks=checks, writeSet=writes(source, trial))
        # The failed snapshot stays in place until a separate full compile
        # and link succeeds. Individual compiler actions own their costs.
        with TemporaryDirectory(dir=work, prefix="draft-header-") as temp:
            folder = Path(temp)
            project_layout.materialize(folder, trial, plan)
            write_json(folder / "units.json", read_json(out / "units.json"))
            retry, attempts = super().compile_attempt(s, folder, index, opt, linked)
            scope = dict(translationUnits=[t["source"] for t in plan], relink=True, recheck="full-target-build")
            with ledger.action("repair-draft-header", sorted(requests), dict(trigger, probe=action.key),
                               source, trial=trial, verification=scope) as selection:
                if not selection:
                    return logs, trials
                if (retry[-1]["code"] or project_layout.draft(folder) != trial
                        or project_layout.draft(out) != source or versions.target_inputs(work, profile) != deps):
                    record.update(reason="unsuccessful-or-stale-rebuild",
                                  retryDiagnostic=header_diagnostic(retry[-1], self.headers))
                    write_json(work / "draft-input.json", inputs)
                    selection.finish("rejected", record["reason"])
                    return logs, trials + attempts
                candidate = rebuild.digest(folder / "candidate.so")
                prior = work / "draft-original"
                out.replace(prior)
                try:
                    folder.replace(out)
                except OSError:
                    prior.replace(out)
                    raise
                record.update(accepted=True, firstBuiltElfSha256=candidate)
                changed = sorted(k for k in trial if trial[k] != source[k])
                inputs.update(compiledFiles=project_layout.versions(trial), compiledSha256=record["proposedSha256"])
                contract.update(compiled={k: inputs["compiledFiles"][k] for k in contract["original"]}, changed=changed)
                write_json(work / "draft-input.json", inputs)
                selection.finish("committed", candidateSha256=candidate, snapshotSha256=record["proposedSha256"])
                return retry, trials + attempts

    def compile(self, s):
        changes, payload = super().compile(s)
        if s["turn"] == 1:
            work = self.folder(s)
            inputs = read_json(work / "draft-input.json")
            contract = inputs["headerContract"]
            contract["built"] = bool(changes.get("built"))
            if not contract["built"]:
                logs = payload.get("commands", [])
                diagnostic = header_diagnostic(logs[-1] if logs else {}, self.headers)
                contract["failure"] = diagnostic
                if s.get("scheduler") == "graph" and diagnostic["kind"] != "draft-build-failed":
                    changes.update(halt=True, status="partial", reason=diagnostic["kind"] + " · " + diagnostic["primary"])
            payload["headerContract"] = contract
            write_json(work / "draft-input.json", inputs)
            run_metrics.schedule(work, "draft-header-build", **contract)
        return changes, payload

    def initializer_candidate(self, state):
        # A failed draft/header experiment must not be scored as an
        # independent initializer-only source generation.
        if state.get("scheduler") == "graph":
            return None
        return super().initializer_candidate(state)


def _run(draft, out, original, *, headers=None, archive_digest=None):
    mode = header_mode(headers, dependency_graph.scheduler())
    out.mkdir(parents=True)
    os.environ["SO2SRC_SOURCE_MODE"] = "evidence"
    workspace = Workspace(out, out)
    runner = DraftRunner(workspace)
    try:
        runner.headers = mode
        runner.repair_headers = headers is None and mode == "snapshot"
        runner.draft = draft
        runner.from_archive = archive_digest is not None
        runner.archive_digest = archive_digest
        with original.open("rb") as stream:
            item = workspace.import_file(original.name, stream, original.stat().st_size)
        workspace.create_batch(dict(name=draft.name, start=True, libs=[item["id"]]))
        runner.work(until_empty=True)
        job, = workspace.store.summaries()
        return dict(job, directory=str(runner.root / job["id"]))
    finally:
        runner.lock.close()


def refine(draft, out, original=None, *, headers=None):
    if original:
        if rebuild.digest(original) != read_json(draft.parent / "independent.json")["originalSha256"]:
            raise ValueError("原始 ELF 与归档复验摘要不一致")
        with TemporaryDirectory() as folder:
            archive_sources(draft, Path(folder))
            return _run(Path(folder), out, original, headers=headers, archive_digest=rebuild.digest(draft))
    original = draft.parent / "original.so"
    if rebuild.digest(original) != read_json(draft.parent / "index.json")["sha256"]:
        raise ValueError("原始 ELF 与草稿索引不一致")
    deps = draft.parent / "dependencies"
    if deps.is_dir():
        os.environ.setdefault("SO2SRC_LIBDIR", str(deps))
    return _run(draft, out, original, headers=headers)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("draft", type=Path)
    parser.add_argument("--original", type=Path, help="从可信 source.zip 复跑时提供与 independent.json 一致的原库")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--headers", choices=("snapshot", "target"),
                        help="graph 默认先用原配头，缺少有 DWARF 实证的项目别名时可重试。snapshot 严格原样，target 单独推导。")
    args = parser.parse_args()
    result = refine(args.draft.resolve(), args.out.resolve(), args.original and args.original.resolve(),
                    headers=args.headers)
    print(json.dumps(result, ensure_ascii=False))
    sys.exit(0 if result["state"] in ("passed", "partial") else 1)
