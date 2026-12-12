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

WEB = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(WEB))

from executor import Runner
from layout_align import helper_name
import project_layout
import rebuild
from source_batches import declarator_name, descendants, parse
from stage_runtime import read_json, write_json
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


class DraftRunner(Runner):
    def source(self, s):
        if s["turn"]:
            return super().source(s)
        info = read_json(self.folder(s) / "index.json")
        project = info["translationUnits"]
        old = rebuild.project_units(self.draft)
        if not old or [(t["source"], t["addresses"]) for t in old] != [
            (t["source"], t["addresses"]) for t in project
        ]:
            raise ValueError("本次取证与草稿的编译单元或函数归属不一致")
        source = project_layout.draft(self.draft)
        digest = project_layout.fingerprint(source)
        inputs = dict(schema=1, mode="offline-draft-replay", originalSha256=info["sha256"],
                      archiveSha256=self.archive_digest, draftSha256=digest,
                      projectSha256=rebuild.digest(self.draft / "project.json"),
                      draftFiles=project_layout.versions(source), helperFiles={})
        # Re-run header inference. Keep the exact archived inputs separately
        # from the bytes actually compiled under the current evidence.
        source = {**project_layout.headers(project), **{tu["source"]: source[tu["source"]] for tu in project}}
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
        return dict(turn=1, language=info["language"], opt="-O2"), dict(
            agent="离线复用历史草稿", draftSha256=digest, sha256=project_layout.fingerprint(source), functions=names
        )


def _run(draft, out, original, *, archive_digest=None):
    out.mkdir(parents=True)
    os.environ["SO2SRC_SOURCE_MODE"] = "evidence"
    workspace = Workspace(out, out)
    runner = DraftRunner(workspace)
    runner.draft = draft
    runner.from_archive = archive_digest is not None
    runner.archive_digest = archive_digest
    with original.open("rb") as stream:
        item = workspace.import_file(original.name, stream, original.stat().st_size)
    workspace.create_batch(dict(name=draft.name, start=True, libs=[item["id"]]))
    runner.work(until_empty=True)
    job, = workspace.store.summaries()
    return dict(job, directory=str(runner.root / job["id"]))


def refine(draft, out, original=None):
    if original:
        if rebuild.digest(original) != read_json(draft.parent / "independent.json")["originalSha256"]:
            raise ValueError("原始 ELF 与归档复验摘要不一致")
        with TemporaryDirectory() as folder:
            archive_sources(draft, Path(folder))
            return _run(Path(folder), out, original, archive_digest=rebuild.digest(draft))
    original = draft.parent / "original.so"
    if rebuild.digest(original) != read_json(draft.parent / "index.json")["sha256"]:
        raise ValueError("原始 ELF 与草稿索引不一致")
    deps = draft.parent / "dependencies"
    if deps.is_dir():
        os.environ.setdefault("SO2SRC_LIBDIR", str(deps))
    return _run(draft, out, original)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("draft", type=Path)
    parser.add_argument("--original", type=Path, help="从可信 source.zip 复跑时提供与 independent.json 一致的原库")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = refine(args.draft.resolve(), args.out.resolve(), args.original and args.original.resolve())
    print(json.dumps(result, ensure_ascii=False))
    sys.exit(0 if result["state"] in ("passed", "partial") else 1)
