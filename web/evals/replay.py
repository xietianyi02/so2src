"""Rebuild trusted evaluation archives with the current offline tools, without a model."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import target_paths
from rebuild import digest, valid_input
from independent_verify import verify


def read(path):
    return json.loads(path.read_text())


def cases(root, suites):
    index = read(root / "verification.json")["suites"]
    receipts = {r["package"]: r for r in read(root / "archive-replay.json")}
    for group in suites or index:
        for row in index[group]:
            name = row["archiveDirectory"] + "/source.zip"
            package = root / name
            if not package.resolve().is_relative_to(root) or digest(package) != receipts[name]["sourceZipSha256"]:
                raise ValueError(f"归档路径或摘要不符 {name}")
            with ZipFile(package) as z:
                spec = json.loads(z.read("build-manifest.json"))
            yield name, row, spec["dependencies"].get("libraries", {})


def build_one(root, folder, name, row, libraries, providers, inputs):
    src = folder / "src"
    deps = folder / "deps"
    src.mkdir(parents=True)
    deps.mkdir()
    with ZipFile(root / name) as z:
        for entry in z.namelist():
            if not valid_input(entry) or entry.endswith((".bc", ".a")):
                raise ValueError(f"无效的源码包条目 {entry}")
            if entry != "rebuild.py":
                z.extract(entry, src)
    provenance = read((root / name).parent / "dependency-provenance.json")
    for soname, expected in libraries.items():
        if Path(soname).name != soname or soname in ("", ".", ".."):
            raise ValueError(f"无效的依赖名 {soname}")
        if expected in providers:
            lib = providers[expected]
        elif provenance[soname]["origin"] == "sysroot":
            lib = Path(os.environ.get("SO2SRC_LIBDIR", str(inputs / "usr/lib64"))) / soname
        else:
            raise ValueError(f"缺少真实重建依赖 {soname}")
        if digest(lib) != expected:
            raise ValueError(f"依赖摘要不符 {soname}")
        (deps / soname).symlink_to(lib.resolve())
    out = folder / "out"
    built = subprocess.run(
        [sys.executable, "-I", WEB / "rebuild.py", "--source", src, "--out", out],
        check=True, capture_output=True, text=True, timeout=240,
        env=dict(os.environ, SO2SRC_LIBDIR=str(deps)),
    )
    result = json.loads(built.stdout)
    if result["network"] is not False or result["sha256"] != row["rebuild"]["sha256"]:
        raise ValueError(f"禁网复建结果与归档不符 {name}")
    original = next(
        (p for base in (WEB / "evals/inputs", WEB / "static/sample", inputs / "vast/lib")
         if (p := base / row["name"]).is_file() and digest(p) == row["inputSha256"]), None
    )
    if not original:
        raise ValueError(f"未找到与归档摘要一致的原库 {row['name']}")
    binary = out / "candidate.so"
    check = subprocess.run(
        [sys.executable, "-I", WEB / "independent_verify.py", original, binary,
         "--ledger", folder / "instructions.jsonl"],
        capture_output=True, text=True, timeout=240,
    )
    verdict = json.loads(check.stdout)
    expected = read((root / name).parent / "independent.json")
    receipt = verdict
    if "relativeMappings" not in expected:
        receipt = {k: v for k, v in verdict.items() if k != "relativeMappings"}
        if receipt != expected and not expected["exact"]:
            receipt = verify(original, binary, folder / "legacy.jsonl", legacy_pairing=True)
    if (check.returncode != (0 if verdict["exact"] else 1)
            or receipt != expected or verdict["exact"] != expected["exact"]
            or verdict["rebuiltSha256"] != result["sha256"]):
        raise ValueError(f"独立终审与归档不符 {name}")
    providers[result["sha256"]] = binary
    return dict(package=name, sourceZipSha256=digest(root / name),
                rebuildScriptSha256=digest(WEB / "rebuild.py"),
                verifierSha256=digest(WEB / "independent_verify.py"),
                rebuildSha256=result["sha256"], independentExact=verdict["exact"], network=result["network"])


def replay(root, suites):
    pending = list(cases(root, suites))
    if not pending:
        raise ValueError("没有待复建的源码包")
    receipts = {row["rebuild"]["sha256"] for _, row, _ in pending}
    inputs = target_paths.sysroot()
    providers, rows = {}, []
    with TemporaryDirectory() as tmp:
        while pending:
            for item in pending:
                name, row, libraries = item
                if (set(libraries.values()) & receipts) - providers.keys():
                    continue
                rows.append(build_one(root, Path(tmp) / str(len(rows)), *item, providers, inputs))
                pending.remove(item)
                break
            else:
                raise ValueError("归档中有循环依赖，无法按摘要逐个复建")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--suite", action="append", help="归档中的套件名，可重复，默认重放全部")
    args = parser.parse_args()
    try:
        records = replay(args.archive.resolve(), args.suite)
    except subprocess.CalledProcessError as error:
        sys.exit(error.stderr or str(error))
    print(json.dumps(records, indent=2))
    sys.exit(0 if all(r["independentExact"] for r in records) else 1)
