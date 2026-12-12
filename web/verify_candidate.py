"""Independently rebuild a complete draft. Unverified definitions remain in this artifact."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import elf_verify
from independent_verify import verify as compare
import rebuild
from verifier import navigation
from stage_runtime import read_json, write_json
from verify_boundaries import audit, key, replay


def measure(original, source, env, ledger):
    """Do not consume search scores, masks, candidate objects or the old run's index."""
    units = elf_verify.inspect(original)["units"]
    with TemporaryDirectory() as temp:
        build = Path(temp)
        receipt = replay(source, build, env)
        result = compare(original, build / "candidate.so", ledger)
        if result["rebuiltSha256"] != receipt["sha256"]:
            raise ValueError("候选复建摘要不一致")
        proofs = audit(original, build, units, {key(u) for u in units})
    summary = dict(
        mode="candidate", wholeLibrary=False, exact=len(proofs), total=len(units),
        manifestSha256=rebuild.digest(source / "build-manifest.json"),
        **{k: result[k] for k in ("originalSha256", "rebuiltSha256", "matchedInstructions",
                                  "originalInstructions", "rebuiltInstructions", "matchedBytes", "originalBytes")},
    )
    return summary, result, units, proofs


def export(original, attempt, dest, env):
    """Keep the compilable draft separate from the isolated project and its guarantees."""
    manifest = attempt / "build-manifest.json"
    spec = read_json(manifest)
    dest.mkdir()
    for name in ["build-manifest.json", *spec["inputs"]]:
        if not rebuild.valid_input(name) or (attempt / name).resolve() != attempt.resolve() / name:
            raise ValueError("无效候选路径 " + name)
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(attempt / name, dest / name)
    ledger = dest / "independent-instructions.jsonl"
    summary, result, units, proofs = measure(original, dest, env, ledger)
    if summary["rebuiltSha256"] != rebuild.digest(attempt / "candidate.so"):
        raise ValueError("导出源码未复现候选库")
    locations = navigation.locations(dest, units, spec.get("profile", {}))
    entries = []
    for u in units:
        k = key(u)
        row = dict(key=k, name=u["name"], address=hex(u["address"]), size=u["size"], **locations.get(k, {}))
        if k in proofs:
            row.update(status="CANDIDATE_OBJECT", proof=proofs[k])
        else:
            row.update(status="UNRECOVERED")
        entries.append(row)
    write_json(dest / "boundaries.json", dict(schema=2, **summary, functions=entries))
    write_json(dest / "independent.json", result)
    shutil.copyfile(rebuild.__file__, dest / "rebuild.py")
    (dest / "README.md").write_text(
        "# 完整候选源码（整库未通过）\n\n"
        "本工程包含尚未还原的真实候选实现，未替换为隔离桩。请勿加载或替换原库。\n\n"
        f"禁网重编后，原库 {summary['originalInstructions']} 条指令中有 {summary['matchedInstructions']} 条同址同编码。"
        f"{len(proofs)} / {len(units)} 个函数在该候选中通过对象级复验。\n\n"
        "`boundaries.json` 中的 `CANDIDATE_OBJECT` 仅证明目标文件内的指令及重定位目标。"
        "`UNRECOVERED` 仍有差异或缺少证明。逐地址比对见 `independent-instructions.jsonl`。\n\n"
        "按仓库 `web/verifier/README.md` 准备原库、工具链和依赖，运行 "
        "`web/.venv/bin/python -I web/verify_candidate.py 原库.so 候选目录`。\n"
    )
    return summary


def publish(original, attempt, work, env):
    with TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp) / "candidate"
        summary = export(original, attempt, folder, env)
        path = Path(tmp) / "candidate.zip"
        with ZipFile(path, "w", ZIP_DEFLATED) as z:
            for entry in sorted(folder.rglob("*")):
                if entry.is_file():
                    z.write(entry, entry.relative_to(folder).as_posix())
        path.replace(work / "candidate.zip")
    return summary


def verify(original, source, env):
    declared = read_json(source / "boundaries.json")
    if declared.get("schema") != 2 or declared.get("mode") != "candidate":
        raise ValueError("不是完整候选工程")
    with TemporaryDirectory() as temp:
        ledger = Path(temp) / "rows.jsonl"
        summary, result, units, proofs = measure(original, source, env, ledger)
        if (result != read_json(source / "independent.json")
                or rebuild.digest(ledger) != rebuild.digest(source / "independent-instructions.jsonl")
                or any(declared.get(k) != v for k, v in summary.items())):
            raise ValueError("候选逐地址复验结果不一致")
    rows = declared["functions"]
    if len(rows) != len(units):
        raise ValueError("候选函数数量不一致")
    for u, row in zip(units, rows, strict=True):
        k = key(u)
        status = "CANDIDATE_OBJECT" if k in proofs else "UNRECOVERED"
        if ((row["key"], row["name"], row["address"], row["size"], row["status"], row.get("proof"))
                != (k, u["name"], hex(u["address"]), u["size"], status, proofs.get(k))):
            raise ValueError("候选函数证明不匹配 " + k)
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("source", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original, args.source, os.environ)))
