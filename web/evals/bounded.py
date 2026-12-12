"""Re-publish a trusted prior source archive without running a generation agent."""

import argparse
import json
import os
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import elf_verify
import rebuild
import target_paths
from verifier import delivery
from verify_boundaries import replay, verify


def restore(original, archive, destination):
    if destination.exists():
        raise ValueError("交付目标已存在，请使用新目录")
    env = os.environ.copy()
    env.setdefault("SO2SRC_SYSROOT", str(target_paths.sysroot()))
    env.setdefault("SO2SRC_LIBDIR", str(Path(env["SO2SRC_SYSROOT"]) / "usr/lib64"))
    info = elf_verify.inspect(original)
    with TemporaryDirectory() as tmp:
        src, build = Path(tmp) / "src", Path(tmp) / "build"
        with ZipFile(archive) as z:
            spec = json.loads(z.read("build-manifest.json"))
            for name in ["build-manifest.json", *spec["inputs"]]:
                if not rebuild.valid_input(name):
                    raise ValueError("非法归档条目 " + name)
                (src / name).parent.mkdir(exist_ok=True, parents=True)
                with z.open(name) as stream, (src / name).open("xb") as out:
                    shutil.copyfileobj(stream, out)
        replay(src, build, env)
        result = elf_verify.compare_with_functions(
            original,
            build / "candidate.so",
            info["units"],
            object_path=build / "candidate.o",
        )
        stage = Path(tmp) / "delivery"
        ledger = delivery.export(original, src, stage, info, result, env)
        if ledger.get("error"):
            raise ValueError(ledger["error"])
        receipt = verify(original, stage, env) if ledger["exact"] else dict(exactObjects=0, total=ledger["total"])
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(stage, destination)
        return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(restore(args.original, args.archive, args.out)))
