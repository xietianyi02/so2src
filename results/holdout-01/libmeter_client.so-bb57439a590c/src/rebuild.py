"""Build an exported source project in a new directory using only its locked inputs (macOS)."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

FLASH_LIBS = (
    "libdl.so.2",
    "libstdc++.so.6",
    "libm.so.6",
    "libgcc_s.so.1",
    "libpthread.so.0",
    "libc.so.6",
    "libz.so.1",
)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def roots(kind, env, linked=()):
    if kind == "flash":
        home = (
            Path.home()
            / "Library/Application Support/so2src-workbench/tools/clang10-linux"
        )
        return {
            "toolchain": Path(env.get("SO2SRC_LLVM10", home)).resolve(),
            "sysroot": Path(env["SO2SRC_SYSROOT"]).resolve(),
        }
    clang = Path(
        subprocess.check_output(["/usr/bin/xcrun", "-f", "clang"], text=True).strip()
    )
    zig = env.get("ZIG") or shutil.which("zig")
    if not zig:
        try:
            import ziglang

            zig = Path(ziglang.__file__).with_name("zig")
        except ImportError:
            raise ValueError(
                "需要 Zig 0.14.1，请设置 ZIG 或安装 ziglang==0.14.1"
            ) from None
    resource = subprocess.check_output(
        [clang, "-print-resource-dir"], text=True
    ).strip()
    result = {
        "clang": clang,
        "zig": Path(zig).resolve(),
        "headers": Path(resource) / "include",
    }
    if linked:
        result["libraries"] = Path(env["SO2SRC_LIBDIR"]).resolve()
    return result


def lock_inputs(kind, paths, linked=()):
    if kind == "flash":
        root = paths["toolchain"]
        files = [
            "blink",
            "conda/bin/clang-10",
            "conda/bin/ld.lld",
            "conda/lib/libLLVM-10.so",
            "conda/lib/libclang-cpp.so.10",
            "conda/lib/libstdc++.so.6",
        ]
        for sub in ("crt", "host/x86_64-conda-linux-gnu/sysroot/lib64"):
            files.extend(
                str(p.relative_to(root))
                for p in sorted((root / sub).rglob("*"))
                if p.is_file()
            )
        return {
            "toolchain": {f: digest(root / f) for f in files},
            "sysroot": {
                "usr/lib64/" + n: digest(paths["sysroot"] / "usr/lib64" / n)
                for n in FLASH_LIBS
            },
        }
    if any(Path(n).name != n or n in (".", "..") for n in linked):
        raise ValueError("无效的动态依赖名")
    libraries = (
        {"libraries": {n: digest(paths["libraries"] / n) for n in linked}}
        if linked
        else {}
    )
    return {
        **libraries,
        "clang": {".": digest(paths["clang"])},
        "zig": {".": digest(paths["zig"])},
        "headers": {
            str(p.relative_to(paths["headers"])): digest(p)
            for p in sorted(paths["headers"].rglob("*"))
            if p.is_file()
        },
    }


def manifest(source, names, kind, versions, env, linked=()):
    paths = roots(kind, env, linked)
    return dict(
        schema=1,
        kind=kind,
        host=dict(system=platform.system(), machine=platform.machine()),
        target="x86_64-unknown-linux-gnu",
        command=["/bin/sh", "build.sh"],
        tools=versions,
        provision=(
            [
                "sh install_toolchain.sh",
                "set SO2SRC_SYSROOT to the matching Linux sysroot",
            ]
            if kind == "flash"
            else [
                "xcode-select --install (matching Apple Clang build)",
                "python3.12 -m pip install ziglang==0.14.1",
            ]
        ),
        replay=["python3.12", "rebuild.py", "--out", "rebuilt"],
        inputs={n: digest(source / n) for n in names},
        linked=list(linked),
        dependencies=lock_inputs(kind, paths, linked),
    )


def rebuild(source, output, env):
    spec = json.loads((source / "build-manifest.json").read_text())
    if spec["schema"] != 1 or spec["host"] != dict(
        system=platform.system(), machine=platform.machine()
    ):
        raise ValueError("复建平台或清单格式不匹配")
    if spec["command"] != ["/bin/sh", "build.sh"]:
        raise ValueError("不支持的构建入口")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("复建目录必须为空")
    linked = spec.get("linked", [])
    paths = roots(spec["kind"], env, linked)
    read_files = set()
    actual = lock_inputs(spec["kind"], paths, linked)
    if actual != spec["dependencies"]:
        differences = [
            f"{k}/{n}"
            for k in actual
            for n in actual[k].keys() | spec["dependencies"].get(k, {}).keys()
            if actual[k].get(n) != spec["dependencies"].get(k, {}).get(n)
        ]
        raise ValueError("构建依赖摘要不匹配 " + ", ".join(differences[:8]))
    for key, entries in actual.items():
        for name in entries:
            read_files.add((paths[key] / name).resolve())
    for name, expected in spec["inputs"].items():
        if (
            Path(name).name != name
            or name in (".", "..")
            or name.endswith((".so", ".o"))
        ):
            raise ValueError("无效的源码输入 " + name)
        src = source / name
        if src.is_symlink() or digest(src) != expected:
            raise ValueError("源码摘要不匹配 " + name)
        shutil.copyfile(src, output / name)
    sandbox = output.resolve()
    tmp = sandbox / ".tmp"
    tmp.mkdir()
    child_env = dict(
        PATH="/usr/bin:/bin",
        HOME=str(tmp),
        TMPDIR=str(tmp),
        LC_ALL="C",
        PYTHONDONTWRITEBYTECODE="1",
    )
    if spec["kind"] == "flash":
        child_env.update(
            SO2SRC_SYSROOT=str(paths["sysroot"]), SO2SRC_LLVM10=str(paths["toolchain"])
        )
    else:
        child_env.update(CLANG=str(paths["clang"]), ZIG=str(paths["zig"]))
        if linked:
            child_env["SO2SRC_LIBDIR"] = str(paths["libraries"])
    # The child sees platform binaries, verified dependencies and its new source tree.
    # Metadata traversal is needed for resolving symlinks, file contents are allowlisted.
    literal = lambda p: "(literal " + json.dumps(str(p)) + ")"
    subtree = lambda p: "(subpath " + json.dumps(str(p)) + ")"
    system = [
        "/System",
        "/usr/lib",
        "/usr/bin",
        "/usr/share",
        "/bin",
        "/dev",
        "/Library/Developer/CommandLineTools",
        "/private/var/db/dyld",
    ]
    # The compiler resource directory is part of the locked toolchain.
    allowed = (
        [literal("/")]
        + [subtree(p) for p in system + [sandbox]]
        + [
            literal(p)
            for p in sorted(read_files)
            if not str(p).startswith("/Library/Developer/CommandLineTools/")
        ]
    )
    profile = (
        "(version 1)(allow default)(deny network*)(deny file-read-data)"
        "(allow file-read-data " + " ".join(allowed) + ")"
        "(deny file-write*)(allow file-write* "
        + subtree(sandbox)
        + ' (literal "/dev/null"))'
    )
    policy = tmp / "build.sb"
    policy.write_text(profile)
    subprocess.run(
        ["/usr/bin/sandbox-exec", "-f", str(policy), *spec["command"]],
        env=child_env,
        cwd=sandbox,
        check=True,
        timeout=210,
    )
    shutil.rmtree(tmp)
    return dict(
        sandbox="macOS Seatbelt",
        network=False,
        verifiedInputs=len(spec["inputs"]),
        verifiedDependencies=sum(map(len, actual.values())),
        sha256=digest(output / "candidate.so"),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(
            json.dumps(rebuild(args.source.resolve(), args.out.resolve(), os.environ))
        )
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
