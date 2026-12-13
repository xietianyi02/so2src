"""Build an exported source project in a new directory using only its locked inputs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import shlex
import subprocess
import tarfile
from tempfile import TemporaryFile
import sys

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def diagnostic_start(stream):
    """Retain the primary compiler diagnostic without reading an unbounded OCI log."""
    while line := stream.readline(8192):
        if b": error:" in line or b": fatal error:" in line:
            return (line + stream.read(8192 - len(line))).decode(errors="replace")
    return ""


def roots(kind, env, linked=(), profile=None):
    if kind not in ("generic", "native", "sysroot", "oci", "blink"):
        raise ValueError("未知的复建工具链类型")
    if kind == "blink":
        paths = {"toolchain": Path(env.get("SO2SRC_BLINK_ROOT", profile["root"])).resolve(),
                 "sysroot": Path(env.get("SO2SRC_SYSROOT", profile["sysroot"])).resolve()}
        if linked:
            paths["libraries"] = Path(env["SO2SRC_LIBDIR"]).resolve()
        return paths
    if kind in ("native", "sysroot", "oci"):
        result = {} if kind == "oci" else {"native": Path("/")}
        if kind == "sysroot":
            result["sysroot"] = Path(env.get("SO2SRC_SYSROOT", profile["sysroot"])).resolve()
        if not linked:
            return result
        return result | {"libraries": Path(env["SO2SRC_LIBDIR"]).resolve()}
    clang = env.get("CLANG")
    if clang:
        clang = shutil.which(clang) or clang
    elif sys.platform == "darwin":
        clang = subprocess.check_output(["xcrun", "-f", "clang"], text=True).strip()
    else:
        clang = shutil.which("clang")
    if not clang:
        raise ValueError("需要与原构建相符的 Clang")
    clang = Path(clang).resolve()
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


def project_units(directory):
    path = directory / "project.json"
    if path.is_file():
        return json.loads(path.read_text())["units"]
    return []


def valid_input(name):
    path = Path(name)
    if not name or path.as_posix() != name or path.is_absolute() or ".." in path.parts or name.endswith((".so", ".o")):
        return False
    return (len(path.parts) == 1 and name != ".") or (
        path.parts[0] in ("src", "include") and path.suffix in (".c", ".cpp", ".h", ".hpp")
    )


def native_inputs(folder, profile, trace, language, libraries, linked):
    cc = profile["cc"]
    files = {Path(cc).resolve(), Path(profile["ld"]).resolve()}
    if profile.get("linkerBinary"):
        files.add(Path(profile["linkerBinary"]).resolve())
    languages = {u["language"] for u in project_units(folder)} or {language}
    for name in (
        *("cc1plus" if lang == "c++" else "cc1" for lang in sorted(languages)),
        "as",
        "ld",
        "collect2",
        "lto-wrapper",
        "liblto_plugin.so",
    ):
        path = subprocess.check_output(
            [cc, "-print-prog-name=" + name], text=True
        ).strip()
        binary = Path(shutil.which(path) or path)
        if binary.is_file():
            files.add(binary.resolve())
    dependencies = []
    for unit in project_units(folder) or [{"object": "headers.o"}]:
        depfile = folder / Path(unit["object"]).with_suffix(".d")
        deps = depfile.read_text().replace(chr(92) + "\n", " ")
        dependencies.extend(shlex.split(deps.split(":", 1)[1]))
    for arg in dependencies + trace.splitlines():
        path = Path(arg.strip())
        if (
            path.is_absolute()
            and path.is_file()
            and not path.resolve().is_relative_to(folder.resolve())
        ):
            files.add(path.resolve())
    files.difference_update((libraries / n).resolve() for n in linked)
    return sorted(str(p.relative_to("/")) for p in files)


def lock_inputs(kind, paths, linked=(), profile=None):
    if any(Path(n).name != n or n in (".", "..") for n in linked):
        raise ValueError("无效的动态依赖名")
    libraries = (
        {"libraries": {n: digest(paths["libraries"] / n) for n in linked}}
        if linked
        else {}
    )
    if kind == "blink":
        result = dict(libraries)
        for key in ("toolchain", "sysroot"):
            names = profile["lockedInputs"][key]
            if any(Path(n).is_absolute() or ".." in Path(n).parts for n in names):
                raise ValueError("工具链资源路径无效")
            result[key] = {n: digest(paths[key]/n) for n in names}
        return result
    if kind in ("native", "sysroot"):
        names = profile["nativeInputs"]
        if not all(
            not Path(n).is_absolute() and ".." not in Path(n).parts for n in names
        ):
            raise ValueError("无效的工具链依赖名")
        result = dict(libraries, native={})
        if kind == "sysroot":
            result["sysroot"] = {}
        for name in names:
            scope = "native"
            if kind == "sysroot" and (Path("/") / name).is_relative_to(profile["sysroot"]):
                name = str((Path("/") / name).relative_to(profile["sysroot"]))
                scope = "sysroot"
            result[scope][name] = digest(paths[scope] / name)
        return result
    if kind == "oci":
        return libraries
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


def container_build(profile, directory, libraries, linked, *, stage="full", target_object=None):
    """Stream only declared inputs. Works with a remote daemon or a Linux VM."""
    image = profile["imageId"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("复建需要锁定的 OCI 镜像 ID")
    command = [
        shutil.which("docker") or "docker",
        "run",
        "--rm",
        "--interactive",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/work:mode=1777",
        "--workdir",
        "/work",
        "--env",
        "SO2SRC_LIBDIR=/work/.deps",
    ]
    if profile.get("platform"):
        command.extend(["--platform", profile["platform"]])
    script = "build.sh" if stage == "full" else "probe.sh"
    units = project_units(directory)
    objects = [u["object"] for u in units] or ["candidate.o"]
    sources = [path for u in units for path in (u["header"], u["source"], *u.get("extraHeaders", ()))] or ["candidate.c"]
    if not all(valid_input(name) for name in sources) or not all(re.fullmatch(r"(?:candidate|unit_[0-9]+)\.o", n) for n in objects):
        raise ValueError("无效的工程路径")
    if target_object:
        if target_object not in objects or stage not in ("preprocess", "object"):
            raise ValueError("无效的局部试编目标")
        objects = [target_object]
        if stage == "object":
            script = "build.sh"
    action = " " + target_object if target_object and stage == "object" else ""
    inputs = [*(objects if stage == "link" else sources), script]
    inputs.extend(n for n in ("symbol-order.txt", "section-order.ld", "layout-pool.h") if (directory/n).is_file())
    outputs = {"preprocess": [str(Path(n).with_suffix(".i")) for n in objects],
               "object": objects, "link": [*objects, "candidate.so"], "full": [*objects, "candidate.so"]}[stage]
    if profile.get("collectDepfiles") and stage in ("object", "full"):
        outputs = [*outputs, *(str(Path(n).with_suffix(".d")) for n in objects)]
    command += [
        "--entrypoint",
        "/bin/sh",
        image,
        "-ec",
        f"tar -xf - && sh -x {script}{action} >&2 && tar -cf - {' '.join(outputs)}",
    ]
    with TemporaryFile() as sources, TemporaryFile() as products, TemporaryFile() as errors:
        with tarfile.open(fileobj=sources, mode="w", dereference=True) as archive:
            for name in inputs:
                archive.add(directory / name, name)
            for name in linked:
                if not re.fullmatch(r"[\w.+-]+", name) or name in (".", ".."):
                    raise ValueError("无效的动态库名称")
                archive.add(libraries / name, ".deps/" + name)
        sources.seek(0)
        result = subprocess.run(
            command, stdin=sources, stdout=products, stderr=errors, timeout=180
        )
        length = errors.tell()
        errors.seek(max(0, length - 8000))
        stderr = errors.read().decode(errors="replace")
        primary = {}
        if result.returncode and length > 8000:
            errors.seek(0)
            if text := diagnostic_start(errors):
                primary["diagnosticStart"] = text
        if not result.returncode:
            products.seek(0)
            with tarfile.open(fileobj=products) as archive:
                for name in outputs:
                    entry = archive.getmember(name)
                    if not entry.isfile():
                        raise ValueError("无效的容器产物 " + name)
                    with (directory / name).open("wb") as sink:
                        shutil.copyfileobj(archive.extractfile(entry), sink)
        return dict(
            command=shlex.join(command),
            code=result.returncode,
            stdout="",
            stderr=stderr,
            **primary,
        )


def linux_command(sandbox, paths, read_files):
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise ValueError("Linux 本地复建需要 bubblewrap (bwrap)")
    cmd = [
        bwrap,
        "--die-with-parent",
        "--unshare-all",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
    ]
    for dirname in ("/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache"):
        item = Path(dirname)
        if item.is_symlink():
            cmd.extend(["--symlink", os.readlink(item), dirname])
        elif item.exists():
            cmd.extend(["--ro-bind", dirname, dirname])
    for path in sorted(read_files):
        if not path.is_relative_to("/usr"):
            cmd.extend(["--ro-bind", str(path), str(path)])
    return cmd + [
        "--bind",
        str(sandbox),
        str(sandbox),
        "--chdir",
        str(sandbox),
        "/bin/sh",
        "build.sh",
    ]


def manifest(source, names, kind, versions, env, linked=(), profile=None):
    paths = roots(kind, env, linked, profile)
    return dict(
        schema=1,
        kind=kind,
        host=dict(system=platform.system(), machine=platform.machine()),
        target="x86_64-unknown-linux-gnu",
        command=["/bin/sh", "build.sh"],
        tools=versions,
        profile=profile or {},
        provision=(
            [
                "provision the recorded Blink and Linux LLVM toolchain",
                "set SO2SRC_SYSROOT to the matching Linux sysroot",
            ]
            if kind == "blink"
            else (
                [
                    f"docker pull {profile['image']}",
                    f"verify image ID {profile['imageId']}",
                ]
                if kind == "oci"
                else (
                    [
                        "install the recorded native compiler, binutils and target sysroot"
                    ]
                    if kind in ("native", "sysroot")
                    else [
                        "install the recorded Clang build and Linux bubblewrap or macOS Command Line Tools",
                        "python3.12 -m pip install ziglang==0.14.1",
                    ]
                )
            )
        ),
        replay=["python3.12", "rebuild.py", "--out", "rebuilt"],
        inputs={n: digest(source / n) for n in names},
        linked=list(linked),
        dependencies=lock_inputs(kind, paths, linked, profile),
    )


def rebuild(source, output, env):
    spec = json.loads((source / "build-manifest.json").read_text())
    if spec["schema"] != 1 or (
        spec["kind"] != "oci"
        and spec["host"] != dict(system=platform.system(), machine=platform.machine())
    ):
        raise ValueError("复建平台或清单格式不匹配")
    if spec["command"] != ["/bin/sh", "build.sh"]:
        raise ValueError("不支持的构建入口")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("复建目录必须为空")
    linked = spec.get("linked", [])
    paths = roots(spec["kind"], env, linked, spec.get("profile"))
    read_files = set()
    actual = lock_inputs(spec["kind"], paths, linked, spec.get("profile"))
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
        if not valid_input(name):
            raise ValueError("无效的源码输入 " + name)
        src = source / name
        if src.resolve() != source.resolve() / name or digest(src) != expected:
            raise ValueError("源码摘要不匹配 " + name)
        (output / name).parent.mkdir(parents=True, exist_ok=True)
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
    if spec["kind"] == "oci":
        log = container_build(spec["profile"], sandbox, paths.get("libraries"), linked)
        if log["code"]:
            raise ValueError("容器构建失败 · " + log["stderr"][-1500:])
        shutil.rmtree(tmp)
        return dict(
            sandbox="OCI",
            network=False,
            imageId=spec["profile"]["imageId"],
            verifiedInputs=len(spec["inputs"]),
            verifiedDependencies=sum(map(len, actual.values())),
            sha256=digest(output / "candidate.so"),
        )
    if spec["kind"] == "blink":
        child_env.update(
            SO2SRC_SYSROOT=str(paths["sysroot"]), SO2SRC_BLINK_ROOT=str(paths["toolchain"]), SO2SRC_LIBDIR=str(paths.get("libraries", paths["sysroot"]/"usr/lib64"))
        )
    else:
        if spec["kind"] == "sysroot":
            child_env["SO2SRC_SYSROOT"] = str(paths["sysroot"])
        if spec["kind"] == "generic":
            child_env.update(CLANG=str(paths["clang"]), ZIG=str(paths["zig"]))
        if linked:
            child_env["SO2SRC_LIBDIR"] = str(paths["libraries"])
    if sys.platform == "linux":
        cmd = linux_command(sandbox, paths, read_files)
        isolation = "Linux bubblewrap"
    else:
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
        cmd = ["/usr/bin/sandbox-exec", "-f", str(policy), *spec["command"]]
        isolation = "macOS Seatbelt"
    subprocess.run(
        cmd,
        stdout=sys.stderr,
        env=child_env,
        cwd=sandbox,
        check=True,
        timeout=210,
    )
    shutil.rmtree(tmp)
    return dict(
        sandbox=isolation,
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
