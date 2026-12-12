"""Select a reproducible build environment from ELF evidence and trusted build records."""

from functools import lru_cache
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import ziglang
import blink_toolchain

ZIG = Path(ziglang.__file__).with_name("zig")
HOST = {"name": "host-clang-lld", "kind": "host"}


def version(argv):
    result = subprocess.run(
        argv, text=True, capture_output=True, timeout=30, check=True
    )
    return (result.stdout or result.stderr).splitlines()[0]


def host_clang():
    requested = os.environ.get("CLANG")
    if requested:
        return shutil.which(requested) or requested
    if sys.platform == "darwin":
        return subprocess.check_output(["xcrun", "-f", "clang"], text=True).strip()
    return shutil.which("clang") or "clang"


@lru_cache
def host_versions():
    return {
        "compiler": version([host_clang(), "--version"]),
        "linker": version([ZIG, "ld.lld", "--version"]),
    }


def native_gcc(evidence, info):
    versions = set()
    for line in evidence:
        match = re.search(
            r"(?:GCC: (?:\([^)]*\) )?|GNU (?:C\+\+|C)\w* )(\d+\.\d+(?:\.\d+)?)", line
        )
        if match:
            versions.add(match[1])
    if len(versions) != 1:
        return None
    expected = versions.pop()
    major = expected.split(".")[0]
    fallback = None
    vendors = {m[1] for line in evidence if (m := re.search(r"GCC: \(([^)]+)\)", line))}
    for name in (
        f"x86_64-linux-gnu-gcc-{major}",
        "x86_64-linux-gnu-gcc",
        f"gcc-{major}",
        "gcc",
    ):
        cc = shutil.which(name)
        if not cc:
            continue
        try:
            target = version([cc, "-dumpmachine"])
            if not re.fullmatch(r"x86_64-(?:[\w]+-)?linux-(?:gnu|musl)", target):
                continue
            if version([cc, "-dumpfullversion"]) != expected:
                continue
            candidate = dict(
                name=name,
                kind="native",
                cc=cc,
                compiler=version([cc, "--version"]),
                linkDriver=info.get("usesCRT", True),
                route="gcc-version-candidate",
            )
            if vendors and all(vendor in candidate["compiler"] for vendor in vendors):
                return dict(candidate, route="elf-fingerprint")
            fallback = fallback or candidate
        except (OSError, subprocess.SubprocessError, IndexError):
            continue
    return fallback


def recorded_flags(line):
    allowed = re.compile(
        r"-O(?:[0-3sgz]|fast)|-f(?:no-)?(?:PIC|pic|omit-frame-pointer|stack-protector(?:-strong|-all)?|plt)|-fcf-protection=(?:full|branch|return|none)"
    )
    return [word for word in line.split() if allowed.fullmatch(word)]


def select(info):
    config = os.environ.get("SO2SRC_TOOLCHAINS")
    catalog = json.loads(Path(config).read_text()) if config else {}
    profiles = catalog.get("profiles", {})
    record = catalog.get("inputs", {}).get(info["sha256"], {})
    evidence = info["producers"] + info["comments"]
    if record:
        key = record["profile"]
        profile = HOST if key == HOST["name"] else dict(profiles[key], name=key)
        route = "input-sha256"
    else:
        matches = [
            (name, p)
            for name, p in profiles.items()
            if p.get("match")
            and all(any(token in s for s in evidence) for token in p["match"])
        ]
        if len(matches) > 1:
            raise ValueError("多个工具链符合 ELF 指纹，请按输入 SHA-256 指定 profile")
        if matches:
            key, profile = matches[0]
            profile = dict(profile, name=key)
            route = "elf-fingerprint"
        elif historical := blink_toolchain.discover(info, default_data()):
            profile, route = historical, historical["route"]
        elif gcc := native_gcc(evidence, info):
            profile, route = gcc, gcc["route"]
        else:
            profile = HOST
            known = [
                s
                for s in evidence
                if re.search(r"(?i)GCC:|(?:Apple |Debian |Ubuntu )?clang version ", s)
            ]
            compiler = host_versions()["compiler"]
            linker = host_versions()["linker"]
            linker_ids = [
                s.removeprefix("Linker: ") for s in evidence if s.startswith("Linker: ")
            ]
            if (
                known and not all(compiler in s or s in compiler for s in known)
            ) or any(s not in linker for s in linker_ids):
                raise ValueError(
                    "原工具链与宿主不符，请在 SO2SRC_TOOLCHAINS 登记原环境 · "
                    + " / ".join(known + linker_ids)
                )
            route = "elf-fingerprint" if known else "host-candidate"
    language = record.get("language", profile.get("language", info.get("language", "c")))
    if language not in ("c", "c++"):
        raise ValueError("工具链语言必须为 c 或 c++")
    profile = dict(profile, route=route)
    if language == "c++" and profile["kind"] in ("native", "sysroot", "oci"):
        cc = profile.get("cc", "gcc")
        driver = profile.get("cxx") or re.sub(r"gcc(?=(-[0-9.]+)?$)", "g++", cc)
        if profile["kind"] == "oci" or shutil.which(driver):
            profile["cc"] = driver
    if profile["kind"] == "oci":
        # Resolve mutable tags once. The package and every subsequent attempt use the image ID.
        image = profile["image"]
        engine = shutil.which("docker") or "docker"
        ident = subprocess.check_output(
            [engine, "image", "inspect", "-f", "{{.Id}}", image], text=True, timeout=30
        ).strip()
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", ident):
            raise ValueError("无法锁定工具链镜像 " + image)
        expected_id = record.get("imageId", profile.get("imageId"))
        if expected_id and expected_id != ident:
            raise ValueError("OCI 镜像与原始构建记录不一致")
        profile.update(imageId=ident)
    elif profile["kind"] in ("native", "sysroot"):
        cc = shutil.which(profile["cc"])
        if not cc:
            raise ValueError("找不到登记的编译器 " + profile["cc"])
        triple = version([cc, "-dumpmachine"])
        if not re.match(r"x86_64-(?:[\w]+-)?linux-(?:gnu|musl)$", triple):
            raise ValueError("原生工具链需要以 x86-64 Linux 为目标")
        if profile["kind"] == "sysroot":
            root = os.environ.get("SO2SRC_SYSROOT") or profile.get("sysroot") or version([cc, "-print-sysroot"])
            if not root or not Path(root).is_absolute() or not Path(root).is_dir():
                raise ValueError("sysroot 工具链需要已安装的目标系统根目录")
            profile["sysroot"] = str(Path(root).resolve())
        driver = profile.get("linkDriver", "ld" not in profile)
        ld = profile.get("ld") or (
            cc if driver else version([cc, "-print-prog-name=ld"])
        )
        profile.update(
            cc=cc,
            ld=shutil.which(ld) or ld,
            compiler=version([cc, "--version"]),
            linkDriver=driver,
        )
    elif profile["kind"] == "blink":
        pass
    elif profile["kind"] == "host":
        for key in ("compiler", "linker"):
            expected = record.get(key)
            if expected and host_versions()[key] != expected:
                raise ValueError("输入构建记录要求 " + expected + "，请登记对应工具链")
    else:
        raise ValueError("未知工具链类型")
    # ELF content is untrusted. Never turn producer strings into arbitrary driver switches.
    recorded = []
    for line in info.get("commandLines", []) + info["producers"]:
        options = recorded_flags(line)
        if options:
            recorded.append(options)
    common = (
        [flag for flag in recorded[0] if all(flag in row for row in recorded)]
        if recorded
        else []
    )
    if info.get("hasUnwindSection") is False and any(u.get("origin") == "control-flow" for u in info.get("units", ())):
        common.extend(["-fno-asynchronous-unwind-tables", "-fno-unwind-tables"])
    flags = record.get("cflags", profile.get("cflags", common))
    link = record.get("ldflags", profile.get("ldflags", info.get("observedLinkOptions", []) if profile["kind"] == "blink" else []))
    if not all(
        isinstance(v, list) and all(isinstance(f, str) for f in v)
        for v in (flags, link)
    ):
        raise ValueError("工具链参数须为字符串数组")
    return dict(
        profile,
        language=language,
        compilerHints=info.get("compilerHints", {}),
        cflags=flags,
        ldflags=link,
        flagsKnown="cflags" in record,
    )


def variants(profile):
    """Order candidates reproducibly. An explicit build record fixes the flags."""
    if profile.get("flagsKnown"):
        return
    base = profile.get("cflags", [])
    hints = profile.get("compilerHints", {})
    # Probe the observed combination at every optimization level. Also retain
    # compiler defaults and alternatives for evidence that source shape can mimic.
    frame = "-fno-omit-frame-pointer" if hints.get("framePointers") else "-fomit-frame-pointer"
    cf = "-fcf-protection=full" if hints.get("endbrEntries") else "-fcf-protection=none"
    stack = "-fstack-protector-strong" if hints.get("stackCanaries") else "-fno-stack-protector"
    observed = [frame, cf, stack]
    if hints.get("gotCalls"):
        observed.append("-fno-plt")
    if hints.get("v3Functions"):
        observed.append("-march=x86-64-v3")
    modes = [observed, [], [frame, cf], [frame], [cf], [stack],
             [*observed, "-fno-semantic-interposition"]]
    if hints:
        opposites = ["-fomit-frame-pointer" if hints.get("framePointers") else "-fno-omit-frame-pointer",
                     "-fcf-protection=none" if hints.get("endbrEntries") else "-fcf-protection=full",
                     "-fno-stack-protector" if hints.get("stackCanaries") else "-fstack-protector-strong"]
        for i, option in enumerate(opposites):
            modes.append([*observed[:i], option, *observed[i+1:]])
    else:
        modes = [list(filter(None, pair)) for pair in itertools.product(
            ("", "-fno-omit-frame-pointer", "-fomit-frame-pointer"),
            ("", "-fcf-protection=full", "-fcf-protection=none"))]
    seen = set()
    for opt in ("-O2", "-Os", "-O1", "-O3", "-O0"):
        for extra in modes:
            flags = [*base, opt, *extra]
            if tuple(flags) not in seen:
                seen.add(tuple(flags))
                yield flags


def default_data():
    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/so2src-workbench"
    return (
        Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share"))
        / "so2src-workbench"
    )
