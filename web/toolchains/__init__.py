"""Select a reproducible build environment from ELF evidence and trusted build records."""

import itertools
import json
import os
import re
import shutil
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

import blink_toolchain
import gnu_guest
import ziglang
from . import fingerprint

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
    facts = fingerprint.identify(info)
    if facts.get("family") != "gcc" or facts.get("linker") == "lld":
        return None
    expected = facts["version"]
    major = expected.split(".")[0]
    fallback = None
    vendors = {m[1] for line in evidence if (m := re.search(r"GCC: \(([^)]+)\)", line))}
    for name in (
        f"x86_64-linux-gnu-gcc-{expected}",
        f"x86_64-linux-gnu-gcc-{major}",
        "x86_64-linux-gnu-gcc",
        f"gcc-{expected}",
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


def verify_package(engine, profile, facts):
    """Probe an installed digest, with no network, mounts, or mutable tags."""
    cmd = [engine, "run", "--rm", "--network=none", "--pull=never", "--read-only", "--tmpfs", "/tmp",
           "--cap-drop=ALL", "--security-opt=no-new-privileges"]
    if profile.get("platform"):
        cmd.extend(["--platform", profile["platform"]])
    cmd.append(profile["imageId"])
    cc = profile["cc"]
    expected = profile["fingerprint"]
    if expected["family"] == "clang":
        if not re.search(r"clang version " + re.escape(expected["version"]) + r"(?![.0-9])", version([*cmd, cc, "--version"])):
            raise ValueError("OCI 编译器版本与目标不符")
        return
    if expected["family"] != "gcc" or version([*cmd, cc, "-dumpfullversion"]) != expected["version"]:
        raise ValueError("OCI 编译器版本与目标不符")
    if facts.get("linker") == "lld":
        return
    flavor = profile.get("gnuLinker", facts.get("linker", "bfd"))
    if flavor not in {"bfd", "gold"}:
        raise ValueError("GNU 链接器类型无效")
    if "ld" in profile:
        actual = version([*cmd, profile["ld"], "--version"])
    else:
        actual = version([*cmd, cc, "-fuse-ld=" + flavor, "-Wl,--version"])
    fingerprint.verify_gnu_linker(actual, flavor, facts, profile)
    profile.update(gnuLinker=flavor, linkerVersion=actual, linkerInferred="linker" not in facts)


def select(info):
    config = os.environ.get("SO2SRC_TOOLCHAINS")
    catalog = json.loads(Path(config).read_text()) if config else {}
    profiles = catalog.get("profiles", {})
    record = catalog.get("inputs", {}).get(info["sha256"], {})
    evidence = info["producers"] + info["comments"]
    facts = fingerprint.identify(info)
    if record:
        key = record["profile"]
        profile = HOST if key == HOST["name"] else dict(profiles[key], name=key)
        route = "input-sha256"
    else:
        matches = [
            (name, p)
            for name, p in profiles.items()
            if (p.get("match") or p.get("fingerprint"))
            and all(any(token in s for s in evidence) for token in p.get("match", []))
            and ("fingerprint" not in p or fingerprint.matches(facts, p["fingerprint"]))
        ]
        if not matches:
            folder = os.environ.get("SO2SRC_TOOLCHAIN_DIR", default_data() / "tools/toolchains.d")
            matches = [(name, p) for name, p in fingerprint.packages(folder)
                       if fingerprint.matches(facts, p["fingerprint"])]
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
        elif guest := gnu_guest.discover(info, facts, default_data()):
            profile, route = guest, guest["route"]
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
        if "fingerprint" in profile and not record:
            verify_package(engine, profile, facts)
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
        if "fingerprint" in profile:
            expected = profile["fingerprint"]
            compiler = version([cc, "--version"])
            if expected["family"] == "gcc":
                valid = version([cc, "-dumpfullversion"]) == expected["version"] and "clang" not in compiler
            else:
                valid = re.search(r"clang version " + re.escape(expected["version"]) + r"(?![.0-9])", compiler)
            if not valid:
                raise ValueError("已安装编译器版本与工具链指纹不符")
        driver = profile.get("linkDriver", "ld" not in profile)
        ld = profile.get("ld") or (
            cc if driver else version([cc, "-print-prog-name=ld"])
        )
        if facts.get("family") == "gcc" and not record and "ld" not in profile and facts.get("linker") != "lld":
            flavor = profile.get("gnuLinker", facts.get("linker", "bfd"))
            if flavor not in {"bfd", "gold"} or facts.get("linker", flavor) != flavor:
                raise ValueError("GNU 链接器不符合 ELF 指纹")
            binary = version([cc, "-print-prog-name=ld." + flavor])
            if not shutil.which(binary) and flavor == "bfd":
                binary = version([cc, "-print-prog-name=ld"])
            resolved = shutil.which(binary)
            if not resolved:
                raise ValueError("未找到匹配的 GNU 链接器 ld." + flavor)
            actual = version([resolved, "--version"])
            fingerprint.verify_gnu_linker(actual, flavor, facts, profile)
            if not driver:
                ld = resolved
            profile.update(gnuLinker=flavor, linkerBinary=resolved, linkerVersion=actual,
                           linkerInferred="linker" not in facts)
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
    defaults = info.get("observedLinkOptions", []) if profile["kind"] == "blink" else []
    if not record and profile.get("gnuLinker") in {"bfd", "gold"}:
        driver = profile.get("linkDriver", "ld" not in profile)
        defaults = fingerprint.gnu_options(facts, info, driver, profile["gnuLinker"])
        if driver:
            defaults.insert(0, "-fuse-ld=" + profile["gnuLinker"])
    link = record.get("ldflags", profile.get("ldflags", defaults))
    if not all(
        isinstance(v, list) and all(isinstance(f, str) for f in v)
        for v in (flags, link)
    ):
        raise ValueError("工具链参数须为字符串数组")
    return dict(
        profile,
        linkMode=info.get("linkMode", "shared"),
        language=language,
        compilerHints=info.get("compilerHints", {}),
        cflags=flags,
        ldflags=link,
        flagsKnown="cflags" in record,
    )


def graph_flags(profile, opt="-O2"):
    """Seed object generation and isolated partial rebuilds from the same ELF evidence.

    The complete project still gets the full measured option search. Never override a
    build record or infer the absence of a feature from a missing observation.
    """
    flags = list(profile.get("cflags", ()))
    if profile.get("flagsKnown"):
        return flags
    if not any(f.startswith("-O") for f in flags):
        flags.append(opt)
    hints = profile.get("compilerHints", {})
    if hints.get("framePointers") and not {"-fomit-frame-pointer", "-fno-omit-frame-pointer"}.intersection(flags):
        flags.append("-fno-omit-frame-pointer")
    if hints.get("gotCalls") and not {"-fplt", "-fno-plt"}.intersection(flags):
        flags.append("-fno-plt")
    if (profile.get("guestFamily") == "gcc" and hints.get("stackCanaries")
            and not any(f.startswith(("-fstack-protector", "-fno-stack-protector")) for f in flags)):
        flags.append("-fstack-protector-strong")
    return flags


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
