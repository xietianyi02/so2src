"""Identify an installed Linux Clang/LLD pair by version and lock its ELF runtime."""

from pathlib import Path
import os
import target_paths
import re
import shlex
import subprocess

from elftools.elf.elffile import ELFFile


def needed(path):
    with path.open("rb") as stream:
        dyn = ELFFile(stream).get_section_by_name(".dynamic")
        return [t.needed for t in dyn.iter_tags("DT_NEEDED")] if dyn else []


def builtin_headers(root, compiler):
    """The resource headers are an implementation detail of this Clang, not the target libc."""
    return root / "conda/lib/clang" / compiler / "include"


def discover(info, default):
    evidence = " ".join(info["producers"] + info["comments"])
    cc = re.search(r"clang version (\d+\.\d+\.\d+)", evidence)
    ld = re.search(r"Linker: LLD (\d+\.\d+\.\d+)", evidence)
    if not cc or not ld:
        return None
    major = cc[1].split(".")[0]
    root = Path(os.environ.get("SO2SRC_BLINK_ROOT", default / "tools" / f"clang{major}-linux")).resolve()
    compiler = root / "conda/bin" / ("clang-" + major)
    if not compiler.is_file() or not (root / "blink").is_file():
        return None
    loader = next((root / "host").glob("*/sysroot/lib64/ld-*.so"), None)
    if not loader:
        return None
    sysroot = target_paths.sysroot()
    search = [root / "conda/lib", loader.parent, sysroot / "usr/lib64"]
    argv = [root / "blink", "-m", loader, "--library-path", ":".join(map(str, search))]
    linker = root / "conda/bin/ld.lld"
    for tool, ver in [(compiler, cc[1]), (linker, ld[1])]:
        actual = subprocess.run(
            [*argv, tool, "--version"],
            text=True,
            capture_output=True,
            timeout=40,
            env=dict(os.environ, BLINK_LOG_FILENAME=os.devnull),
        )
        if actual.returncode or not re.search(r"(?<![\d.])" + re.escape(ver) + r"(?![\d.])", actual.stdout):
            return None
    pending = [compiler, linker, loader]
    seen, inputs = set(), {"toolchain": ["blink"], "sysroot": []}
    crt = {}
    if info.get("usesCRT"):
        for name in ("crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"):
            candidates = []
            for item in (root / "crt").rglob(name):
                with item.open("rb") as stream:
                    if ELFFile(stream)["e_machine"] == "EM_X86_64":
                        candidates.append(item)
            (item,) = candidates
            crt[name] = str(item.relative_to(root))
            inputs["toolchain"].append(crt[name])
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        key, base = ("toolchain", root) if path.is_relative_to(root) else ("sysroot", sysroot)
        inputs[key].append(str(path.relative_to(base)))
        for n in needed(path):
            if Path(n).name != n:
                raise ValueError("编译器依赖库名称无效")
            match = next((folder / n for folder in search if (folder / n).is_file()), None)
            if not match:
                raise ValueError("历史编译器缺少运行库 " + n)
            pending.append(match)
    includes = []
    for scope_, base, directory in [
        ("toolchain", root, builtin_headers(root, cc[1])),
        ("sysroot", sysroot, sysroot / "usr/include"),
        ("toolchain", root, root / "crt/usr/include"),
    ]:
        if directory.is_dir():
            includes.append([scope_, str(directory.relative_to(base))])
    cxx_includes = []
    for key, base, headers in [
        ("sysroot", sysroot, sysroot / "usr/include/c++"),
        ("toolchain", root, root / "crt/usr/include/c++"),
    ]:
        versions = sorted(
            {p.resolve() for p in headers.glob("*") if p.is_dir() and p.resolve().is_relative_to(base)}
        )
        if len(versions) == 1:
            cxx_includes = [
                [key, str(d.relative_to(base))]
                for d in [versions[0], *versions[0].glob("x86_64*"), versions[0] / "backward"]
                if d.is_dir()
            ]
            break
    return dict(
        name=f"blink-clang-{cc[1]}",
        kind="blink",
        compiler="clang " + cc[1],
        linker="LLD " + ld[1],
        root=str(root),
        sysroot=str(sysroot),
        cc=str(compiler.relative_to(root)),
        ld=str(linker.relative_to(root)),
        loader=str(loader.relative_to(root)),
        includes=includes,
        cxxIncludes=cxx_includes,
        crt=crt,
        lockedInputs=inputs,
        route="elf-fingerprint",
        linkDriver=False,
    )


def compile_flags(flags, language):
    # cc1 takes a relocation model, PIC level and PIE bit separately.
    # Keep the historical PIC default when the driver mode is unspecified.
    modes = {
        "-fPIC": (2, False), "-fpic": (1, False),
        "-fPIE": (2, True), "-fpie": (1, True),
        "-fno-pic": (0, False), "-fno-PIC": (0, False),
        "-fno-pie": (0, False), "-fno-PIE": (0, False),
    }
    flags = list(flags)
    level, pie = next((modes[f] for f in reversed(flags) if f in modes), (2, False))
    base = [
        "-cc1",
        "-triple",
        "x86_64-unknown-linux-gnu",
        "-target-cpu",
        "x86-64",
        "-mrelocation-model",
        "pic" if level else "static",
        *(["-pic-level", str(level)] if level else []),
        *(["-pic-is-pie"] if pie else []),
        # Match the GNU compatibility macros from the Linux Clang driver. glibc
        # uses them to decide whether to erase __attribute__ in consumer code.
        "-fgnuc-version=4.2.1",
        "-munwind-tables",
        # Clang's Linux driver normally supplies this cc1 option. The
        # compiler, not the source generator, decides which C++ lifetime
        # variants require distinct bodies under the Itanium ABI.
        "-mconstructor-aliases",
    ]
    if language == "c++":
        base.extend(["-std=c++14", "-fcxx-exceptions", "-fexceptions"])
    for flag in flags:
        if flag in ("-fno-omit-frame-pointer", "-fomit-frame-pointer"):
            base.append("-mframe-pointer=" + ("all" if flag.startswith("-fno") else "none"))
        elif flag in ("-fstack-protector-strong", "-fno-stack-protector"):
            base.extend(["-stack-protector", "2" if flag.endswith("strong") else "0"])
        elif flag in modes or flag in ("-fplt", "-fno-semantic-interposition"):
            continue
        elif flag in ("-fno-asynchronous-unwind-tables", "-fno-unwind-tables"):
            base = [f for f in base if f != "-munwind-tables"]
        else:
            base.append(flag)
    return base


def start_objects(layout):
    # LLD places orphan executable sections in input order. With --gc-sections
    # the empty .text of crti.o disappears, leaving its .init ahead of .text.
    if layout.get("textBeforeInit"):
        return ("crtbeginS.o", "crti.o")
    return ("crti.o", "crtbeginS.o")


def shell(profile, *, interpreter=False):
    if profile.get("guestFamily") == "gcc":
        from gnu_guest import shell as guest_shell
        return guest_shell(profile)
    loader = shlex.quote(profile["loader"])
    mode = "-m -j" if interpreter else "-m"

    def include(scope, path):
        var = '"$tools"' if scope == "toolchain" else '"$SO2SRC_SYSROOT"'
        return "-internal-isystem " + var + "/" + shlex.quote(path)

    cflags = " ".join(include(k, p) for k, p in profile.get("includes", ()))
    cpp = " ".join(include(k, p) for k, p in profile.get("cxxIncludes", ()))
    return (
        "tools=${SO2SRC_BLINK_ROOT:?}\n"
        f'loader="$tools"/{loader}\n'
        'guest() { program="$1"; shift; BLINK_LOG_FILENAME="$PWD/compiler-runtime.log" '
        f'"$tools/blink" {mode} "$loader" --library-path "$tools/conda/lib:${{loader%/*}}:$SO2SRC_SYSROOT/usr/lib64" '
        '"$tools/$program" "$@"; }\n'
        # Large guest allocations can stall LLVM StringMap growth on a
        # 16 KiB-page host, including during -E without JIT. Use the same
        # glibc heap policy for all frontend stages, including rebuilds.
        f'guest_cc() {{ lang="$1"; shift; program="$1"; shift 2; if [ "$lang" = c++ ]; then '
        f'MALLOC_MMAP_THRESHOLD_=4096 guest "$program" -cc1 {cpp} {cflags} "$@"; '
        f'else MALLOC_MMAP_THRESHOLD_=4096 guest "$program" -cc1 {cflags} "$@"; fi; }}\n'
    )


def lock_headers(profile, directory, units):
    inputs = {k: set(v) for k, v in profile["lockedInputs"].items()}
    roots = {"sysroot": Path(profile["sysroot"]), "toolchain": Path(profile["root"])}
    for tu in units:
        file = directory / Path(tu["object"]).with_suffix(".d")
        listing = file.read_text().replace(chr(92) + "\n", " ")
        for name in shlex.split(listing.split(":", 1)[1]):
            path = Path(name)
            if not path.is_absolute():
                continue
            for key, base in roots.items():
                if path.is_relative_to(base):
                    inputs[key].add(str(path.relative_to(base)))
                    break
            else:
                raise ValueError("历史编译器读取了未登记的系统头 " + name)
    return {k: sorted(v) for k, v in inputs.items()}
