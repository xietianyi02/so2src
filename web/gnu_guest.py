"""Linux GNU C and binutils under the same locked Blink build environment.

The guest driver normally locates the compiler, assembler and crt objects.
Invoke the actual tools directly so all guest executables and runtime
objects can be enumerated and locked before the independent rebuild.
"""

import os
from pathlib import Path
import re
import shlex
import subprocess

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

import target_paths


def _downloaded_root(default):
    configured = os.environ.get("SO2SRC_GNU_ROOT") or os.environ.get("SO2SRC_BLINK_ROOT")
    return Path(configured or default / "tools/gcc-linux").resolve()


def _files(root, pattern):
    return sorted({p.resolve() for p in root.glob(pattern) if p.is_file() and p.resolve().is_relative_to(root)})


def _tools(root, crt):
    paths = {"cc": "usr/libexec/gcc/x86_64*/*/cc1", "as": "usr/bin/as",
             "ld": "usr/bin/ld.bfd", "loader": "host/*/sysroot/lib64/ld-*.so",
             "blink": "blink", "driver": "usr/bin/gcc"}
    if crt:
        for name in ("crtbeginS.o", "crtendS.o"):
            paths[name] = "usr/lib/gcc/x86_64*/*/" + name
        for name in ("crti.o", "crtn.o"):
            paths[name] = "usr/lib64/" + name
    result = {}
    for name, pattern in paths.items():
        matches = _files(root, pattern)
        if len(matches) != 1:
            return
        result[name], = matches
    return result


def _closure(root, tools, search):
    seen, names = set(), {"blink"}
    pending = [v for k, v in tools.items() if k != "blink"]
    while pending:
        path = pending.pop()
        names.add(str(path.relative_to(root)))
        if path.resolve() in seen:
            continue
        seen.add(path.resolve())
        if not path.resolve().is_relative_to(root):
            return
        with path.open("rb") as stream:
            image = ELFFile(stream)
            if image["e_machine"] != "EM_X86_64":
                return
            dyn = image.get_section_by_name(".dynamic")
            if dyn is None:
                continue
            for tag in dyn.iter_tags("DT_NEEDED"):
                name = tag.needed
                if Path(name).name != name:
                    return
                match = next((folder / name for folder in search if (folder / name).is_file()), None)
                if not match:
                    return
                pending.append(match)
    return sorted(names)


def discover(info, facts, default):
    """Never turn inferred compiler family into a claimed producer version."""
    if (info.get("language") != "c" or facts.get("linker") == "lld"
            or facts.get("family") not in (None, "gcc")):
        return
    if not facts.get("family"):
        # A historical GNU candidate needs both an input section witness
        # and compatible code generation. Neither establishes its version.
        if (info["producers"] or info["comments"] or ".jcr" not in facts.get("sections", ())
                or not info.get("compilerHints", {}).get("prefixedReturns")):
            return
    root = _downloaded_root(default)
    tools = _tools(root, info.get("usesCRT"))
    if not tools:
        return
    search = [root / "usr/lib64", root / "usr/lib", tools["loader"].parent]
    try:
        inputs = _closure(root, tools, search)
    except (ELFError, OSError):
        return
    if not inputs:
        return
    def version(tool):
        argv = [tools["blink"], "-m", tools["loader"], "--library-path", ":".join(map(str, search)),
                tools[tool], "--version"]
        run = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=40,
                             env=dict(os.environ, LC_ALL="C", BLINK_LOG_FILENAME=os.devnull))
        return run.stdout.partition("\n")[0] if run.returncode == 0 else ""
    try:
        compiler, linker, assembler = version("driver"), version("ld"), version("as")
    except (OSError, subprocess.SubprocessError):
        return
    revision = re.search(r"(?<![.0-9])([0-9]+[.][0-9]+[.][0-9]+)(?![.0-9])", compiler)
    if (not revision or facts.get("version", revision[1]) != revision[1]
            or not linker.startswith("GNU ld") or not assembler.startswith("GNU assembler")):
        return
    major = int(revision[1].split(".")[0])
    # Do not silently translate a dialect, instruction set or newer code
    # generation option to a materially different one on an old compiler.
    hints = info.get("compilerHints", {})
    if major < 8 and hints.get("endbrEntries") or major < 6 and hints.get("gotCalls"):
        return
    layout = tools["cc"].parent.relative_to(root / "usr/libexec")
    builtins = root / "usr/lib" / layout / "include"
    if not builtins.is_dir():
        return
    relative = {k: str(p.relative_to(root)) for k, p in tools.items()}
    includes = [["toolchain", str(builtins.relative_to(root))]]
    if (builtins.parent / "include-fixed").is_dir():
        includes.append(["toolchain", str((builtins.parent / "include-fixed").relative_to(root))])
    includes.append(["sysroot", "usr/include"])
    if (root / "usr/include").is_dir():
        includes.append(["toolchain", "usr/include"])
    return dict(name="blink-gcc-" + revision[1], kind="blink", guestFamily="gcc", gnuLinker="bfd",
                gccVersion=revision[1], compiler=compiler, linker=linker, assembler=assembler,
                root=str(root), sysroot=str(target_paths.sysroot()), cc=relative["cc"], ld=relative["ld"],
                guestAssembler=relative["as"], loader=relative["loader"],
                libraryDirs=[str(p.relative_to(root)) for p in search], includes=includes, cxxIncludes=[],
                crt={n: p for n, p in relative.items() if n.endswith(".o")},
                lockedInputs=dict(toolchain=inputs, sysroot=[]), linkDriver=False,
                route="gcc-version-candidate" if facts.get("family") else "gnu-codegen-candidate")


def shell(profile):
    search = ":".join('"$tools"/' + shlex.quote(p) for p in profile["libraryDirs"])
    includes = " ".join("-isystem " + ('"$tools"' if key == "toolchain" else '"$SO2SRC_SYSROOT"')
                        + "/" + shlex.quote(name) for key, name in profile["includes"])
    return (
        "tools=${SO2SRC_BLINK_ROOT:?}\n"
        'loader="$tools"/' + shlex.quote(profile["loader"]) + "\n"
        'guest() { program="$1"; shift; BLINK_LOG_FILENAME="$PWD/compiler-runtime.log" '
        '"$tools/blink" -m "$loader" --library-path ' + search + ' "$tools/$program" "$@"; }\n'
        'guest_cc() { MALLOC_MMAP_THRESHOLD_=4096 guest ' + shlex.quote(profile["cc"]) +
        ' -quiet -nostdinc ' + includes + ' -m64 -march=x86-64 -mtune=generic "$@"; }\n'
    )


def flags(options):
    result = list(options)
    if not any(f.startswith("-std=") for f in options):
        result.append("-std=gnu11")
    if not {"-fno-asynchronous-unwind-tables", "-fasynchronous-unwind-tables"} & set(options):
        result.append("-fasynchronous-unwind-tables")
    return result


def commands(profile, options, source, output, project):
    args = flags(options)
    if project:
        args.append("-Iinclude")
    base = Path(output)
    dep, assembly = str(base.with_suffix(".d")), str(base.with_suffix(".s"))
    pre = "guest_cc " + shlex.join([*args, "-E", source, "-o", str(base.with_suffix(".i"))])
    cc = "guest_cc " + shlex.join([*args, "-MD", dep, "-MT", output, source, "-o", assembly])
    assemble = "guest " + shlex.join([profile["guestAssembler"], "--64", assembly, "-o", output])
    return cc + "\n" + assemble, pre
