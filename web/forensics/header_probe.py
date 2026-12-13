"""Target-only name and layout preflight. No generated implementation is compiled or executed."""

from hashlib import sha256
from pathlib import Path
import shlex
import subprocess
from tempfile import TemporaryDirectory

import blink_toolchain
import clang_frontend
from forensics import target_headers


def _command(profile, folder):
    language = profile["language"]
    kind = profile.get("kind", "host")
    flags = [f for f in profile.get("cflags", ()) if f.startswith(("-std=", "-D", "-U"))
             or f in ("-fno-rtti", "-fno-exceptions", "-fshort-enums", "-fshort-wchar")]
    filename = "names.cpp" if language == "c++" else "names.c"
    action = ["-fsyntax-only", "-w", "-x", language, filename]
    if kind == "blink":
        args = ["guest_cc", language, profile["cc"], *blink_toolchain.compile_flags(flags, language),
                "-ferror-limit", "0", *action]
        return filename, ["/bin/sh", "-ec", blink_toolchain.shell(profile) + shlex.join(args)]
    if kind in ("native", "sysroot"):
        args = [profile["cc"], *flags, "-fdiagnostics-color=never"]
        if kind == "sysroot":
            args.append("--sysroot=" + profile["sysroot"])
        return filename, [*args, *action]
    if kind == "host":
        args = clang_frontend.arguments(folder, dict(language=language), profile)
        return filename, [*args, "-ferror-limit=0", "-fno-color-diagnostics", *action]
    raise ValueError("target syntax probe unavailable")


def _statement(i, spec, cpp):
    name, size, align = spec
    if not target_headers.safe_qualified(name):
        raise ValueError("unsafe DWARF name")
    alias = f"so2src_header_type_{i}"
    checks = [f"typedef {name} {alias};"]
    keyword = "static_assert" if cpp else "_Static_assert"
    for op, expected in (("sizeof", size), ("__alignof__", align)):
        if type(expected) is int and expected > 0:
            checks.append(f'{keyword}({op}({alias}) == {expected}, "target-{op}");')
    return " ".join(checks)


def check(profile, includes, types, forwards=()):
    """Isolate per-type errors, then require a clean rerun of the survivors.

    A diagnostic from within a header cannot exonerate any name on the same
    command. Only errors attributed to our own single-line probes can be split.
    """
    records, rejected = [], {}
    if not types:
        return records, rejected
    if not all(target_headers._valid_header(h) for h in includes):
        raise ValueError("unsafe target header")
    prefix = [f"#include <{h}>" for h in sorted(includes)] + sorted(forwards)
    keys = list(dict.fromkeys(types))
    if len(keys) > 2048:
        rejected.update((key, "header-probe-budget") for key in keys[2048:])
        keys = keys[:2048]
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for _ in range(3):
            if not keys:
                break
            try:
                name, args = _command(profile, folder)
                lines = [_statement(i, spec, profile["language"] == "c++") for i, spec in enumerate(keys)]
                data = ("\n".join(prefix + lines) + "\n").encode("ascii")
                (folder / name).write_bytes(data)
                env = target_headers._environment()
                if profile.get("kind") == "blink":
                    env.update(SO2SRC_SYSROOT=profile["sysroot"], SO2SRC_BLINK_ROOT=profile["root"])
                result = subprocess.run(args, cwd=tmp, env=env, text=True, capture_output=True,
                                        errors="replace", timeout=90)
            except (subprocess.SubprocessError, OSError, KeyError, ValueError) as exc:
                records.append(dict(ok=False, types=len(keys), error=type(exc).__name__))
                break
            records.append(dict(ok=result.returncode == 0, types=len(keys), sha256=sha256(data).hexdigest()))
            if result.returncode == 0:
                return records, rejected
            failures = {}
            for line in result.stderr.splitlines():
                if not line.startswith(name + ":") or ": error:" not in line:
                    continue
                number = line.split(":", 2)[1]
                if number.isdigit() and len(prefix) < int(number) <= len(prefix) + len(keys):
                    reason = line.partition(": error:")[2].strip()[:300]
                    failures.setdefault(keys[int(number) - len(prefix) - 1], reason)
            if not failures:
                break
            rejected.update(failures)
            keys = [key for key in keys if key not in failures]
    rejected.update((key, "target-header-probe-failed") for key in keys)
    return records, rejected
