"""Target-only name and layout preflight. No generated implementation is compiled or executed."""

from hashlib import sha256
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from forensics import target_headers


def _command(profile):
    lang = profile["language"]
    name = "names.cpp" if lang == "c++" else "names.c"
    cmd = target_headers._driver(profile, lang)
    if profile.get("kind") == "oci":
        # Supply only the generated probe, never mount a project or a host path.
        cmd = [*target_headers.container(profile), "sh", "-ec", 'cat >"$1"; shift; exec "$@"', "check", name, *cmd]
    if profile.get("guestFamily") == "gcc":
        cmd = [*cmd, "-fmax-errors=0"]
    elif profile.get("kind") == "blink":
        cmd = [*cmd, "-ferror-limit", "0"]
    else:
        cmd = [*cmd, "-fdiagnostics-color=never"]
    return name, [*cmd, "-fsyntax-only", "-w", name]


def _statement(i, spec, cpp):
    name, size, align = spec
    if not target_headers.safe_qualified(name):
        raise ValueError("unsafe DWARF name")
    alias = f"so2src_header_type_{i}"
    checks = [f"typedef {name} {alias};"]
    keyword = "static_assert" if cpp else "_Static_assert"
    for op, expected in (("sizeof", size), ("__alignof__", align)):
        if not expected:
            checks.append(f'{keyword}({op}({alias}) >= 0, "target-{op}");')
        elif type(expected) is int and expected > 0:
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
                name, args = _command(profile)
                lines = [_statement(i, spec, profile["language"] == "c++") for i, spec in enumerate(keys)]
                data = ("\n".join(prefix + lines) + "\n").encode("ascii")
                (folder / name).write_bytes(data)
                env = target_headers._environment()
                if profile.get("kind") == "blink":
                    env.update(SO2SRC_SYSROOT=profile["sysroot"], SO2SRC_BLINK_ROOT=profile["root"])
                result = subprocess.run(args, cwd=tmp, env=env, text=True, capture_output=True,
                                        input=data.decode() if profile.get("kind") == "oci" else None,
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
