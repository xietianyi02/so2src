"""Resolve producer paths against the selected target's include search order."""
from collections import defaultdict
from functools import lru_cache
from tempfile import TemporaryDirectory
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess

import blink_toolchain
from forensics import dwarf
import toolchains


def flags(profile):
    """Keep the preprocessor, dialect and ABI switches on all three probes."""
    return tuple(f for f in profile.get("selectedFlags", profile.get("cflags", ()))
                 if f.startswith(("-std=", "-stdlib=", "-D", "-U", "-O", "-march=", "-msse", "-mavx"))
                 or f in ("-nostdinc", "-nostdinc++", "-nostdlibinc", "-fno-exceptions", "-fno-rtti",
                          "-fshort-enums", "-fshort-wchar", "-fPIC", "-fpic", "-pthread", "-ffreestanding"))


def _environment():
    env = dict(os.environ, LC_ALL="C")
    for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH"):
        env.pop(key, None)
    return env


def _valid_header(name):
    path = PurePosixPath(name)
    return (name and name.isascii() and not path.is_absolute() and ".." not in path.parts
            and str(path) == name and all(c in "_./+-" or c.isalnum() for c in name))


def _driver(profile, language):
    """Return a reusable command prefix, including the actual guest driver."""
    kind = profile.get("kind", "host")
    options = flags(profile)
    if kind == "blink":
        shell = blink_toolchain.shell(profile)
        if profile.get("guestFamily") == "gcc":
            from gnu_guest import flags as gnu_flags
            return ("/bin/sh", "-ec", shell + 'guest_cc "$@"', "probe", *gnu_flags(options))
        return ("/bin/sh", "-ec", shell + 'guest_cc "$@"', "probe", language, profile["cc"],
                *blink_toolchain.compile_flags(options, language), "-x", language)
    if kind in ("native", "sysroot", "oci"):
        cmd = [profile["cc"]]
        if kind == "sysroot":
            cmd.append("--sysroot=" + profile["sysroot"])
    elif kind == "host":
        cmd = [toolchains.host_clang(), "--target=x86_64-unknown-linux-gnu", "-nostdlibinc"]
        for path in profile.get("targetIncludeRoots", ()):
            cmd.extend(["-isystem", str(Path(path).resolve())])
    else:
        raise ValueError("target header driver unavailable")
    return (*cmd, *options, "-x", language)


def _guest_environment(profile):
    if profile.get("kind") == "blink":
        return (("SO2SRC_BLINK_ROOT", profile["root"]), ("SO2SRC_SYSROOT", profile["sysroot"]))
    return ()


def _run(command, env, source):
    with TemporaryDirectory() as tmp:
        try:
            return subprocess.run(command, cwd=tmp, env=dict(_environment(), **dict(env)), input=source,
                                  text=True, errors="replace", capture_output=True, timeout=90)
        except (subprocess.SubprocessError, OSError):
            return None


@lru_cache(maxsize=32)
def _search(command, env):
    run = _run([*command, "-E", "-v", "-"], env, "")
    if not run or run.returncode:
        return ()
    listing = run.stderr.partition("#include <...> search starts here:")[2].partition("End of search list.")[0]
    return tuple(str(p.resolve()) for line in listing.splitlines()
                 if (p := Path(line.strip())).is_absolute() and p.is_dir() and p != Path(p.anchor))


def _edges(roots, lines):
    """-dI preserves direct edges even where an include guard has fired."""
    parents = defaultdict(set)
    by_depth = sorted(roots, key=lambda p: len(p.parts), reverse=True)
    current = None
    for line in lines:
        if line.startswith("# "):
            path = os.path.normpath(line.partition('"')[2].partition('"')[0])
            current = next((path[len(str(r)) + 1:] for r in by_depth if path.startswith(str(r) + "/")), None)
        elif current and line.startswith("#include "):
            item = line.removeprefix("#include ").strip()
            if item.startswith("<"):
                child = item[1:].partition(">")[0]
            elif item.startswith('"'):
                name = item[1:].partition('"')[0]
                child = os.path.normpath(str(PurePosixPath(current).parent / name))
            else:
                continue
            if _valid_header(child):
                parents[child].add(current)
    return dict(parents)


@lru_cache(maxsize=16)
def _parents(roots, command, env, public):
    src = "".join(f"#include <{name}>\n" for name in public)
    proc = _run([*command, "-E", "-dI", "-"], env, src)
    # An installed but unavailable header may diagnose in a given dialect.
    # Even complete output is just a hint. Verify every candidate separately.
    return _edges(roots, proc.stdout.splitlines()) if proc else {}


def container(profile):
    ident = profile.get("imageId", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", ident):
        raise ValueError("unlocked target header image")
    args = [shutil.which("docker") or "docker", "run", "--rm", "-i", "--network=none", "--pull=never",
            "--read-only", "--tmpfs", "/tmp", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "-e", "LC_ALL=C", "-w", "/tmp"]
    if profile.get("platform"):
        args += ["--platform", profile["platform"]]
    return (*args, ident)


# One container for search order, file witnesses and direct edges. No host
# mounts or producer-provided paths. The shell receives the driver as argv.
_OCI_INDEX = r"""
unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH
"$@" -E -v - </dev/null >/dev/null 2>search
sed -n '/^#include <\.\.\.> search starts here:/,/^End of search list\./p' search |
    sed -n 's/^ *\(\/.*\)$/\1/p' |
    while IFS= read -r dir; do
        [ -d "$dir" ] && [ "$dir" != / ] || continue
        printf 'R %s\n' "$dir"
        find "$dir" -type f -size -16777217c -exec sha256sum {} +
        for file in "$dir"/*; do
            [ -f "$file" ] && [ ! -L "$file" ] || continue
            printf '%s\n' "${file##*/}" >>names
        done
    done
test -s names || exit 0
case "$0" in
    c++) pattern='^[a-zA-Z][a-zA-Z_0-9]*$' ;;
    *) pattern='^[a-zA-Z][a-zA-Z_0-9]*\.h$' ;;
esac
grep -E "$pattern" names | sort -u | head -512 | sed 's/.*/#include <&>/' >all
echo EDGES
"$@" -E -dI - <all 2>/dev/null | grep '^#' || :
"""


@lru_cache(maxsize=16)
def _oci_index(runtime, command, language):
    proc = _run([*runtime, "sh", "-ec", _OCI_INDEX, language, *command], (), "")
    if not proc or proc.returncode:
        return (), {}, {}
    listing = iter(proc.stdout.splitlines())
    roots, digests = [], {}
    for line in listing:
        if line == "EDGES":
            break
        if line.startswith("R /"):
            roots.append(PurePosixPath(os.path.normpath(line[2:])))
        elif re.fullmatch(r"[0-9a-f]{64}  /.+", line):
            digests[os.path.normpath(line[66:])] = line[:64]
    return tuple(roots), digests, _edges(roots, listing)


def image_index(profile, lang):
    return _oci_index(container(profile), _driver(profile, lang), lang)


def with_roots(profile, plan):
    languages = sorted({u["language"] for u in plan} or {profile.get("language", "c")}, reverse=True)
    if profile["kind"] == "oci":
        found = (str(r) for lang in languages for r in image_index(profile, lang)[0])
    else:
        found = (p for lang in languages for p in _search(_driver(profile, lang), _guest_environment(profile)))
    return dict(profile, targetIncludeRoots=list(dict.fromkeys(found)), targetHeaderLanguages=languages)


def _public(name, lang):
    value = name.removesuffix(".h") if lang == "c" else name
    return (not name.startswith("_") and value.isascii() and value.isidentifier()
            and (lang != "c" or name.endswith(".h")))


@lru_cache(maxsize=16)
def _installed(roots, lang):
    names = set()
    for root in roots:
        try:
            names.update(f.name for f in root.iterdir() if _public(f.name, lang)
                         and f.is_file() and f.resolve().is_relative_to(root))
        except (OSError, RuntimeError):
            continue
    return frozenset(names)


def _public_path(path, profile, roots):
    if len(path.parts) == 1 and not path.name.startswith("_"):
        return path.name
    lang = profile.get("language", "c++")
    if profile.get("kind") == "oci":
        paths, files, parents = image_index(profile, lang)
        names = {p.name for f in files if (p := PurePosixPath(f)).parent in paths and _public(p.name, lang)}
    else:
        names = _installed(roots, lang)
        if not names or len(names) > 512:
            return None
        parents = _parents(roots, _driver(profile, lang), _guest_environment(profile), tuple(sorted(names)))
    frontier, seen = {str(path)}, set()
    # A multiarch subdirectory may itself be an include root. Retain the
    # include spelling only when both paths resolve to the very same file.
    for root in roots:
        for nested in roots:
            if nested != root and nested.is_relative_to(root) and (root / path).is_relative_to(nested):
                frontier.add(str((root / path).relative_to(nested)))
    while frontier:
        candidates = frontier & names
        if candidates:
            # Multiple public headers can include a common implementation
            # header. Prefer a matching path component at equal distance.
            tokens = path.stem.replace("-", "_").split("_")
            return min(candidates, key=lambda n: (PurePosixPath(n).stem not in tokens, n))
        seen.update(frontier)
        frontier = {p for child in frontier for p in parents.get(child, ())} - seen


def public_header(declaration, profile):
    """Return only a target-relative, witnessed public include and its identity."""
    witness = declaration.get("targetHeader")
    if (not witness or declaration["origin"] not in ("system", "standard-library")
            or not _valid_header(witness["path"])):
        return None
    path = PurePosixPath(witness["path"])
    roots = tuple(dict.fromkeys(r for _, r in dwarf.header_roots(profile)))
    if declaration["origin"] == "standard-library" or path.parts[0] == "bits":
        name = _public_path(path, profile, roots)
    elif path.parts[0] in ("ext", "backward") or path.parts[0].startswith("_"):
        return None
    else:
        name = str(path)
    if not name or not _valid_header(name):
        return None
    for root in roots:
        if digest := dwarf.header_digest(profile, root, name):
            return dict(include=name, sha256=digest, declarationHeader=witness, file=declaration["file"])


def candidate_header(profile, qualified):
    """Find a candidate for a standard type without a declaration file.

    Some reduced-debug CUs contain only a qualified declaration. Token
    presence narrows the installed public header set. It does not establish
    the type. The ordinary target compiler name and ABI probe is mandatory.
    """
    path = qualified.split("::")
    if (profile.get("language") != "c++" or profile.get("kind") == "oci"
            or len(path) != 2 or path[0] != "std" or not path[1].isascii() or not path[1].isidentifier()
            or path[1].startswith("_")):
        return
    roots = tuple(dict.fromkeys(root for _, root in dwarf.header_roots(profile)))
    names = _installed(roots, "c++")
    if len(names) > 512:
        return
    needle = path[1].encode("ascii")
    matches = []
    for name in sorted(names):
        for kind, root in dwarf.header_roots(profile):
            try:
                header = (root / name).resolve()
                if not header.is_relative_to(root) or not header.is_file() or header.stat().st_size > 4 << 20:
                    continue
                data = header.read_bytes()
            except (OSError, RuntimeError):
                continue
            if needle in data and (digest := dwarf.header_digest(profile, root, name)):
                matches.append(dict(include=name, sha256=digest, file=None, lookup="target-name-candidate",
                                    declarationHeader=dict(path=name, root=kind, sha256=digest)))
            break
        if len(matches) > 1:
            return
    if matches:
        return matches[0]
    return None


def safe_qualified(name):
    """Restricted DWARF identifier/template-id grammar, never a free-form source expression."""
    if not name or not name.isascii() or len(name) > 1024 or "<anonymous>" in name:
        return False
    level = 0
    for ch in name:
        if ch == "<":
            level += 1
        elif ch == ">":
            level -= 1
        elif ch not in "_: ,*&" and not ch.isalnum():
            return False
        if not 0 <= level <= 20:
            return False
    return level == 0 and (name[0].isalpha() or name.startswith("_")) and not name.endswith("::")
