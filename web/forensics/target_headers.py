"""Resolve producer paths against the selected target's include search order."""
from collections import defaultdict
from functools import lru_cache
from tempfile import TemporaryDirectory
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import subprocess

from forensics import dwarf
import toolchains


@lru_cache(maxsize=32)
def _search(command, language):
    # Query only a catalogued compiler. Never open an absolute producer path.
    env = _environment()
    try:
        run = subprocess.run([*command, "-x", language, "-E", "-v", "-"], input="", env=env,
                             text=True, errors="replace", capture_output=True, timeout=15, check=True)
    except (subprocess.SubprocessError, OSError):
        return ()
    listing = run.stderr.partition("#include <...> search starts here:")[2].partition("End of search list.")[0]
    return tuple(str(p.resolve()) for line in listing.splitlines()
                 if (p := Path(line.strip())).is_absolute() and p.is_dir() and p != Path(p.anchor))


def with_roots(profile, plan):
    kind = profile["kind"]
    if kind == "host":
        command = [toolchains.host_clang(), "--target=x86_64-unknown-linux-gnu", "-nostdlibinc"]
    elif kind in ("native", "sysroot"):
        command = [profile["cc"]]
        if kind == "sysroot":
            command.append("--sysroot=" + profile["sysroot"])
    else:
        # Blink has explicit search roots. OCI headers exist only inside its
        # image and require a successful target compilation for attribution.
        return profile
    command.extend(f for f in profile.get("cflags", ()) if f in ("-nostdinc", "-nostdinc++", "-nostdlibinc")
                   or f.startswith("-stdlib="))
    roots = list(dict.fromkeys(p for lang in sorted({u["language"] for u in plan}, reverse=True)
                               for p in _search(tuple(command), lang)))
    return dict(profile, targetIncludeRoots=roots)


def _environment():
    env = dict(os.environ, LC_ALL="C")
    for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH"):
        env.pop(key, None)
    return env


def _valid_header(name):
    path = PurePosixPath(name)
    return (name and name.isascii() and not path.is_absolute() and ".." not in path.parts
            and str(path) == name and all(c in "_./+-" or c.isalnum() for c in name))


@lru_cache(maxsize=16)
def _parents(roots, standard, public):
    """Reverse index of the target header tree from preprocessing directives.

    -dI preserves direct inclusions even if the destination's guard has
    already fired. Only use this graph to propose public names. The target
    compiler separately checks accessibility and sizes in the selected set.
    """
    args = [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-x", "c++",
            "-E", "-dI", "-nostdinc", "-Wno-everything", standard]
    for root in roots:
        args.extend(["-isystem", str(root)])
    src = "".join(f"#include <{name}>\n" for name in public)
    with TemporaryDirectory() as tmp:
        try:
            proc = subprocess.run([*args, "-"], cwd=tmp, env=_environment(), input=src,
                                  text=True, errors="replace", capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            return {}
    parents = defaultdict(set)
    by_depth = sorted(roots, key=lambda p: len(p.parts), reverse=True)
    current = None
    for line in proc.stdout.splitlines():
        if line.startswith("# "):
            path = line.partition('"')[2].partition('"')[0]
            current = next((path[len(str(r)) + 1:] for r in by_depth if path.startswith(str(r) + "/")), None)
        elif current and line.startswith("#include "):
            item = line.removeprefix("#include ").strip()
            if item.startswith("<"):
                child = item[1:].partition(">")[0]
            elif item.startswith('"'):
                name = item[1:].partition('"')[0]
                child = str(PurePosixPath(current).parent / name)
            else:
                continue
            if _valid_header(child):
                parents[child].add(current)
    return dict(parents)


@lru_cache(maxsize=16)
def _installed(roots):
    names = set()
    for root in roots:
        try:
            names.update(f.name for f in root.iterdir() if not f.name.startswith("_") and f.name.isidentifier()
                         and f.name.isascii() and f.is_file() and f.resolve().is_relative_to(root))
        except (OSError, RuntimeError):
            continue
    return frozenset(names)


def _public_path(path, profile, roots):
    if len(path.parts) == 1 and not path.name.startswith("_"):
        return path.name
    names = _installed(roots)
    if not names or len(names) > 512:
        return None
    standard = next((f for f in profile.get("cflags", ()) if f.startswith("-std=")), "-std=c++14")
    parents = _parents(roots, standard, tuple(sorted(names)))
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
            return min(candidates, key=lambda n: (n not in path.stem.split("_"), n))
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
    if declaration["origin"] == "standard-library":
        name = _public_path(path, profile, roots)
    elif path.parts[0] in ("bits", "ext", "backward") or path.parts[0].startswith("_"):
        return None
    else:
        name = str(path)
    if not name or not _valid_header(name):
        return None
    for root in roots:
        try:
            header = (root / name).resolve()
            if header.is_relative_to(root) and header.is_file() and header.stat().st_size <= 16 << 20:
                return dict(include=name, sha256=sha256(header.read_bytes()).hexdigest(),
                            declarationHeader=witness, file=declaration["file"])
        except (OSError, RuntimeError):
            continue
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
