"""Resolve producer paths against the selected target's include search order."""
from functools import lru_cache
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import subprocess

from forensics import dwarf
import toolchains


# Installed libstdc++ implementation files are not self-contained public headers.
# The mapping applies only to DIEs already attributed to that implementation.
_PUBLIC = {
    "stl_vector.h": "vector", "vector.tcc": "vector", "stl_bvector.h": "vector",
    "basic_string.h": "string", "basic_string.tcc": "string", "basic_string_view.h": "string_view",
    "stringfwd.h": "string", "char_traits.h": "string", "stl_list.h": "list",
    "stl_deque.h": "deque", "stl_map.h": "map", "stl_multimap.h": "map",
    "stl_set.h": "set", "stl_multiset.h": "set", "unordered_map.h": "unordered_map",
    "unordered_set.h": "unordered_set", "stl_algo.h": "algorithm", "stl_algobase.h": "algorithm",
    "stl_pair.h": "utility", "move.h": "utility", "stl_function.h": "functional",
    "std_function.h": "functional", "shared_ptr.h": "memory", "unique_ptr.h": "memory",
    "allocator.h": "memory", "alloc_traits.h": "memory", "new_allocator.h": "memory",
    "std_mutex.h": "mutex", "unique_lock.h": "mutex", "std_thread.h": "thread",
    "stl_iterator.h": "iterator", "stl_iterator_base_types.h": "iterator",
    "ios_base.h": "ios", "ostream.tcc": "ostream", "istream.tcc": "istream",
    "atomic_base.h": "atomic", "chrono.h": "chrono",
}


@lru_cache(maxsize=32)
def _search(command, language):
    # Query only a catalogued compiler. Never open an absolute producer path.
    env = dict(os.environ, LC_ALL="C")
    for variable in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH"):
        env.pop(variable, None)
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


def public_header(declaration, profile):
    """Return only a target-relative, witnessed public include and its identity."""
    witness = declaration.get("targetHeader")
    if not witness or declaration["origin"] not in ("system", "standard-library"):
        return None
    path = PurePosixPath(witness["path"])
    if not path.parts or path.is_absolute() or ".." in path.parts:
        return None
    if declaration["origin"] == "standard-library":
        if path.parts[0] in ("bits", "ext", "backward"):
            name = _PUBLIC.get(path.name)
        elif path.parts[0].startswith("__"):
            name = path.parts[0][2:]
        elif len(path.parts) == 1:
            name = path.name
        else:
            return None
    elif path.parts[0] in ("bits", "ext", "backward") or path.parts[0].startswith("__"):
        return None
    else:
        name = str(path)
    if not name or not name.isascii() or any(c not in "_./+-" and not c.isalnum() for c in name):
        return None
    for _, root in dwarf.header_roots(profile):
        try:
            header = (root / name).resolve()
            if (header.is_relative_to(root) and header.is_file() and header.stat().st_size <= 16 << 20):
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
    return level == 0 and name[0].isalpha() and not name.endswith("::")
