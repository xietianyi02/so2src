"""Clang indexes complete, materialized translation units, never isolated C++ methods."""

from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from importlib import metadata
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from threading import Lock

import blink_toolchain
import toolchains


class SweepFailures:
    """Share only definite name/syntax failures inside one immutable flag sweep."""

    _codegen = re.compile(r"-O[0-3s]|-f(?:no-)?(?:omit-frame-pointer|plt|semantic-interposition)"
                          r"|-fcf-protection=(?:none|full)|-f(?:no-stack-protector|stack-protector-strong)")
    _diagnostic = re.compile(r"^.+:\d+:\d+: error: (?:use of undeclared identifier |unknown type name |redefinition of "
                             r"|no (?:type|member|template) named '.+?' in (?:namespace )?'"
                             r"|expected [‘']|out-of-line definition of .+ does not match any declaration )", re.M)

    def __init__(self):
        self.lock = Lock()
        self.failures = {}
        self.policies = set()

    def check(self, directory, tu, profile, key):
        # A sweep can issue many identical frontend requests concurrently.
        with self.lock:
            if key not in self.policies:
                roots = tree(directory, tu, profile)
                check_policy(roots)
                self.policies.add(key)

    def key(self, directory, units, flags):
        # Keep language, CPU, ABI and unknown flags. Even optimization flags
        # change built-in macros, so compare the actual -E output of every TU.
        sources = tuple((tu["source"], sha256((directory / Path(tu["object"]).with_suffix(".i")).read_bytes()).digest())
                        for tu in units)
        return sources, tuple(f for f in flags if not self._codegen.fullmatch(f))

    def lookup(self, key):
        with self.lock:
            return self.failures.get(key)

    def remember(self, key, log):
        if log["code"] == 1 and self._diagnostic.search(log["stderr"]):
            with self.lock:
                self.failures.setdefault(key, dict(log, reusedFrontendError=True))


def system_record_guard(log, profile, project):
    """Clang identified a generated record also defined by a target C++ header.

    Only one TU is eligible because the returned -D applies to the entire build.
    Use both diagnostic locations and authenticate the generated guard by name.
    """
    if (len(project) != 1 or project[0]["language"] != "c++" or profile["kind"] != "blink"
            or profile.get("flagsKnown") or log["code"] != 1):
        return None
    tu = project[0]
    error = re.search(r"^(/[^\n]+):\d+:\d+: error: redefinition of '([a-zA-Z_]\w*)'$", log["stderr"], re.M)
    if not error:
        return None
    header = Path(error[1]).resolve()
    if not any(header.is_relative_to((Path(profile["root" if key == "toolchain" else "sysroot"]) / name).resolve())
               for key, name in profile.get("cxxIncludes", ())):
        return None
    note = re.search(r"^" + re.escape(tu["header"]) + r":(\d+):\d+: note: previous definition is here$",
                     log["stderr"][error.end():].split("error:", 1)[0], re.M)
    if not note:
        return None
    import source_batches
    root = source_batches.parse(tu["headerText"], "c++")
    names = []
    expected = int(note[1]) - 1
    for record in source_batches.guarded_records(root):
        node, scope, macro = record
        if node.start_point[0] != expected or scope[-1] != error[2] or scope[0] != "std":
            continue
        if node.type not in ("struct_specifier", "union_specifier"):
            continue
        attrs = [n for n in node.named_children if n.type == "attribute_specifier"]
        tokens = tuple(source_batches.tokens(attrs[0])) if len(attrs) == 1 else ()
        if (len(tokens) == 11 and tokens[0:7] == (b"__attribute__", b"(", b"(", b"packed", b",", b"aligned", b"(")
                and tokens[7].isdigit() and tokens[8:] == (b")", b")", b")")):
            guard = "SO2SRC_TYPE_" + sha256("::".join(scope).encode()).hexdigest()[:24]
            if guard == macro:
                names.append("-D" + guard)
    return names[0] if len(names) == 1 else None


@lru_cache
def _analysis_frontend(compiler, override):
    """Use an intrinsic header tree understood by both host Clang consumers."""
    if override:
        return shutil.which(override) or override
    try:
        major = int(metadata.version("libclang").partition(".")[0])
    except (metadata.PackageNotFoundError, ValueError):
        return compiler
    choices = [compiler, shutil.which(f"clang-{major}")]
    brew = shutil.which("brew")
    if brew:
        root = Path(brew).parent.parent
        choices.append(str(root / "opt" / f"llvm@{major}" / "bin/clang"))
    for candidate in choices:
        if not candidate or not Path(candidate).is_file():
            continue
        try:
            resource = subprocess.check_output(
                [candidate, "-print-resource-dir"], text=True, timeout=10, stderr=subprocess.DEVNULL).strip()
        except (OSError, subprocess.SubprocessError):
            continue
        if Path(resource).name.partition(".")[0] == str(major) and (Path(resource) / "include").is_dir():
            return candidate
    return compiler


def arguments(folder, tu, profile):
    """Share the actual include roots, language and ABI flags between Clang frontends."""
    lang = tu.get("language", "c++")
    frontend = toolchains.host_clang()
    if profile.get("kind") in ("blink", "host"):
        frontend = _analysis_frontend(frontend, os.environ.get("SO2SRC_AST_CLANG"))
    args = [frontend, "--target=x86_64-linux-gnu", "-x", lang, "-Iinclude"]
    if profile.get("kind") == "host":
        args.append("-nostdlibinc")
    if lang == "c++" and profile.get("kind") == "blink":
        args += ["-std=c++14"]
    includes = [Path(profile["root" if scope == "toolchain" else "sysroot"]) / name
                for scope, name in [*profile.get("cxxIncludes", ()), *profile.get("includes", ())]]
    if profile.get("kind") != "oci":
        includes.extend(Path(root) for root in profile.get("targetIncludeRoots", ()))
    if profile.get("kind") == "blink" and profile.get("root"):
        version = profile.get("compiler", "").removeprefix("clang ")
        guest = blink_toolchain.builtin_headers(Path(profile["root"]), version)
        if profile.get("guestFamily") == "gcc":
            guest = Path(profile["root"]) / profile["includes"][0][1]
        if version and guest in includes:
            # The host AST parser needs its own compiler intrinsics. Keep all other
            # ordered roots, including the target libc and C++ library. Do not fall
            # back to any implicit host system directories.
            native = subprocess.check_output([args[0], "-print-resource-dir"], text=True, timeout=10).strip()
            resource = Path(native) / "include"
            if not resource.is_absolute() or not resource.is_dir():
                raise ValueError("Clang resource headers unavailable")
            args.append("-nostdinc")
            includes = [resource if root == guest else root for root in includes]
    for root in dict.fromkeys(includes):
        args += ["-isystem", str(root)]
    if profile.get("kind") == "sysroot":
        args += ["--sysroot=" + profile["sysroot"]]
    flags = list(profile.get("selectedFlags", profile.get("cflags", ())))
    if not profile.get("flagsKnown"):
        flags.extend(tu.get("flags", ()))
    flags.extend(profile.get("layout", {}).get("unitFlags", {}).get(tu.get("object"), ()))
    args += [f for f in flags if f.startswith(("-std=", "-D", "-U", "-I", "-mavx", "-msse"))
             or f in ("-fno-exceptions", "-fno-rtti", "-fshort-enums", "-fshort-wchar", "-fPIC", "-fpic", "-fno-PIC", "-fno-pic")]
    pool = profile.get("layout", {}).get("pool")
    header = folder / "layout-pool.h"
    if pool and header.is_file() and not header.is_symlink() and header.read_text() == pool:
        args.extend(["-include", header.name])
    return args


def tree(folder, tu, profile, *, suffix=None, failure=None):
    try:
        args = arguments(folder, tu, profile)
        path = tu["source"]
        data = None
        if suffix is not None:
            # Probe types in the complete TU using only a temporary stdin
            # addition. Preserve the source-relative header search path.
            args.extend(["-iquote", str(Path(path).parent)])
            data = (folder / path).read_bytes() + b"\n" + suffix.encode("ascii")
            path = "-"
        check = subprocess.run(
            [*args, "-fsyntax-only", "-Xclang", "-ast-dump=json", path],
            cwd=folder, input=data, capture_output=True, timeout=45,
        )
        # The native/OCI toolchain may have a different language dialect or
        # include set. Its build remains authoritative in that case.
        if not check.returncode:
            return [json.loads(check.stdout)]
        if failure is not None:
            failure.update(code=check.returncode, stderr=check.stderr[:16000].decode(errors="replace"))
        return []
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        if failure is not None:
            failure.update(code=None, stderr="Clang AST unavailable: " + type(exc).__name__)
        return []


def declaration_files(roots, kinds):
    """Expand Clang JSON's elided filenames in *serialization* order.

    includedFrom is the includer, never the location of the spelling. Do
    not infer ownership from an offset that happens to fit several files.
    """
    current = None
    stack = list(reversed(roots))
    while stack:
        node = stack.pop()
        locations = [node.get("loc", {}), *node.get("range", {}).values()]
        files = set()
        for loc in locations:
            for site in [loc.get("spellingLoc", loc), loc.get("expansionLoc", {})]:
                current = site.get("file", current)
                if "offset" in site:
                    files.add(current)
        if (node.get("kind") in kinds and len(files) == 1 and current
                and all("offset" in loc for loc in locations)):
            yield node, current
        stack.extend(reversed(node.get("inner", ())))


def extent(node, prefix, length):
    bounds = node.get("range", {})
    lo, hi = bounds.get("begin", {}), bounds.get("end", {})
    if any("offset" not in pos or "includedFrom" in pos for pos in (lo, hi)):
        return None
    start = lo["offset"] - prefix
    stop = hi["offset"] + hi.get("tokLen", 0) - prefix
    if 0 <= start < stop <= length:
        return start, stop
    return None


def virtual_destructors(roots):
    """Join out-of-line redeclarations to the virtual method in this Clang AST."""
    names = set()
    stack = list(roots)
    while stack:
        node = stack.pop()
        children = node.get("inner", ())
        if node.get("kind") == "CXXDestructorDecl" and node.get("mangledName"):
            if node.get("virtual") or any(c.get("kind") in ("OverrideAttr", "FinalAttr") for c in children):
                names.add(node["mangledName"])
        stack.extend(children)
    return names


@dataclass(frozen=True)
class Definition:
    mangled: str
    start: int
    end: int
    pinned: bool
    declaration: dict

    @property
    def symbols(self):
        from forensics.dwarf import lifetime_symbols
        role = {"CXXConstructorDecl": "constructor", "CXXDestructorDecl": "destructor"}
        return lifetime_symbols(self.mangled, role.get(self.declaration["kind"]), declaration=True,
                                virtual=self.declaration.get("virtual", False))


def definition_nodes(roots, prefix, raw):
    """One declaration identity per physical body, including instantiated templates."""
    types = {"FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl", "CXXConversionDecl"}
    bodies = defaultdict(set)
    declarations = {}
    ranges = {}
    pinned = set()
    virtual = virtual_destructors(roots)
    stack = [(node, None, False) for node in roots]
    while stack:
        node, template, nested = stack.pop()
        kind = node.get("kind")
        if node.get("isImplicit"):
            continue
        children = node.get("inner", ())
        if kind in types:
            name = node.get("mangledName")
            for child in children:
                if child.get("kind") not in ("CompoundStmt", "CXXTryStmt"):
                    continue
                span = extent(child, prefix, len(raw))
                decl = extent(template or node, prefix, len(raw))
                if not span or not decl or raw[span[1]-1:span[1]] != b"}":
                    continue
                if name:
                    bodies[span].add(name)
                    declarations[span] = dict(node, virtual=True) if name in virtual else node
                ranges[span] = (min(decl[0], ranges.get(span, decl)[0]), span[1])
                if nested or template:
                    pinned.add(span)
            continue
        if kind == "FunctionTemplateDecl":
            template = node
        stack.extend((child, template, nested or kind != "TranslationUnitDecl") for child in children)
    return [Definition(next(iter(names)), *ranges[span], span in pinned, declarations[span])
            for span, names in bodies.items() if len(names) == 1]


def definitions(roots, prefix, raw):
    """Unique name per body. Shared template definitions cannot be edited per instance."""
    return [(d.mangled, d.start, d.end, d.pinned) for d in definition_nodes(roots, prefix, raw)]


def locate_definition(roots, raw, bounds, symbols):
    """Intersect the authenticated file range with one AST definition in this TU."""
    start, end = bounds
    matches = [d for d in definition_nodes(roots, 0, raw)
               if start <= d.start < d.end <= end and d.symbols.intersection(symbols)]
    if len(matches) == 1:
        return matches[0]


def check_policy(roots):
    """Extra check on compiler-recognized attributes in user declarations."""
    stack = [(r, None) for r in roots]
    while stack:
        node, parent = stack.pop()
        loc = node.get("range", {}).get("begin", {})
        loc = loc.get("expansionLoc", loc)
        if "includedFrom" in loc:
            continue
        kind = node.get("kind")
        if kind in {"GCCAsmStmt", "MSAsmStmt", "FileScopeAsmDecl", "AsmLabelAttr", "NakedAttr"}:
            raise ValueError("Clang 检测到受限汇编或 naked 属性")
        if kind == "SectionAttr" and parent != "VarDecl":
            raise ValueError("Clang 检测到非数据节放置")
        stack.extend((child, kind) for child in node.get("inner", ()))
