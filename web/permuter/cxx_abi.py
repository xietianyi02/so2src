"""Small, source-level ABI trials derived from unambiguous Itanium symbols."""
from collections import defaultdict
import re
import shutil
import subprocess

import clang_frontend
import link_gc
from permuter import compare_paths

IDENT = r"[A-Za-z_]\w*"
CTOR = re.compile(rf"((?:{IDENT}::)*)({IDENT})::\2\(([^()]*)\)", re.ASCII)
WEAK = re.compile(rb"__attribute__\s*\(\(\s*weak\s*\)\)")
INLINE_CTOR = re.compile(rb"__attribute__\s*\(\(\s*weak\s*,\s*noinline\s*\)\)")


def nodes(roots):
    stack = list(roots)
    while stack:
        n = stack.pop()
        if not n.get("isImplicit"):
            yield n
            stack.extend(n.get("inner", ()))


def nested_arguments(old, new):
    """Match imported constructors differing only by one opaque pointer's scope."""
    missing, extra = (set(a["bindings"]) - set(b["bindings"]) for a, b in ((old, new), (new, old)))
    names = sorted(n for n in missing | extra if link_gc.SPECIAL.fullmatch(n) and "C1E" in n)
    tool = shutil.which("c++filt")
    if not tool or not names or len(names) > 512:
        return
    try:
        lines = subprocess.run([tool, "-n"], text=True, capture_output=True, check=True, timeout=8,
                               input="\n".join(names) + "\n").stdout.splitlines()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return
    if len(lines) != len(names):
        return
    groups = defaultdict(list)
    for name, line in zip(names, lines):
        if match := CTOR.fullmatch(line):
            groups[match[1], match[2]].append((name, match[3].split(", ")))
    for (ns, owner), rows in groups.items():
        want = [r for r in rows if r[0] in missing]
        have = [r for r in rows if r[0] in extra]
        if len(want) != 1 or len(have) != 1 or len(want[0][1]) != len(have[0][1]):
            continue
        diff = [(i, a, b) for i, (a, b) in enumerate(zip(want[0][1], have[0][1])) if a != b]
        if len(diff) != 1:
            continue
        pos, left, right = diff[0]
        m = re.fullmatch(re.escape(ns) + rf"({IDENT})( const)?\*", right, re.ASCII)
        if m and left == ns + owner + "::" + right[len(ns):] and m[1] != owner:
            yield have[0][0], ns + owner, m[1], pos


def _qualify(raw, spans, symbol, owner, opaque, pos):
    """Do not move an existing type. Introduce a nested forward declaration."""
    simple = owner.split("::")[-1]
    decls = [span for span, node in spans if node.get("kind") == "CXXConstructorDecl"
             and node.get("mangledName") == symbol]
    records = [(span, n) for span, n in spans if n.get("kind") == "CXXRecordDecl"
               and n.get("completeDefinition") and n.get("name") == simple]
    if len(decls) != 1 or len(records) != 1:
        return
    (lo, hi), record = records[0]
    if record.get("tagUsed") != "struct" or record.get("bases") or not (lo < decls[0][0] < hi):
        return
    typ = opaque.encode()
    body = raw[lo:hi]
    opening = re.match(rb"struct\s+" + simple.encode() + rb"\s*\{", body)
    if (not opening or len(re.findall(rb"\b" + typ + rb"\b", body)) != 1
            or not re.search(rb"\b" + typ + rb"\s*\*", raw[slice(*decls[0])])
            or not re.search(rb"\bstruct\s+" + typ + rb"\s*;", raw[:lo])):
        return
    at = lo + opening.end()
    edits = {(at, at): b"\n    struct " + typ + b";"}
    for _, node in spans:
        if (node.get("kind") not in ("CXXTemporaryObjectExpr", "CXXConstructExpr")
                or node.get("type", {}).get("desugaredQualType") != owner):
            continue
        args = node.get("inner", ())
        if len(args) <= pos or args[pos].get("kind") != "CXXReinterpretCastExpr":
            continue
        cast = args[pos]
        for (a, b), expr in spans:
            if expr is cast:
                match = re.match(rb"reinterpret_cast\s*<\s*(?:const\s+)?(" + typ + rb")\s*\*\s*>", raw[a:b])
                if match:
                    edits[a + match.start(1), a + match.end(1)] = simple.encode() + b"::" + typ
                break
    return edits


def _source(raw, roots, prefix, bindings, aliases, nested, joins):
    all_nodes = list(nodes(roots))
    spans = [(span, node) for node in all_nodes
             if (span := clang_frontend.extent(node, prefix, len(raw)))]
    edits = {(a, b): t for a, b, t in compare_paths.edits(raw, all_nodes, spans, joins)}
    for symbol, owner, opaque, pos in nested:
        edits.update(_qualify(raw, spans, symbol, owner, opaque, pos) or {})
    for (a, b), node in spans:
        name = node.get("mangledName")
        kind = node.get("kind")
        attrs = {c.get("kind") for c in node.get("inner", ())}
        if (name in bindings and kind in ("CXXMethodDecl", "FunctionDecl") and "CompoundStmt" in attrs
                and not attrs.intersection(("WeakAttr", "AliasAttr", "AlwaysInlineAttr"))
                and node.get("storageClass") != "static" and not node.get("inline")):
            edits[a, a] = b"__attribute__((weak)) "
        if (name in aliases and kind == "CXXConstructorDecl" and "WeakAttr" in attrs and not node.get("inline")
                and (m := INLINE_CTOR.match(raw[a:b]) or WEAK.match(raw[a:b]))):
            edits[a, a + m.end()] = b"__attribute__((noinline)) inline"
    for (lo, hi), text in sorted(edits.items(), reverse=True):
        raw = raw[:lo] + text + raw[hi:]
    return raw.decode()


def trial(original, folder, project, parts, profile, config, old, new):
    if (profile["kind"] not in ("host", "blink") or profile.get("flagsKnown")
            or not any(t["language"] == "c++" for t in project)):
        return
    lhs, rhs = old["functionBindings"], new["functionBindings"]
    weak = {n for n in lhs if lhs[n] == "STB_WEAK"}
    changes = {n for n in weak if rhs.get(n) == "STB_GLOBAL"}
    aliases = set()
    for pair in new["aliases"]:
        if len(pair) == 2:
            full, base = pair
            if (full not in lhs and base in weak and rhs.get(base) == rhs.get(full) == "STB_WEAK"
                    and full.count("C1E") == 1 and full.replace("C1E", "C2E") == base):
                aliases.add(full)
    nested = list(nested_arguments(old, new))
    out = list(parts)
    joins = compare_paths.targets(original, folder / "candidate.so")
    if changes or aliases or nested or joins:
        for i, (part, tu) in enumerate(zip(parts, project, strict=True)):
            if tu["language"] != "c++":
                continue
            source = (folder / tu["source"]).read_bytes()
            raw = part.encode()
            if source.endswith(raw):
                out[i] = _source(raw, clang_frontend.tree(folder, tu, profile), len(source) - len(raw),
                                 changes, aliases, nested, joins)
    settings = config
    # Clang can emit both the deleting and base destructor for a used
    # definition. Let section GC collect unreferenced deleting variants only.
    local = sorted(n for n in rhs.keys() - lhs.keys() if n.endswith("D0Ev") and link_gc.SPECIAL.fullmatch(n)
                   and rhs[n] == "STB_WEAK" and n[:-4] + "D2Ev" in weak)
    if (local and "--gc-sections" in config["ldflags"]
            and not any(f.startswith("--version-script") for f in config["ldflags"])):
        settings = dict(config, layout=dict(config.get("layout", {}), localDestructors=local),
                        ldflags=[*config["ldflags"], "--version-script=local.map"], linkOnly=out == parts)
    if settings != config or out != parts:
        return out, settings
