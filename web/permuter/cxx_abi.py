"""Small source-level ABI trials derived from unambiguous Itanium symbols."""
import shutil
import subprocess
from collections import defaultdict

import clang_frontend
import link_gc

from permuter.ast_edits import (
    apply,
    attr_deletion,
    attribute,
    canonical,
    children,
    nodes,
    only,
    span,
    unwrap,
)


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
        function, paren, args = line.partition("(")
        owner, _, ctor = function.rpartition("::")
        if paren and args.endswith(")") and ctor.isidentifier() and owner.split("::")[-1] == ctor:
            groups[owner].append((name, args[:-1].split(", ")))
    for owner, rows in groups.items():
        want = only([r for r in rows if r[0] in missing])
        have = only([r for r in rows if r[0] in extra])
        if not want or not have or len(want[1]) != len(have[1]):
            continue
        mismatch = only([(i, a, b) for i, (a, b) in enumerate(zip(want[1], have[1])) if a != b])
        if not mismatch:
            continue
        pos, left, right = mismatch
        ns, _, simple = owner.rpartition("::")
        old_arg = right.removeprefix(ns + "::") if ns else right
        opaque = old_arg.removesuffix("*").removesuffix(" const")
        if (right.endswith("*") and opaque.isidentifier() and opaque != simple
                and left == owner + "::" + old_arg):
            yield have[0], owner, opaque, pos


def _qualify(raw, roots, prefix, symbol, owner, opaque, pos):
    """Use the exact constructor declaration and its argument's Clang cast range."""
    records = [r for r in nodes(roots) if r.get("kind") == "CXXRecordDecl" and r.get("completeDefinition")
               and r.get("name") == owner.split("::")[-1] and r.get("tagUsed") == "struct"]
    found = only([(r, d) for r in records for d in children(r)
                  if d.get("kind") == "CXXConstructorDecl" and d.get("mangledName") == symbol])
    if not found:
        return {}
    record, decl = found
    params = [p for p in children(decl) if p.get("kind") == "ParmVarDecl"]
    at = span(decl, prefix, raw)
    if not at or pos >= len(params) or any(d.get("name") == opaque for d in children(record)):
        return {}
    param = params[pos]
    pointer = canonical(param).removeprefix("const ").removesuffix(" *")
    if pointer.split("::")[-1] != opaque or not canonical(param).endswith(" *"):
        return {}
    forward = b"struct " + opaque.encode() + b";\n"
    changes = {(at[0], at[0]): forward}
    for n in nodes(roots):
        if (n.get("kind") not in ("CXXTemporaryObjectExpr", "CXXConstructExpr")
                or canonical(n) != owner or pos >= len(children(n))):
            continue
        cast = unwrap(children(n)[pos])
        if cast.get("kind") != "CXXReinterpretCastExpr":
            continue
        typ = canonical(cast)
        if not typ.endswith(" *") or typ.removesuffix(" *").split("::")[-1].removeprefix("const ") != opaque:
            continue
        bounds = span(cast, prefix, raw)
        child = only(children(cast))
        arg = child and span(child, prefix, raw)
        if not bounds or not arg:
            return {}
        qualifier = b"const " if typ.startswith("const ") else b""
        target = qualifier + record["name"].encode() + b"::" + opaque.encode() + b" *"
        changes[bounds] = b"reinterpret_cast<" + target + b">(" + raw[slice(*arg)] + b")"
    return changes


def inline_edits(node, prefix, raw):
    weak = attribute(node, "WeakAttr")
    bounds = span(node, prefix, raw)
    if not bounds or not weak or node.get("inline"):
        return {}
    deletion = attr_deletion(weak, prefix, raw)
    if not deletion:
        return {}
    a, b, text = deletion
    intro = b"inline " if attribute(node, "NoInlineAttr") else b"__attribute__((noinline)) inline "
    return {(a, b): text, (bounds[0], bounds[0]): intro}


def _source(raw, roots, prefix, bindings, aliases, nested):
    edits = {}
    for symbol, owner, opaque, pos in nested:
        edits.update(_qualify(raw, roots, prefix, symbol, owner, opaque, pos))
    for node in nodes(roots):
        name = node.get("mangledName")
        if not name or not (bounds := span(node, prefix, raw)):
            continue
        kind = node["kind"]
        attrs = {c.get("kind") for c in children(node)}
        if (name in bindings and kind in ("CXXMethodDecl", "FunctionDecl") and "CompoundStmt" in attrs
                and not attrs.intersection(("WeakAttr", "AliasAttr", "AlwaysInlineAttr"))
                and node.get("storageClass") != "static" and not node.get("inline")):
            edits[bounds[0], bounds[0]] = b"__attribute__((weak)) "
        if name in aliases and kind == "CXXConstructorDecl":
            edits.update(inline_edits(node, prefix, raw))
    return (apply(raw, [(*k, v) for k, v in edits.items()]) or raw).decode()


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
    if changes or aliases or nested:
        for i, (part, tu) in enumerate(zip(parts, project, strict=True)):
            if tu["language"] != "c++":
                continue
            source = (folder / tu["source"]).read_bytes()
            raw = part.encode()
            if source.endswith(raw):
                out[i] = _source(raw, clang_frontend.tree(folder, tu, profile), len(source) - len(raw),
                                 changes, aliases, nested)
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
