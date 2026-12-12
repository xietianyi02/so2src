"""Clang JSON source coordinates for speculative edits. Never edit expansion locations."""

from pathlib import Path
from tempfile import TemporaryDirectory

import clang_frontend
import toolchains


def nodes(roots):
    stack = list(roots)
    while stack:
        n = stack.pop()
        if not n.get("isImplicit"):
            yield n
            stack.extend(n.get("inner", ()))


def children(n):
    return n.get("inner", ())


def only(items):
    return next(iter(items)) if len(items) == 1 else None


def unwrap(n, kinds=("ImplicitCastExpr", "ParenExpr")):
    while n.get("kind") in kinds and (inner := only(children(n))):
        n = inner
    return n


def canonical(n):
    typ = n.get("type", {})
    return typ.get("desugaredQualType", typ.get("qualType", ""))


def scalar(n):
    return canonical(n).removeprefix("const ")


def span(n, prefix, raw):
    bounds = clang_frontend.extent(n, prefix, len(raw))
    if bounds and bounds[0] < bounds[1]:
        return bounds


def apply(raw, edits):
    end = len(raw)
    for a, b, text in sorted(edits, reverse=True):
        if not 0 <= a <= b <= end:
            return None
        raw = raw[:a] + text + raw[b:]
        end = a
    return raw


def standalone(raw, lang):
    """Small self-contained TUs (including isolated local-search tests)."""
    with TemporaryDirectory() as name:
        folder = Path(name)
        (folder / "input").write_bytes(raw)
        return clang_frontend.tree(folder, {"source": "input", "language": lang}, toolchains.HOST)


def snapshot(part, tu, folder, profile):
    """Index an edited body with the same include environment as the built TU."""
    if folder is None:
        return standalone(part.encode(), tu["language"]), 0
    path = folder / tu["source"]
    data = path.read_bytes()
    body = part.encode()
    if data.endswith(body):
        return clang_frontend.tree(folder, tu, profile), len(data) - len(body)
    # A binding trial may already have reordered several definitions. Never
    # reuse the previous TU's byte offsets for the new spelling.
    prefix = b"" if tu.get("explicitHeader") or not tu.get("header") else f'#include "{Path(tu["header"]).name}"\n'.encode()
    if prefix and body.startswith(prefix):
        prefix = b""
    with TemporaryDirectory() as name:
        temp = Path(name)
        for key in ("include", "layout-pool.h"):
            if (folder / key).exists():
                (temp / key).symlink_to((folder / key).resolve())
        source = temp / tu["source"]
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(prefix + body)
        return clang_frontend.tree(temp, tu, profile), len(prefix)


def attr_deletion(attr, prefix, raw):
    """Use the AST payload extent. Preserve other attributes in the same list."""
    if attr.get("inherited") or attr.get("implicit"):
        return
    bounds = span(attr, prefix, raw)
    if not bounds:
        return
    a, b = bounds
    # Empty GNU and C++ attribute lists are valid. If grouped, remove one
    # adjacent separator. Keep the attribute container and its original syntax.
    right = len(raw) - len(raw[b:].lstrip())
    left = len(raw[:a].rstrip())
    if raw[right:right + 1] == b",":
        b = right + 1
    elif left and raw[left-1:left] == b",":
        a = left - 1
    return a, b, b""


def attribute(node, kind):
    return only([c for c in children(node) if c.get("kind") == kind and not c.get("inherited")])


def direct_callee(call):
    if call.get("kind") == "CallExpr" and children(call):
        ref = unwrap(children(call)[0])
        if ref.get("kind") == "DeclRefExpr" and ref.get("referencedDecl", {}).get("kind") == "FunctionDecl":
            return ref


def terminated(end, raw):
    """Return the end of a simple statement including its semicolon."""
    pos = len(raw) - len(raw[end:].lstrip())
    if raw[pos:pos + 1] == b";":
        return pos + 1
