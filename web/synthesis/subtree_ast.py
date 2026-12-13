"""One physically owned Clang subtree, versioned locks and post-edit scope checks."""
from hashlib import sha256

import clang_frontend
from permuter.ast_edits import canonical, children, nodes, span, terminated
import project_layout
import run_metrics
from source_safety import safe_source

_CONTROL = {"CXXTryStmt", "CXXCatchStmt", "CXXThrowExpr", "SEHTryStmt", "LabelStmt", "GotoStmt",
            "IndirectGotoStmt", "CaseStmt", "DefaultStmt", "LambdaExpr", "CoroutineBodyStmt",
            "GCCAsmStmt", "MSAsmStmt", "StmtExpr"}
_CLEANUP = {"CleanupAttr", "CXXBindTemporaryExpr", "CXXTemporaryObjectExpr", "CXXConstructExpr",
            "CXXInheritedCtorInitExpr", "MaterializeTemporaryExpr", "ExprWithCleanups"}
_COMPOUND = {"CompoundStmt", "IfStmt", "ForStmt", "CXXForRangeStmt", "WhileStmt", "SwitchStmt"}


def _contains_macro(node):
    return any("expansionLoc" in loc or "spellingLoc" in loc for n in nodes([node])
               for loc in (*n.get("range", {}).values(), n.get("loc", {})))


def _bounds(node, raw):
    bounds = span(node, 0, raw)
    if not bounds:
        return
    lo, hi = bounds
    if node.get("kind") in _COMPOUND or raw[hi-1:hi] == b";":
        return bounds
    if end := terminated(hi, raw):
        return lo, end


def _windows(root, raw):
    stack = [(root, ())]
    while stack:
        node, parents = stack.pop()
        kind = node.get("kind")
        if parents:
            parent = parents[-1]
            if ((kind == "CompoundStmt" and parent is not root) or parent.get("kind") == "CompoundStmt"):
                bounds = _bounds(node, raw)
                if bounds:
                    yield bounds, node, parents
        stack.extend((c, (*parents, node)) for c in children(node))


def _scope(root, raw, bounds, node, parents):
    if _contains_macro(node):
        raise ValueError("macro-boundary")
    if (any(n.get("kind") in _CONTROL | _CLEANUP for n in (*parents, *nodes([node])))
            or b"#" in raw[slice(*bounds)]):
        raise ValueError("control-or-cleanup-boundary")
    lo, hi = bounds
    visible, locked = {}, set()
    for parent in parents:
        for sibling in children(parent):
            if sibling is node or sibling.get("kind") not in ("ParmVarDecl", "DeclStmt"):
                continue
            where = span(sibling, 0, raw)
            if not where or where[1] > lo:
                continue
            if any(n.get("kind") in _CLEANUP for n in nodes([sibling])):
                raise ValueError("live-cleanup-scope")
            for var in (children(sibling) if sibling["kind"] == "DeclStmt" else [sibling]):
                if var.get("kind") in ("VarDecl", "ParmVarDecl") and var.get("name"):
                    visible[var["name"]] = var
    inside = {n["id"] for n in nodes([node]) if n.get("kind") == "VarDecl"}
    used, continuation = set(), set()
    refs = []
    declarations = {}
    for ref in nodes([root]):
        if ref.get("kind") != "DeclRefExpr":
            continue
        identity = ref.get("referencedDecl", {})
        value = identity.get("id")
        where = span(ref, 0, raw)
        if not where:
            if value in inside:
                raise ValueError("unmapped-escaping-declaration")
            continue
        symbol = (identity.get("name"), identity.get("kind"), canonical(identity))
        if lo <= where[0] and where[1] <= hi:
            used.add(value)
            if value not in inside and symbol[0]:
                declarations[symbol] = dict(name=symbol[0], kind=symbol[1], type=symbol[2])
        else:
            if value in inside:
                raise ValueError("escaping-local-declaration")
            if where[0] >= hi:
                continuation.add(value)
            refs.append((where[0] if where[0] < lo else where[0] - hi + lo, symbol))
    variables = []
    for name, var in sorted(visible.items()):
        variables.append(dict(name=name, type=canonical(var), kind=var["kind"],
                              usedHere=var["id"] in used, usedLater=var["id"] in continuation))
        locked.add((name, canonical(var), var["kind"]))
    return dict(variables=variables, declarations=list(declarations.values()),
                scopeSha256=run_metrics.identity([sorted(locked), sorted(refs)]))


def _definition(job, name, source, roots, bounds):
    key = job.rows[name]["name"]
    location = clang_frontend.locate_definition(roots, source, bounds, {name, key})
    if not location:
        raise ValueError("ambiguous-function-definition")
    return location.declaration


def select(job, name, window):
    ref = job.mapping["functions"][name]
    file = ref["file"]
    tu = next(t for t in job.project if t["source"] == file)
    raw = job.raw[file]
    points = job.lines(tu, job.raw, job.mapping["sha256"]).get((job.rows[name]["name"], window["version"]), ())
    changes = set()
    for pc in window["candidatePCs"]:
        matches = {p for start, end, p in points if start <= pc < end}
        if len(matches) != 1:
            raise ValueError("nonunique-line-column")
        changes.update(matches)
    if not changes:
        raise ValueError("no-editable-points")
    anchors = [tuple(int(pc, 16) for pc in pair["candidate"]) for pair in window["prefix"] + window["suffix"]]
    fixed = {pos for a, b, pos in points if any(a < stop and start < b for start, stop in anchors)}
    root = _definition(job, name, raw, job.tree(tu, job.raw), ref["span"])
    candidates = []
    for bounds, node, parents in _windows(root, raw):
        lo, hi = bounds
        if lo <= min(changes) and max(changes) < hi and not any(lo <= p < hi for p in fixed):
            candidates.append((hi-lo, bounds, node, parents))
    if not candidates:
        raise ValueError("no-local-ast-owner")
    minimum = min(row[0] for row in candidates)
    smallest = [row for row in candidates if row[0] == minimum]
    if len(smallest) != 1:
        raise ValueError("ambiguous-ast-owner")
    _, bounds, node, parents = smallest[0]
    context = _scope(root, raw, bounds, node, parents)
    binding = dict(file=file, fileSha256=job.mapping["files"][file], functionKey=name,
                   astKind=node["kind"], byteSpan=list(bounds))
    return dict(binding=binding, context=context, locks=locks(job.raw, binding),
                oldSha256=project_layout.fingerprint(job.raw), columns=sorted(changes))


def locks(source, binding):
    lo, hi = binding["byteSpan"]
    versions = project_layout.versions(source)
    file = binding["file"]
    if versions.get(file) != binding["fileSha256"] or not 0 <= lo < hi <= len(source[file]):
        raise ValueError("obsolete-or-invalid-edit-window")
    result = []
    for path, raw in sorted(source.items()):
        ranges = [(0, lo), (hi, len(raw))] if file == path else [(0, len(raw))]
        for start, stop in ranges:
            result.append(dict(file=path, fileSha256=versions[path], byteSpan=[start, stop],
                               sha256=sha256(raw[start:stop]).hexdigest()))
    return result


def replace(job, selected, answer):
    binding = selected["binding"]
    if (project_layout.fingerprint(job.raw) != selected["oldSha256"]
            or locks(job.raw, binding) != selected["locks"]):
        raise ValueError("obsolete-subtree-input")
    if set(answer) != binding.keys() | {"source"} or any(answer[k] != v for k, v in binding.items()):
        raise ValueError("subtree-binding-or-lock-violation")
    file, key = binding["file"], binding["functionKey"]
    lo, hi = binding["byteSpan"]
    raw = job.raw[file]
    patch = answer["source"].strip().encode()
    if not patch or patch == raw[lo:hi] or b"#" in patch:
        raise ValueError("invalid-subtree-text")
    updated = dict(job.raw)
    updated[file] = text = raw[:lo] + patch + raw[hi:]
    delta = len(patch) - (hi - lo)
    for lock in selected["locks"]:
        path = lock["file"]
        start, stop = lock["byteSpan"]
        if path == file and start >= hi:
            start, stop = start + delta, stop + delta
        if sha256(updated[path][start:stop]).hexdigest() != lock["sha256"]:
            raise ValueError("read-only-source-changed")
    tu = next(t for t in job.project if t["source"] == file)
    safe_source(text.decode(), language=tu["language"], **project_layout.source_policy(job.project))
    left, right = job.mapping["functions"][key]["span"]
    root = _definition(job, key, text, job.tree(tu, updated), [left, right + delta])
    matches = [(bounds, node, parents) for bounds, node, parents in _windows(root, text)
               if bounds == (lo, hi + delta)]
    if len(matches) != 1:
        raise ValueError("patch-not-one-subtree")
    bounds, node, parents = matches[0]
    if (node["kind"] == "CompoundStmt") != (binding["astKind"] == "CompoundStmt"):
        raise ValueError("changed-lexical-scope")
    scope = _scope(root, text, bounds, node, parents)
    if scope["scopeSha256"] != selected["context"]["scopeSha256"]:
        raise ValueError("changed-outer-declarations")
    return updated
