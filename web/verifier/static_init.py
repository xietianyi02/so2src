"""Isolate unverified translation-unit initialization in a partial C++ export."""

from collections import defaultdict

import clang_frontend
import rebuild
from source_batches import descendants, parse
from verify_boundaries import key


DYNAMIC = {"CallExpr", "CXXConstructExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr", "LambdaExpr"}
TRAP = b"static const int so2src_unrecovered_init = (__builtin_trap(), 0);"


def _candidates(files, source):
    choices = defaultdict(list)
    for name, raw in files.items():
        for decl in descendants(parse(raw.decode(), "c++"), "declaration"):
            if (decl.parent.type not in ("translation_unit", "declaration_list") or decl.has_error
                    or not any(n.type == "storage_class_specifier" and n.text == b"static"
                               for n in decl.named_children)
                    or b"#" in decl.text or not decl.text.endswith(b";")):
                continue
            args = decl.children_by_field_name("declarator")
            if len(args) != 1:
                continue
            ident = args[0].child_by_field_name("declarator") if args[0].type == "init_declarator" else args[0]
            if ident and ident.type == "identifier":
                choices[name != source, decl.start_byte, ident.start_byte, ident.text].append((name, decl))
    return {k: v[0] for k, v in choices.items() if len(v) == 1}


def _declarations(roots, choices, source):
    stack = list(roots)
    while stack:
        var = stack.pop()
        if var.get("kind") in ("TranslationUnitDecl", "NamespaceDecl", "LinkageSpecDecl"):
            stack.extend(var.get("inner", ()))
            continue
        if (var.get("kind") != "VarDecl" or not var.get("init") or var.get("storageClass") != "static"
                or var.get("constexpr") or var.get("tls") or var.get("previousDecl")
                or any(n.get("kind") in ("SectionAttr", "AsmLabelAttr", "AliasAttr", "RetainAttr")
                       for n in var.get("inner", ()))):
            continue
        loc, bounds = var.get("loc", {}), var.get("range", {})
        if "includedFrom" in loc and loc["includedFrom"].get("file") != source:
            continue
        k = ("includedFrom" in loc, bounds.get("begin", {}).get("offset"),
             loc.get("offset"), var.get("name", "").encode())
        if k not in choices:
            continue
        name, decl = choices[k]
        end = bounds.get("end", {})
        if "expansionLoc" in end:
            # Only the initializer expression may be a macro. Never splice
            # through a macro-generated declaration or part of an expansion.
            value = decl.children_by_field_name("declarator")[0].child_by_field_name("value")
            if not value or value.type != "call_expression" or end["expansionLoc"].get("offset") != value.start_byte:
                continue
        elif end.get("offset", -1) + end.get("tokLen", 0) != decl.end_byte - 1:
            continue
        yield var["id"], (name, decl)


def _closure(seeds, edges):
    seen = set(seeds)
    pending = list(seen)
    while pending:
        for target in edges.get(pending.pop(), ()):
            if target not in seen:
                seen.add(target)
                pending.append(target)
    return seen


def _unused(roots, candidates):
    """Exclude the full dependency closure of every retained definition."""
    uses, users, dynamic = defaultdict(set), defaultdict(set), set()
    stack = [(None, n) for n in roots]
    while stack:
        owner, n = stack.pop()
        if n.get("id") in candidates:
            owner = n["id"]
        if owner and n.get("kind") in DYNAMIC:
            dynamic.add(owner)
        ref = n.get("referencedDecl", {}).get("id")
        if ref in candidates:
            uses[owner].add(ref)
            if owner:
                users[ref].add(owner)
        stack.extend((owner, c) for c in n.get("inner", ()))
    affected = _closure(dynamic, users)
    return affected - _closure((candidates.keys() - affected) | {None}, uses)


def isolate(folder, inputs, profile, units, exact):
    """Replace a single unclaimed initializer with a fail-closed load trap.

    The regular object audit must still reject any residual initialization
    code. Never edit a whole library, a shared header, or a claimed initializer.
    """
    plan = rebuild.project_units(folder)
    init = [u for u in units if u["name"].startswith("_GLOBAL__sub_I_")]
    if (len(plan) != 1 or plan[0]["language"] != "c++" or len(init) != 1 or key(init[0]) in exact
            or init[0]["address"] not in plan[0]["addresses"]):
        return
    tu = plan[0]
    source = tu["source"]
    names = [source, *tu.get("extraHeaders", ())]
    if any(name not in inputs or not rebuild.valid_input(name) for name in names):
        return
    files = {name: (folder / name).read_bytes() for name in names}
    if any(b"so2src_unrecovered_init" in raw for raw in files.values()):
        return
    roots = clang_frontend.tree(folder, tu, profile)
    candidates = dict(_declarations(roots, _candidates(files, source), source))
    rejected = _unused(roots, candidates)
    if not rejected:
        return
    edits = defaultdict(list)
    for var in rejected:
        name, decl = candidates[var]
        edits[name].append((decl.start_byte, decl.end_byte))
    reference = "unrecovered/" + source + ".init.cpp"
    excerpts = []
    for name in names:
        raw = files[name]
        chunks, cursor = [], 0
        for start, end in sorted(edits[name]):
            if start < cursor:
                raise ValueError("静态初始化声明区间重叠")
            excerpts.append(raw[start:end])
            chunks.extend((raw[cursor:start], b"/* UNRECOVERED */", b"\n" * raw[start:end].count(b"\n")))
            cursor = end
        raw = b"".join([*chunks, raw[cursor:]])
        if name == source:
            line = raw.count(b"\n") + 2
            raw += b"\n" + TRAP + b"\n"
        (folder / name).write_bytes(raw)
    path = folder / reference
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"/* UNRECOVERED - initialization only */\n" + b"\n".join(excerpts) + b"\n")
    return key(init[0]), dict(file=source, line=line, reference=reference, referenceLine=2)
