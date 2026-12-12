"""Move the contract of an imported noreturn function to all direct call sites."""

import clang_frontend
from source_batches import descendants, parse

from permuter.ast_edits import (
    apply,
    attr_deletion,
    attribute,
    canonical,
    children,
    direct_callee,
    nodes,
    only,
    span,
    terminated,
)


def _contract(decl, prefix, raw, tree):
    # Clang emits CXX11NoReturnAttr for [[noreturn]]. The GNU attribute is
    # instead a function type property, with no Attr node in the JSON dump.
    # In that case locate its token structurally inside this FunctionDecl.
    bounds = span(decl, prefix, raw)
    if not bounds:
        return
    standard = attribute(decl, "CXX11NoReturnAttr")
    if standard:
        return attr_deletion(standard, prefix, raw)
    if "noreturn" not in canonical(decl):
        return
    a, b = bounds
    found = []
    for spec in descendants(tree, "attribute_specifier"):
        if not a <= spec.start_byte < spec.end_byte <= b:
            continue
        args = only(spec.named_children)
        if not args or args.type != "argument_list":
            continue
        for arg in args.named_children:
            if arg.type != "identifier" or arg.text.strip(b"_") != b"noreturn":
                continue
            if only(args.named_children):
                found.append((spec.start_byte, spec.end_byte, b""))
            elif arg.next_sibling and arg.next_sibling.type == ",":
                found.append((arg.start_byte, arg.next_sibling.end_byte, b""))
            elif arg.prev_sibling and arg.prev_sibling.type == ",":
                found.append((arg.prev_sibling.start_byte, arg.end_byte, b""))
    return only(found)


def local_exit(target, roots, raw, tree, prefix):
    decl = only([n for n in nodes(roots) if n.get("kind") == "FunctionDecl" and n.get("mangledName") == target])
    if (not decl or decl.get("previousDecl") or decl.get("storageClass") == "static"
            or any(c.get("kind") == "CompoundStmt" for c in children(decl))):
        return
    change = _contract(decl, prefix, raw, tree)
    if not change:
        return
    refs = [n for n in nodes(roots) if n.get("referencedDecl", {}).get("id") == decl["id"]]
    pending = {id(n) for n in refs}
    if not pending or any(not span(n, prefix, raw) for n in refs):
        return
    edits = [change]
    for parent in nodes(roots):
        for call in children(parent):
            callee = direct_callee(call)
            if id(callee) not in pending:
                continue
            # Reject calls embedded in expressions or unevaluated contexts.
            bounds = span(call, prefix, raw)
            if not bounds or not (end := terminated(bounds[1], raw)):
                return
            begin = bounds[0]
            if parent.get("kind") == "CompoundStmt":
                edits.append((end, end, b" __builtin_unreachable();"))
            elif parent.get("kind") == "IfStmt" and call is not children(parent)[0]:
                edits.append((begin, end, b"{ " + raw[begin:end] + b" __builtin_unreachable(); }"))
            else:
                return
            pending.remove(id(callee))
    if not pending:
        yield from edits


def trials(folder, project, parts, profile, imports):
    if not imports:
        return
    for i, (tu, part) in enumerate(zip(project, parts, strict=True)):
        if tu["language"] != "c++":
            continue
        raw = part.encode()
        source = (folder / tu["source"]).read_bytes()
        if not source.endswith(raw):
            continue
        roots = clang_frontend.tree(folder, tu, profile)
        targets = {n["mangledName"] for n in nodes(roots) if n.get("kind") == "FunctionDecl"
                   and n.get("mangledName") in imports and ("noreturn" in canonical(n)
                   or attribute(n, "CXX11NoReturnAttr"))}
        tree = parse(part, "c++")
        for target in sorted(targets):
            edits = list(local_exit(target, roots, raw, tree, len(source) - len(raw)))
            if edits and (result := apply(raw, edits)):
                trial = list(parts)
                trial[i] = result.decode()
                yield f"导入函数不可达调用点 · {tu['object']} · {target}", trial
