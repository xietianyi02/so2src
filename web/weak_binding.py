"""Move a complete optional call into an inline helper with normal PLT semantics."""

from permuter.ast_edits import (
    attribute,
    canonical,
    children,
    direct_callee,
    nodes,
    snapshot,
    span,
    terminated,
    unwrap,
)


def sites(body, targets, tu, folder, profile):
    """Account for every reference by declaration identity, including qualified calls."""
    raw = body.encode()
    roots, prefix = snapshot(body, tu, folder, profile)
    all_nodes = list(nodes(roots))
    for decl in all_nodes:
        name = decl.get("mangledName")
        if (decl.get("kind") != "FunctionDecl" or name not in targets or name != decl.get("name")
                or canonical(decl) != "void ()" or not attribute(decl, "WeakAttr")
                or decl.get("previousDecl") or any(n.get("previousDecl") == decl["id"] for n in all_nodes)):
            continue
        bounds = span(decl, prefix, raw)
        if not bounds or not (end := terminated(bounds[1], raw)):
            continue
        refs = {id(n) for n in all_nodes if n.get("referencedDecl", {}).get("id") == decl["id"]}
        guards, blocks = [], []
        for stmt in all_nodes:
            if (stmt.get("kind") != "IfStmt" or stmt.get("hasInit") or stmt.get("hasVar")
                    or stmt.get("isConstexpr") or stmt.get("isConsteval")):
                continue
            test, branch, *other = children(stmt)
            ref = unwrap(test)
            cond = span(test, prefix, raw)
            if not cond or id(ref) not in refs or not span(ref, prefix, raw):
                continue
            block = branch.get("kind") == "CompoundStmt"
            if not block and other:
                continue
            calls, used = [], set()
            for item in children(branch) if block else (branch,):
                callee = direct_callee(item)
                if id(callee) not in refs or not span(callee, prefix, raw):
                    continue
                call = span(item, prefix, raw)
                if call and (stop := terminated(call[1], raw)):
                    calls.append((call[0], stop))
                    used.add(id(callee))
            if calls and (scope := span(stmt, prefix, raw)):
                refs.difference_update(used | {id(ref)})
                if block:
                    blocks.append((cond, calls))
                else:
                    guards.append((scope[0], stop))
        if not refs and (guards or blocks):
            yield name, end, guards, blocks


def trial(parts, project, old, new, config, *, folder=None, profile=None):
    """For -fno-plt Blink TUs, leave the weak GOT test and PLT call in the same helper."""
    from layout_align import helper_name

    targets = {
        name
        for name in old["weakImports"] & new["weakImports"]
        if old["bindings"].get(name) == {"got", "plt"} and new["bindings"].get(name) == {"got"}
    }
    if not targets:
        return
    layout = config.get("layout", {})
    helpers = dict(layout.get("helpers", {}))
    modes = dict(layout.get("helperMode", {}))
    parts_out = list(parts)
    for i, (body, tu) in enumerate(zip(parts, project, strict=True)):
        if tu["language"] != "c++":
            continue
        obj = tu["object"]
        helper = helper_name(obj, "c++")
        if helper in helpers and modes.get(helper) != "-fplt":
            continue
        flags = [*config["flags"], *tu.get("flags", ()), *layout.get("unitFlags", {}).get(obj, ())]
        if "-fno-plt" not in flags or "-fplt" in flags:
            continue
        edits = []
        for name, decl, calls, blocks in sites(body, targets, tu, folder, profile):
            wrapper = "so2src_optional_" + name
            source = helpers.get(helper, "")
            if wrapper in body or wrapper in source or name in source:
                continue
            # Keeping just the test in the main TU makes Clang propagate
            # its non-PLT attribute to the imported declaration on inlining.
            helpers[helper] = (
                source
                + '\nextern "C" __attribute__((weak)) void '
                + name
                + "();\n"
                + f'extern "C" __attribute__((always_inline)) void {wrapper}() {{ if ({name}) {name}(); }}\n'
            )
            modes[helper] = "-fplt"
            proto = f'\nextern "C" void {wrapper}();\n'.encode()
            if blocks:
                # Keep the branch and any intervening statements in their original
                # order. Only the weak address test and each direct call move.
                test_fn, invoke = wrapper + "_present", wrapper + "_invoke"
                helpers[helper] += (
                    f'extern "C" __attribute__((always_inline)) bool {test_fn}() {{ return {name} != nullptr; }}\n'
                    f'extern "C" __attribute__((always_inline)) void {invoke}() {{ {name}(); }}\n'
                )
                proto += f'extern "C" bool {test_fn}();\nextern "C" void {invoke}();\n'.encode()
                for test, group in blocks:
                    edits.append((*test, f"{test_fn}()".encode()))
                    edits.extend((*call, f"{invoke}();".encode()) for call in group)
            edits.append((decl, decl, proto))
            edits.extend((*call, (wrapper + "();").encode()) for call in calls)
        raw = body.encode()
        for lo, hi, text in sorted(edits, reverse=True):
            raw = raw[:lo] + text + raw[hi:]
        parts_out[i] = raw.decode()
    if parts_out != list(parts):
        return parts_out, dict(config, layout=dict(layout, helpers=helpers, helperMode=modes))
