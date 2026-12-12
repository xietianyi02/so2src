"""Move a complete optional call into an inline helper with normal PLT semantics."""

from collections import defaultdict
import re

from source_batches import parse
from source_safety import walk


DECL = re.compile(
    rb"__attribute__\s*\(\s*\(\s*weak\s*\)\s*\)\s*void\s+([a-zA-Z_]\w*)\s*\(\s*(?:void\s*)?\)\s*;"
)
CHECK = re.compile(rb"if\s*\(\s*([a-zA-Z_]\w*)\s*\)\s*\1\s*\(\s*\)\s*;")


def sites(body, targets):
    """Require explicit C linkage and exhaust every use with plain guarded calls."""
    declarations, guards, blocks = defaultdict(list), defaultdict(list), defaultdict(list)
    for node in walk(parse(body, "c++")):
        if node.type == "declaration" and (match := DECL.fullmatch(node.text)):
            parent = node.parent
            linkage = False
            while parent:
                if parent.type == "linkage_specification" and parent.child_by_field_name("value").text == b'"C"':
                    linkage = True
                elif parent.type == "namespace_definition" and parent.child_by_field_name("name"):
                    pass
                elif parent.type != "declaration_list":
                    break
                parent = parent.parent
            if linkage and parent and parent.type == "translation_unit":
                declarations[match[1].decode()].append(node)
        elif node.type == "if_statement" and (match := CHECK.fullmatch(node.text)):
            guards[match[1].decode()].append(node)
        elif node.type == "if_statement":
            branch = node.child_by_field_name("consequence")
            test = node.child_by_field_name("condition")
            if not test or not branch or branch.type != "compound_statement":
                continue
            match = re.fullmatch(rb"\(\s*([a-zA-Z_]\w*)\s*\)", test.text)
            if not match or match[1].decode() not in targets:
                continue
            calls = [child for child in branch.named_children
                     if re.fullmatch(match[1] + rb"\s*\(\s*\)\s*;", child.text)]
            if calls:
                blocks[match[1].decode()].append((test, calls))
    for name in sorted(targets & (guards.keys() | blocks.keys()) & declarations.keys()):
        if len(declarations[name]) != 1:
            continue
        count = len(re.findall(r"\b" + re.escape(name) + r"\b", body))
        if count == 1 + 2 * len(guards[name]) + sum(1 + len(calls) for _, calls in blocks[name]):
            yield name, declarations[name][0], guards[name], blocks[name]


def trial(parts, project, old, new, config):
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
        for name, decl, calls, blocks in sites(body, targets):
            wrapper = "so2src_optional_" + name
            source = helpers.get(helper, "")
            if wrapper in body or wrapper in source or re.search(r"\b" + re.escape(name) + r"\b", source):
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
                    edits.append((test.start_byte, test.end_byte, f"({test_fn}())".encode()))
                    edits.extend((call.start_byte, call.end_byte, f"{invoke}();".encode()) for call in group)
            edits.append((decl.end_byte, decl.end_byte, proto))
            edits.extend((call.start_byte, call.end_byte, (wrapper + "();").encode()) for call in calls)
        raw = body.encode()
        for lo, hi, text in sorted(edits, reverse=True):
            raw = raw[:lo] + text + raw[hi:]
        parts_out[i] = raw.decode()
    if parts_out != list(parts):
        return parts_out, dict(config, layout=dict(layout, helpers=helpers, helperMode=modes))
