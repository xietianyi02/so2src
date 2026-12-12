"""Recover C++ pointer parameter names when a draft used an exported function alias."""

import re
import shutil
import subprocess

from source_batches import parse


IDENT = r"[A-Za-z_]\w*"
METHOD = re.compile(rf"({IDENT})::({IDENT})\(([^()]*)\)( const)?", re.ASCII)
POINTER = re.compile(rf"({IDENT}(?:::{IDENT})*)( const)?([*&])", re.ASCII)
HIDDEN = re.compile(rb'__attribute__\s*\(\(\s*visibility\s*\(\s*"hidden"\s*\)\s*\)\)')


def _signature_pair(export, target):
    executable = shutil.which("c++filt")
    if not executable:
        return
    try:
        process = subprocess.run(
            [executable, "-n"],
            input=export + "\n" + target + "\n",
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return
    signatures = [METHOD.fullmatch(line) for line in process.stdout.splitlines()]
    if len(signatures) != 2 or not all(signatures):
        return
    expected, actual = signatures
    if expected.group(1, 2, 4) != actual.group(1, 2, 4):
        return
    wanted, generated = (s[3].split(", ") for s in signatures)
    if len(wanted) != len(generated):
        return
    types = {}
    for dest, src in zip(wanted, generated):
        if src == dest:
            continue
        left, right = POINTER.fullmatch(dest), POINTER.fullmatch(src)
        if (
            not left
            or not right
            or left.group(2, 3) != right.group(2, 3)
            or "::" not in left[1]
            or "::" in right[1]
            or types.setdefault(right[1], left[1]) != left[1]
        ):
            return
    if types:
        return expected[1], expected[2], types


def _alias(node, symbols, groups):
    if node.type != "linkage_specification" or node.child_by_field_name("value").text != b'"C"':
        return
    decl = node.child_by_field_name("body")
    if not decl or decl.type != "declaration" or len(decl.children_by_field_name("declarator")) != 1:
        return
    fn = decl.child_by_field_name("declarator")
    if fn.type != "function_declarator":
        return
    ident = fn.child_by_field_name("declarator")
    if not ident or ident.type != "identifier":
        return
    export = ident.text.decode()
    if export not in symbols or not export.startswith("_ZN"):
        return
    targets = [
        m.decode()
        for attr in decl.named_children
        if attr.type == "attribute_specifier"
        for m in re.findall(rb'\balias\s*\(\s*"(_ZN\w+)"\s*\)', attr.text)
    ]
    if len(targets) != 1 or targets[0] in symbols:
        return
    if any({export, targets[0]} <= group for group in groups):
        return _signature_pair(export, targets[0])


def _method(nodes, name, types):
    matches = []
    for node in nodes:
        fn = node.child_by_field_name("declarator")
        if not fn or fn.type != "function_declarator":
            continue
        ident = fn.child_by_field_name("declarator")
        if not ident or ident.text.decode() != name:
            continue
        params = fn.child_by_field_name("parameters")
        param_types = {t.text.decode() for p in params.named_children if (t := p.child_by_field_name("type"))}
        if types.keys() <= param_types:
            matches.append(node)
    if len(matches) != 1:
        return
    attrs = [
        a for a in matches[0].named_children if a.type == "attribute_specifier" and HIDDEN.fullmatch(a.text)
    ]
    if len(attrs) == 1:
        return attrs[0]


def _rewrite(root, owner, method, types):
    # Refuse to reinterpret a defined class or an unrelated overload. Only
    # replace standalone forward declarations of the placeholder types.
    declarations = {}
    records = []
    for node in root.named_children:
        if node.type not in ("struct_specifier", "class_specifier"):
            continue
        name = node.child_by_field_name("name")
        if not name:
            continue
        name = name.text.decode()
        body = node.child_by_field_name("body")
        if body and name == owner:
            records.append(body)
        if name in types:
            if body or name in declarations or not node.next_sibling or node.next_sibling.type != ";":
                return
            declarations[name] = node
    if len(records) != 1 or declarations.keys() != types.keys():
        return
    member = _method(records[0].named_children, method, types)
    definition = _method(
        [n for n in root.named_children if n.type == "function_definition"], owner + "::" + method, types
    )
    if not member or not definition:
        return
    edits = {
        (n.start_byte, n.end_byte): f"using {key} = {types[key]}".encode() for key, n in declarations.items()
    }
    for attr in (member, definition):
        edits[attr.start_byte, attr.end_byte] = attr.text.replace(b'"hidden"', b'"default"')
    return edits


def trial(parts, project, old, new):
    """Use real nested declarations so vtable relocations name the exported method."""
    symbols = {name for _, name in old["order"].get(".text", ())}
    groups = [set(g) for g in new["aliases"]]
    if not any(symbols & group and group - symbols for group in groups):
        return
    result = list(parts)
    for i, (part, tu) in enumerate(zip(parts, project, strict=True)):
        if tu["language"] != "c++" or "alias" not in part:
            continue
        root = parse(part, "c++")
        raw = part.encode()
        edits = {}
        for node in root.named_children:
            pair = _alias(node, symbols, groups)
            if not pair:
                continue
            changes = _rewrite(root, *pair)
            if not changes:
                continue
            if any(span in edits and edits[span] != code for span, code in changes.items()):
                return
            edits.update(changes)
            edits[node.start_byte, node.end_byte] = b""
        for (start, end), code in sorted(edits.items(), reverse=True):
            raw = raw[:start] + code + raw[end:]
        result[i] = raw.decode()
    return result if result != parts else None
