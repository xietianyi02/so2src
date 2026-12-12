"""Try section placement and C++ call binding together, then verify the linked result."""

from collections import defaultdict
import re

from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, FlowControl

import clang_frontend
import layout_align
import link_gc
from obj_verify import Image
import project_layout
from source_batches import parse
import weak_binding


def references(elf, units):
    """Recover PLT dependencies and indirect references to linker data boundaries."""
    image = Image(elf, units)
    edges = defaultdict(list)
    for u in units:
        address = u["address"]
        section, off = image.locate(address)
        if section is None:
            continue
        code = image.data(section)[off : off + u["size"]]
        for ins in Decoder(64, code, ip=address):
            if ins.flow_control in (FlowControl.CALL, FlowControl.UNCONDITIONAL_BRANCH):
                target = image.plt.get(ins.near_branch_target)
                if target:
                    edges[u["name"]].append(target[1])
    got = elf.get_section_by_name(".got")
    addresses = {
        r.addend for va, r in image.relocations[None].items()
        if r and r.kind == 8 and not r.name and got and got["sh_addr"] <= va < got["sh_addr"] + got["sh_size"]
    }
    boundaries = {name for name, (address, _) in image.boundaries.items() if address in addresses}
    return edges, boundaries, [target[1] for _, target in sorted(image.plt.items(), reverse=True)]


def index_edits(roots, prefix, raw):
    """Try (array + constant)[index] for narrow unsigned indices promoted to int.

    These equivalent expressions can swap base and index in an x86 SIB byte.
    Never reassociate a potentially wrapping sum, pointer overload or side effect.
    """
    stack = list(roots)
    while stack:
        node = stack.pop()
        stack.extend(node.get("inner", ()))
        if node.get("kind") != "ArraySubscriptExpr" or len(node.get("inner", ())) != 2:
            continue
        span = clang_frontend.extent(node, prefix, len(raw))
        if not span:
            continue
        base, sub = node["inner"]
        if (base.get("castKind") != "ArrayToPointerDecay" or sub.get("opcode") != "+"
                or sub["type"]["qualType"] != "int" or len(sub.get("inner", ())) != 2):
            continue
        index, value = sub["inner"]
        if value.get("kind") != "IntegerLiteral" or not 0 < int(value["value"]) <= 0x7fffffff - 65535:
            continue
        while index.get("kind") == "ImplicitCastExpr":
            index = index["inner"][0]
        typ = index.get("type", {})
        if index["kind"] != "DeclRefExpr" or typ.get("desugaredQualType", typ.get("qualType")) not in (
            "unsigned short", "unsigned char"
        ):
            continue
        match = re.fullmatch(rb"(\w+)\s*\[\s*(\w+)\s*\+\s*([1-9]\d*)\s*\]", raw[slice(*span)])
        if match:
            yield span, b"(" + match[1] + b" + " + match[3] + b")[" + match[2] + b"]"


def ordered_part(folder, tu, profile, part, edges, boundaries, targets):
    """Clang can assign nonlazybind to a declaration used before its definition."""
    raw = part.encode()
    source = (folder / tu["source"]).read_bytes()
    if not source.endswith(raw):
        return part
    prefix = len(source) - len(raw)
    roots = clang_frontend.tree(folder, tu, profile)
    names = {end: n for n, _, end, _ in clang_frontend.definitions(roots, prefix, raw)}
    edits = dict(index_edits(roots, prefix, raw))
    spans = {}
    children = parse(part, "c++").named_children
    for node in children:
        decl = node.child_by_field_name("body") if node.type == "linkage_specification" else node
        name = names.get(node.end_byte)
        if decl and decl.type == "function_definition" and name:
            if name in spans:
                return part
            spans[name] = (node.start_byte, node.end_byte)
        if node.type == "linkage_specification" and decl and decl.type == "declaration_list":
            for item in decl.named_children:
                match = re.fullmatch(
                    rb'(__attribute__\(\(visibility\("protected"\)\)\)\s+)extern [\w: ]+ (\w+)\[\];',
                    item.text,
                )
                if match and match[2].decode() in boundaries:
                    edits[item.start_byte, item.start_byte + len(match[1])] = b""

    # Leave declarations and macros in place. Never move through a directive.
    ordered = []
    seen = set()

    def visit(name):
        if name in seen or name not in spans:
            return
        seen.add(name)
        for callee in edges.get(name, ()):
            visit(callee)
        ordered.append(name)

    if spans and len(spans) < 512:
        for name in targets:
            visit(name)
        ordered.extend(n for n in spans if n not in seen)
        left, right = next(iter(spans.values()))[0], list(spans.values())[-1][1]
        movable = set(spans.values())
        if b"#" not in raw[left:right] and all(
            child.type == "comment" or (child.start_byte, child.end_byte) in movable
            for child in children if left <= child.start_byte < right
        ):
            chunks = {}
            for name, (start, end) in spans.items():
                text = raw[start:end]
                for (a, b), value in sorted(edits.items(), reverse=True):
                    if start <= a < b <= end:
                        text = text[:a-start] + value + text[b-start:]
                        del edits[a, b]
                chunks[name] = text
            edits.update((span, chunks[name]) for span, name in zip(spans.values(), ordered, strict=True))
    for (start, end), text in sorted(edits.items(), reverse=True):
        raw = raw[:start] + text + raw[end:]
    return raw.decode()


def proposal(original, folder, profile, units, project, raw, config, old, new, *, layout_only=False):
    """Compose an optional trial. No changes to the input or the frozen baseline."""
    if (profile["kind"] not in ("blink", "host") or profile.get("flagsKnown")
            or not project or config.get("layout", {}).get("linkScript")
            or old["order"].get(".text") == new["order"].get(".text")
            or not (folder / "candidate.so").is_file()
            or any(flag.startswith(("-T", "--script", "--section-start")) for flag in config["ldflags"])):
        return
    cpp = profile["kind"] == "blink" and any(t["language"] == "c++" for t in project)
    if not layout_only and (not cpp or config.get("layout")):
        return
    with original.open("rb") as stream:
        elf = ELFFile(stream)
        if not link_gc.section_script(elf):
            return
        if not layout_only:
            edges, boundaries, targets = references(elf, units)
    settings = None if layout_only else link_gc.sections_trial(
        original, folder / "candidate.so", profile, config, old, new
    )
    if not settings:
        settings = dict(config, layout=dict(config.get("layout", {}), textBeforeInit=False),
                        ldflags=[*config["ldflags"], "-T", "section-order.ld"])
    layout = dict(settings["layout"])
    flags = list(settings["flags"])
    for flag in ("-ffunction-sections", "-fdata-sections"):
        if flag not in flags:
            flags.append(flag)
    # ICF must not coalesce distinct functions with identical bodies.
    ldflags = [f for f in settings["ldflags"] if not f.startswith("--icf=")]
    parts = project_layout.parts(raw.decode(), project)
    if not layout_only:
        if "-mconstructor-aliases" not in flags:
            flags.append("-mconstructor-aliases")
        parts = [ordered_part(folder, tu, profile, part, edges, boundaries, targets)
                 if tu["language"] == "c++" else part for part, tu in zip(parts, project, strict=True)]
        if "-fno-plt" in flags:
            parts, helpers, modes = layout_align.inline_imports(
                parts, project, old["bindings"], new["bindings"], helper_mode="plt"
            )
            files = {layout_align.helper_name(t["object"], t["language"]): helpers[t["object"]]
                     for t in project if t["object"] in helpers}
            if files:
                layout.update(helpers=files, unitFlags=modes, helperMode={n: "-fplt" for n in files})
    settings = dict(settings, flags=flags, ldflags=ldflags, layout=layout)
    if not layout_only:
        optional = weak_binding.trial(parts, project, old, new, settings)
        if optional:
            parts, settings = optional
    settings["placeInputs"] = True
    return project_layout.SEPARATOR.join(parts).encode(), settings


def place(original, folder, project, settings):
    with original.open("rb") as stream:
        elf = ELFFile(stream)
        order = link_gc.input_order(elf, folder, project)
        if not order.get(".text"):
            return False
        script = link_gc.section_script(elf, placements=order)
    if not script:
        return False
    settings["layout"]["linkScript"] = script
    return True
