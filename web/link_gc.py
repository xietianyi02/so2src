"""LLD trials for inline C++ special members and the ELF section layout."""

import re
from collections import Counter, defaultdict

from elftools.elf.elffile import ELFFile
from permuter.ast_edits import (
    attr_deletion,
    attribute,
    canonical,
    children,
    nodes,
    snapshot,
    span,
)
from source_batches import parse

SPECIAL = re.compile(r"_ZN[\w.$]*(?:D[012]Ev|C[12]E[\w.$]+)", re.ASCII)
ORDER_FILE = "--symbol-ordering-file=symbol-order.txt"
SECTION = re.compile(r"[A-Za-z_.][A-Za-z_0-9.$]*")


def _scope(node):
    names = []
    while node.type != "translation_unit":
        if node.type in ("class_specifier", "struct_specifier", "namespace_definition"):
            name = node.child_by_field_name("name")
            if not name or not name.text.isascii() or not name.text.decode().isidentifier():
                return []
            names.append(name.text)
        elif node.type not in ("field_declaration_list", "declaration_list"):
            return []
        node = node.parent
    return names[::-1]


def defer_members(parts, project, old, new, *, folder=None, profile=None):
    """Try emitting empty virtual destructor FDEs after ordinary method FDEs.

    Clang emits a used inline member at its definition. LLD's symbol ordering
    sorts the text but leaves the FDEs in object order. Keep the first declaration
    inline so this move cannot make the destructor a key function for its vtable.
    """
    present = {name for _, name in new["order"].get(".text", ())}
    targets = {
        name.encode(): address
        for address, name in old["order"].get(".text", ())
        if name.endswith("D2Ev") and name in present
    }
    if not targets:
        return None
    result = list(parts)
    for index, (part, tu) in enumerate(zip(parts, project, strict=True)):
        if tu["language"] != "c++":
            continue
        raw, edits, definitions = part.encode(), [], []
        roots, prefix = snapshot(part, tu, folder, profile)
        tree = parse(part, "c++")
        for dtor in nodes(roots):
            if (dtor.get("kind") != "CXXDestructorDecl" or not dtor.get("virtual")
                    or dtor.get("inline") or dtor.get("previousDecl")):
                continue
            symbol = dtor.get("mangledName", "").replace("D1Ev", "D2Ev").encode()
            used = attribute(dtor, "UsedAttr")
            block = attribute(dtor, "CompoundStmt")
            bounds = span(dtor, prefix, raw)
            if (symbol not in targets or not used or not block or children(block) or not bounds
                    or not (body := span(block, prefix, raw))):
                continue
            node = tree.descendant_for_byte_range(*bounds)
            if node.type != "function_definition" or node.has_error:
                continue
            names = _scope(node.parent)
            if not names or b"~" + names[-1] != dtor["name"].encode():
                continue
            if any(c.type in ("noexcept", "throw_specifier") for c in node.child_by_field_name("declarator").children):
                continue
            edit = attr_deletion(used, prefix, raw)
            if not edit or not bounds[0] <= edit[0] < edit[1] <= body[0]:
                continue
            lo, hi = edit[:2]
            spec = tree.descendant_for_byte_range(lo, hi)
            while spec and spec.type != "attribute_specifier":
                spec = spec.parent
            if spec and spec.start_byte >= bounds[0] and all(
                    lo <= c.start_byte and c.end_byte <= hi for arg in spec.named_children for c in arg.named_children):
                lo, hi = spec.start_byte, spec.end_byte
            head = (raw[bounds[0]:lo] + raw[hi:body[0]]).strip()
            semicolon = b"" if node.next_sibling and node.next_sibling.type == ";" else b";"
            edits.append((*bounds, b"inline " + head + semicolon))
            qualified = b"::".join(names) + b"::~" + names[-1]
            definitions.append((targets[symbol], b"__attribute__((used)) inline " + qualified + b"() {}\n"))
        if edits:
            for start, end, text in sorted(edits, reverse=True):
                raw = raw[:start] + text + raw[end:]
            result[index] = (raw + b"\n" + b"".join(t for _, t in sorted(definitions))).decode()
    return result if result != parts else None


def object_roots(folder, wanted):
    """Never introduce a new undefined reference by guessing a mangled name."""
    roots = set()
    for path in sorted(folder.glob("unit_*.o")):
        with path.open("rb") as stream:
            table = ELFFile(stream).get_section_by_name(".symtab")
            for symbol in table.iter_symbols() if table else ():
                if (
                    symbol.name in wanted
                    and symbol["st_info"]["type"] == "STT_FUNC"
                    and symbol["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK")
                    and isinstance(symbol["st_shndx"], int)
                ):
                    roots.add(symbol.name)
    return sorted(roots)


def trial(original, candidate, profile, config, old, new):
    """Keep observed constructors/destructors while collecting their unused siblings."""
    if profile["kind"] not in ("blink", "host") or "--gc-sections" in config["ldflags"]:
        return None

    def members(evidence):
        return {name for _, name in evidence["order"].get(".text", ()) if SPECIAL.fullmatch(name)}

    wanted, generated = members(old), members(new)
    if not wanted or not generated - wanted:
        return None
    roots = object_roots(candidate.parent, wanted & generated)
    if not roots:
        return None

    with original.open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        init = elf.get_section_by_name(".init")
        rodata = elf.get_section_by_name(".rodata")
        merge_strings = bool(rodata and rodata["sh_flags"] & 0x30 == 0x30)
        text_first = bool(text and init and text["sh_addr"] < init["sh_addr"])

    # An explicit _ZTS ordering entry moves RTTI names ahead of the linker
    # string pool. Leave these entries in their natural merge order instead.
    order = {
        section: list(
            dict.fromkeys(
                name
                for _, name in symbols
                if not (merge_strings and section == ".rodata" and name.startswith("_ZTS"))
            )
        )
        for section, symbols in old["order"].items()
    }
    layout = dict(config.get("layout", {}), order=order, lld=True, textBeforeInit=text_first)
    flags = list(config["flags"])
    flags.extend(f for f in ("-ffunction-sections", "-fdata-sections") if f not in flags)
    ldflags = [f for f in config["ldflags"] if f != ORDER_FILE and not f.startswith("--icf=")]
    ldflags.extend([ORDER_FILE, "--gc-sections", "--icf=all"])
    for name in roots:
        ldflags.extend(["-u", name])
    return dict(config, flags=flags, ldflags=ldflags, layout=layout)


def _section_rule(name, alignment):
    if name in (".init_array", ".fini_array"):
        pattern = f"SORT_BY_INIT_PRIORITY({name}.*) {name}"
    elif name in (".text", ".rodata", ".data", ".data.rel.ro", ".bss"):
        pattern = f"{name} {name}.*"
    else:
        pattern = name
    match = f"*({pattern})"
    if name in (".init", ".fini", ".jcr", ".init_array", ".fini_array"):
        match = f"KEEP({match})"
    if name in (".text", ".data"):
        match = f"KEEP(*crti.o({name})) " + match
    # Clang may over-align an array of pointers to a vector boundary. Only
    # relax this in RELRO data, never below a target pointer's alignment.
    subalign = f" SUBALIGN({alignment})" if name == ".data.rel.ro" and alignment >= 8 else ""
    return f"  {name} :{subalign} {{ {match} }}"


def _contains(segment, section):
    offset = section["sh_addr"] - segment["p_vaddr"]
    end = offset + section["sh_size"]
    return (
        0 <= offset < segment["p_memsz"]
        and end <= segment["p_memsz"]
        and (
            section["sh_type"] == "SHT_NOBITS"
            or (end <= segment["p_filesz"] and section["sh_offset"] == segment["p_offset"] + offset)
        )
    )


def input_order(elf, folder, project, *, relocatable=False, alignment_candidates=None):
    """Identify indivisible ELF input sections, without guessing their spelling."""
    wanted = {}
    table = elf.get_section_by_name(".symtab")
    for symbol in table.iter_symbols() if table else ():
        idx = symbol["st_shndx"]
        if not isinstance(idx, int) or not symbol["st_size"] or not symbol.name:
            continue
        item = elf.get_section(idx).name, symbol["st_value"], symbol["st_info"]["type"], symbol["st_size"]
        wanted[symbol.name] = item if symbol.name not in wanted else None
    matches, counts = defaultdict(list), Counter()
    for tu in project:
        with (folder / tu["object"]).open("rb") as stream:
            obj = ELFFile(stream)
            sections = list(obj.iter_sections())
            counts.update(s.name for s in sections)
            symbols = obj.get_section_by_name(".symtab")
            for symbol in symbols.iter_symbols() if symbols else ():
                item = wanted.get(symbol.name)
                idx = symbol["st_shndx"]
                if not item or not isinstance(idx, int) or symbol["st_value"] != 0:
                    continue
                base, address, kind, old_size = item
                section = sections[idx]
                if (base not in (".text", ".bss") or symbol["st_info"]["type"] != kind
                        or kind != ("STT_FUNC" if base == ".text" else "STT_OBJECT")
                        or not section.name.startswith(base + ".") or not SECTION.fullmatch(section.name)
                        or not symbol["st_size"] or section["sh_size"] != symbol["st_size"]):
                    continue
                matches[base].append((address, section.name, section["sh_size"], old_size))
                if (alignment_candidates is not None and base == ".bss" and tu["language"] == "c++"
                        and section["sh_type"] == "SHT_NOBITS" and section["sh_addralign"] > 1
                        and address % section["sh_addralign"] and section["sh_size"] == old_size
                        and symbol["st_info"]["bind"] == "STB_LOCAL"):
                    alignment_candidates[section.name] = tu, symbol.name, address
    result = {}
    for base, entries in matches.items():
        output = elf.get_section_by_name(base)
        end = output["sh_addr"] + output["sh_size"]
        addresses = Counter(a for a, *_ in entries)
        if relocatable:
            # The partial link only reorders whole sections. Even an oversized
            # body whose final VA cannot be anchored has a known relative rank.
            result[base] = [(a, n) for a, n, _, _ in sorted(entries)
                            if addresses[a] == counts[n] == 1 and output["sh_addr"] <= a < end]
            continue
        stops = dict(zip(sorted(addresses), [*sorted(addresses)[1:], end]))
        # Never trim. Only the very last function may extend .text, since
        # subsequent output sections advance with MAX rather than overlap.
        result[base] = [(a, n) for a, n, size, old_size in sorted(entries)
                        if addresses[a] == counts[n] == 1 and output["sh_addr"] <= a < end
                        and (a + size <= min(end, stops[a])
                             or (base == ".text" and a + old_size == stops[a] == end))]
    return result


def _packed_alignments(folder, profile, candidates, placements):
    """Only drop excess alignment when a packed POD declares its own alignment."""
    from initializer_alignment import _variables

    result, cache = {}, {}
    for address, name in placements:
        if name not in candidates:
            continue
        tu, symbol, expected = candidates[name]
        if address != expected:
            continue
        if tu["source"] not in cache:
            records = {}
            raw = (folder / tu["source"]).read_bytes()
            variables = _variables(folder, tu, raw, profile, records=records)
            cache[tu["source"]] = records, {var["mangledName"]: var for var in variables.values()}
        records, variables = cache[tu["source"]]
        var = variables.get(symbol)
        if not var or any(n.get("kind") == "AlignedAttr" for n in var.get("inner", ())):
            continue
        typ = canonical(var).removeprefix("volatile ")
        record = records.get(typ) or {}
        nodes = record.get("inner", ())
        if (not record.get("definitionData", {}).get("isPOD")
                or not any(n.get("kind") == "PackedAttr" for n in nodes)):
            continue
        values = [v.get("value") for n in nodes if n.get("kind") == "AlignedAttr" for v in n.get("inner", ())]
        if len(values) == 1 and values[0] in ("1", "2", "4", "8", "16") and address % int(values[0]) == 0:
            result[name] = int(values[0])
    return result


def relocation_order(folder, original, project, profile, config, old, new):
    """LLD allocates GOT and PLT slots as it scans input relocations.

    Sorting the *output* symbols doesn't affect that scan. Try an ordinary
    relocatable link, still keeping each function in a separate section.
    """
    layout = config.get("layout", {})
    if (not project or profile["kind"] != "blink" or profile.get("flagsKnown")
            or layout.get("inputOrder") or not layout.get("linkScript")
            or not all((folder / t["object"]).is_file() for t in project)):
        return
    common = set(old["gotOrder"]) & set(new["gotOrder"])
    same = ([n for n in old["gotOrder"] if n in common] == [n for n in new["gotOrder"] if n in common]
            and old.get("pltOrder") == new.get("pltOrder"))
    if same and old.get("order", {}).get(".bss") == new.get("order", {}).get(".bss"):
        return
    with original.open("rb") as f:
        elf = ELFFile(f)
        candidates = {}
        inputs = input_order(elf, folder, project, relocatable=True, alignment_candidates=candidates)
        sections = inputs.get(".text", [])
        align = _packed_alignments(folder, profile, candidates, inputs.get(".bss", ()))
        if same and not align:
            return
        # Re-evaluate which bodies fit after the source repairs. Keep any
        # custom literal placement intact.
        if not layout.get("pool") and "-ffunction-sections" in config["flags"]:
            order = input_order(elf, folder, project)
            if order.get(".text") and (script := section_script(elf, placements=order)):
                layout = dict(layout, linkScript=script)
    if len(sections) < 2:
        return
    if align:
        layout = dict(layout, inputAlignments=align)
    return dict(config, layout=dict(layout, inputOrder=[name for _, name in sections]), linkOnly=True)


def relocation_script(names, alignments=None):
    if len(names) != len(set(names)) or any(
        (name != ".text" and not name.startswith(".text.")) or not SECTION.fullmatch(name) for name in names
    ):
        raise ValueError("无效的重定位输入节")
    lines = [f"  {name} : {{ *({name}) }}" for name in names]
    for name, alignment in (alignments or {}).items():
        if (not name.startswith(".bss.") or not SECTION.fullmatch(name)
                or type(alignment) is not int or alignment not in (1, 2, 4, 8, 16)):
            raise ValueError("无效的静态对象输入节对齐")
        lines.append(f"  {name} : SUBALIGN({alignment}) {{ *({name}) }}")
    return "\n".join(["SECTIONS {", *lines, "}", ""])


def grouped_script(script):
    """Return leftover live functions to .text when compiling a contiguous TU.

    An empty catch-all output can itself change the section indices recorded
    in .dynsym. Never discard unclaimed input sections.
    """
    orphan = re.search(r"^  \.text\.unplaced : \{ (\*\(\.text\.\*\)) \}( :p\d+)\n", script, re.MULTILINE)
    start = script.find("  .text : {")
    if not orphan or start < 0:
        return script
    end = script.find("  }" + orphan[2] + "\n", start, orphan.start())
    if end < 0:
        return script
    return script[:end] + "    " + orphan[1] + "\n" + script[end:orphan.start()] + script[orphan.end():]


def alias_settings(config, old, new):
    """Retarget unambiguous function selectors after recovering C++ signatures.

    A hidden method and its exported alias share a body. Once the compiler
    emits that body under the public name, the previous KEEP selector no
    longer matches. Both the relocatable link and the final link need the
    same substitution. Keep the original layout available as a fallback.
    """
    layout = config.get("layout", {})
    script = layout.get("linkScript")
    if not (script and layout.get("lld") and "-ffunction-sections" in config["flags"]
            and "--gc-sections" in config["ldflags"]):
        return
    wanted = {name for _, name in old["order"].get(".text", ())}
    replacements = {}
    for group in new["aliases"]:
        names = set(group)
        if len(names) != 2 or len(names & wanted) != 1:
            continue
        src, dst = (".text." + next(iter(s)) for s in (names - wanted, names & wanted))
        if not SECTION.fullmatch(src) or not SECTION.fullmatch(dst) or f"*({src})" not in script:
            continue
        if (src in replacements or dst in replacements.values()
                or f"*({dst})" in script or script.count(f"*({src})") != 1):
            return
        replacements[src] = dst
    if not replacements:
        return
    for src, dst in replacements.items():
        script = script.replace(f"*({src})", f"*({dst})")
    # Let LLD fold equivalent special members within one output section.
    # Constructor aliases would suppress the individual input FDEs.
    updated = dict(layout, linkScript=grouped_script(script))
    if "inputOrder" in layout:
        order = [replacements.get(name, name) for name in layout["inputOrder"]]
        if len(order) != len(set(order)):
            return
        updated["inputOrder"] = order
    flags = [f for f in config["flags"] if f != "-mconstructor-aliases"]
    ldflags = [f for f in config["ldflags"] if not f.startswith("--icf=")]
    return dict(config, layout=updated, flags=flags, ldflags=[*ldflags, "--icf=all"])


def section_script(elf, *, anchor_text=False, placements=None):
    """Preserve PHDRS and section order. Optional bounded gap before RX .text."""
    if elf["e_type"] != "ET_DYN" or elf["e_machine"] != "EM_X86_64":
        return None
    header = ["PHDRS {"]
    loads, auxiliary = {}, {}
    for i, seg in enumerate(elf.iter_segments()):
        kind, flags = seg["p_type"], seg["p_flags"]
        if kind == "PT_LOAD":
            if flags not in (4, 5, 6) or seg["p_filesz"] > seg["p_memsz"]:
                return None
            if not loads and (seg["p_vaddr"] or seg["p_offset"] or flags != 4):
                return None
            if loads:
                prev = next(reversed(loads.values()))
                if seg["p_vaddr"] < prev["p_vaddr"] + prev["p_memsz"]:
                    return None
                # Traditional LLD layouts insert one page at each mapping
                # transition and then align the next output section.
                if seg["p_vaddr"] - seg["p_offset"] != len(loads) * seg["p_align"]:
                    return None
            qualifier = "" if loads else " FILEHDR PHDRS"
            loads[i] = seg
        elif kind == "PT_PHDR":
            qualifier = " PHDRS"
        elif kind in ("PT_GNU_RELRO", "PT_DYNAMIC", "PT_GNU_EH_FRAME"):
            auxiliary[i] = seg
            qualifier = ""
        elif kind == "PT_GNU_STACK" and flags == 6:
            qualifier = ""
        else:
            # TLS, extra notes and other layouts need their own mapping rules.
            return None
        header.append(f"  p{i} {kind}{qualifier} FLAGS({flags});")

    lines = [*header, "}", "SECTIONS {", "  . = SIZEOF_HEADERS;"]
    used, sections = set(), set()
    previous, end, remainder = None, 0, None
    ordered = sorted((s for s in elf.iter_sections() if s["sh_flags"] & 2), key=lambda s: s["sh_addr"])
    for s in ordered:
        name, alignment = s.name, s["sh_addralign"]
        if (
            not SECTION.fullmatch(name)
            or name in sections
            or s["sh_addr"] < end
            or s["sh_flags"] & 0x400
            or alignment > 1 << 20
            or alignment & (alignment - 1)
        ):
            return None
        sections.add(name)
        end = s["sh_addr"] + s["sh_size"]
        owners = [i for i, seg in loads.items() if _contains(seg, s)]
        if len(owners) != 1:
            return None
        current = owners[0]
        if bool(s["sh_flags"] & 4) != bool(loads[current]["p_flags"] & 1):
            return None
        if placements and (end > 1 << 30 or name == ".text.unplaced"):
            return None
        if placements and current != previous and previous is not None:
            if remainder:
                lines.append(remainder)
                remainder = None
            # Separate mappings on page boundaries even if the preceding
            # region grew. Never seek backwards or overlap loadable regions.
            lines.append(f'  . = MAX(ALIGN(CONSTANT(MAXPAGESIZE)), {s["sh_addr"]:#x});')
        elif placements and loads[current]["p_flags"] != 4:
            lines.append(f'  . = MAX(., {s["sh_addr"]:#x});')
        elif current != previous and previous is not None:
            lines.append("  . += CONSTANT(MAXPAGESIZE);")
        if anchor_text and name == ".text":
            if current == previous or s["sh_addr"] != loads[current]["p_vaddr"]:
                return None
            # No overlapping preamble, executable padding or injected bytes.
            lines.append(f'  ASSERT(. <= {s["sh_addr"]:#x}, "read-only sections exceed text anchor")')
            lines.append(f'  . = {s["sh_addr"]:#x};')
        previous = current
        owners.extend(i for i, seg in auxiliary.items() if _contains(seg, s))
        used.update(owners)
        target = "".join(f" :p{i}" for i in owners)
        if placements and placements.get(name):
            lines.append(f"  {name} : {{ KEEP(*({name}))")
            for address, section in placements[name]:
                lines.append(f"    . = MAX(., {address:#x}); KEEP(*({section}))")
            if name == ".text":
                remainder = "  .text.unplaced : { *(.text.*) }" + target
            else:
                lines.append(f"    *({name}.*)")
            lines.append("  }" + target)
        else:
            lines.append(_section_rule(name, alignment) + target)
    if remainder:
        lines.append(remainder)
    if used != loads.keys() | auxiliary.keys() or ".text" not in sections:
        return None
    return "\n".join([*lines, "}", ""])


def sections_trial(original, candidate, profile, config, old, new):
    """Use a full script where GC changes LLD's orphan placement of CRT sections."""
    if profile["kind"] != "blink" or any(f.startswith(("-T", "--script")) for f in config["ldflags"]):
        return None
    settings = (
        config
        if "--gc-sections" in config["ldflags"]
        else trial(original, candidate, profile, config, old, new)
    )
    if not settings:
        return None
    with original.open("rb") as stream:
        script = section_script(ELFFile(stream))
    if not script:
        return None
    layout = dict(settings.get("layout", {}), textBeforeInit=False, linkScript=script)
    return dict(settings, layout=layout, ldflags=[*settings["ldflags"], "-T", "section-order.ld"])


def anchor_trial(original, candidate, profile, config):
    """Only add slack before a lone RX mapping when the input layout allows it."""
    if profile["kind"] not in ("host", "blink") or any(
        f.startswith(("-T", "--script", "--section-start")) for f in config["ldflags"]
    ):
        return None
    with original.open("rb") as a, candidate.open("rb") as b:
        old, new = ELFFile(a), ELFFile(b)
        def rx(elf):
            return [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD" and s["p_flags"] & 1]
        left, right = rx(old), rx(new)
        if len(left) != 1 or len(right) != 1:
            return None
        delta = left[0]["p_vaddr"] - right[0]["p_vaddr"]
        if not 0 < delta <= min(left[0]["p_align"], 65536):
            return None
        script = section_script(old, anchor_text=True)
        if not script:
            return None
    layout = dict(config.get("layout", {}), textBeforeInit=False, linkScript=script)
    return dict(config, layout=layout, ldflags=[*config["ldflags"], "-T", "section-order.ld"])
