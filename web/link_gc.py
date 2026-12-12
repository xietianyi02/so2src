"""LLD trials for inline C++ special members and the ELF section layout."""

import re

from elftools.elf.elffile import ELFFile
from source_batches import descendants, parse


SPECIAL = re.compile(r"_ZN[\w.$]*(?:D[012]Ev|C[12]E[\w.$]+)", re.ASCII)
ORDER_FILE = "--symbol-ordering-file=symbol-order.txt"
SECTION = re.compile(r"[A-Za-z_.][A-Za-z_0-9.$]*")


def _scope(node):
    names = []
    while node.type != "translation_unit":
        if node.type in ("class_specifier", "struct_specifier", "namespace_definition"):
            name = node.child_by_field_name("name")
            if not name or not re.fullmatch(rb"[A-Za-z_]\w*", name.text):
                return []
            names.append(name.text)
        elif node.type not in ("field_declaration_list", "declaration_list"):
            return []
        node = node.parent
    return names[::-1]


def defer_members(parts, project, old, new):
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
        for node in descendants(parse(part, "c++"), "function_definition"):
            # Limit this to the exact simple declarations handled by the
            # inline-member emission pass. Do not lift a nonempty destructor,
            # a template, an anonymous class, or any exception specification.
            match = re.fullmatch(
                rb'__attribute__\(\(used\)\)\s+((?:__attribute__\(\(visibility\("hidden"\)\)\)\s+)?'
                rb"virtual\s+~([A-Za-z_]\w*)\(\))\s*\{\s*\}",
                node.text,
            )
            if not match:
                continue
            names = _scope(node.parent)
            if not names or names[-1] != match[2]:
                continue
            symbol = b"_ZN" + b"".join(str(len(s)).encode() + s for s in names) + b"D2Ev"
            if symbol not in targets:
                continue
            semicolon = b"" if node.next_sibling and node.next_sibling.type == ";" else b";"
            edits.append((node.start_byte, node.end_byte, b"inline " + match[1] + semicolon))
            qualified = b"::".join(names) + b"::~" + names[-1]
            definitions.append((targets[symbol], b"__attribute__((used)) inline " + qualified + b"() {}\n"))
        if edits:
            for start, end, text in reversed(edits):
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


def section_script(elf, *, anchor_text=False):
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
    previous, end = None, 0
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
        if current != previous and previous is not None:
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
        lines.append(_section_rule(name, alignment) + "".join(f" :p{i}" for i in owners))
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
