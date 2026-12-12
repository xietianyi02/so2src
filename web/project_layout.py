"""Infer translation-unit ownership and materialize a reproducible multi-file project."""

from bisect import bisect_right
from pathlib import PurePosixPath
import json
import re

from rebuild import project_units

from elftools.elf.elffile import ELFFile
from elftools.dwarf.descriptions import describe_form_class
from elftools.dwarf.ranges import BaseAddressEntry
from dwarf_header_gen import attribute, header
from toolchains import recorded_flags

# Private edit-buffer separator. Never passed to a compiler or included in an export.
SEPARATOR = "\n/* --- so2src translation unit --- */\n"
CPP = {0x04, 0x11, 0x19, 0x1a, 0x21, 0x2a, 0x2b}


def ranges(die, dwarf):
    low = attribute(die, "low_pc")
    high = die.attributes.get("DW_AT_high_pc")
    if low is not None and high:
        yield low, high.value if describe_form_class(high.form) == "address" else low + high.value
    if "DW_AT_ranges" in die.attributes:
        base = attribute(die.cu.get_top_DIE(), "low_pc", 0)
        for row in dwarf.range_lists().get_range_list_at_offset(attribute(die, "ranges"), die.cu):
            if isinstance(row, BaseAddressEntry):
                base = row.base_address
            else:
                start = 0 if row.is_absolute else base
                yield start + row.begin_offset, start + row.end_offset


def source_path(name, index, language):
    path = PurePosixPath(name)
    parts = path.parts if not path.is_absolute() and ".." not in path.parts else (path.name,)
    parts = [re.sub(r"[^a-zA-Z0-9_.-]", "_", p).lstrip(".") for p in parts]
    path = PurePosixPath("src", *(p for p in parts if p))
    if path == PurePosixPath("src"):
        path /= f"tu_{index:02}"
    return str(path.with_suffix(".cpp" if language == "c++" else ".c"))


def infer(elf, dwarf, units, language):
    owners, details, spans = {}, {}, []
    if dwarf:
        for cu in dwarf.iter_CUs():
            top = cu.get_top_DIE()
            key = ("DWARF", cu.cu_offset)
            lang = attribute(top, "language")
            name = attribute(top, "name", b"").decode(errors="replace")
            producer = attribute(top, "producer", b"").decode(errors="replace")
            details[key] = (name, "c++" if lang in CPP else "c" if lang in {1, 2, 12, 29, 44} else language, cu, recorded_flags(producer))
            spans.extend((a, b, key) for a, b in ranges(top, dwarf))
            for die in cu.iter_DIEs():
                if die.tag == "DW_TAG_subprogram":
                    spans.extend((a, b, key) for a, b in ranges(die, dwarf))
    # STT_FILE scopes only local symbols. Global symbols appear in a separate
    # tail of .symtab, so never attribute them to the last file in the table.
    anchors = {}
    tab = elf.get_section_by_name(".symtab")
    current = None
    if tab:
        for index, sym in enumerate(tab.iter_symbols()):
            if sym["st_info"]["type"] == "STT_FILE":
                current = ("STT_FILE", index) if sym.name else None
                if current:
                    lang = "c" if sym.name.endswith(".c") else "c++" if sym.name.endswith((".cpp", ".cxx", ".cc")) else language
                    details[current] = (sym.name, lang, None, [])
            elif current and sym["st_info"]["bind"] == "STB_LOCAL" and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                anchors[sym["st_value"]] = current
    # CIE transitions can suggest boundaries when the producer removed symbols.
    # A shared CIE alone does not establish the original file name.
    last_cie = None
    cluster = 0
    for u in units:
        addr = u["address"]
        if u.get("cie") is not None and last_cie is not None and u["cie"] != last_cie:
            cluster += 1
        if u.get("cie") is not None:
            last_cie = u["cie"]
        if u["name"].startswith("_GLOBAL__sub_I_"):
            cluster += 1
        owners[addr] = ("inferred", cluster)
        if addr in anchors:
            owners[addr] = anchors[addr]
    if anchors:
        # Only merge an adjacent, closed component. An unrelated caller at a
        # distant address can import a localized symbol from another object.
        addresses = [u["address"] for u in units]
        known = set(addresses)
        neighbors = {a:set() for a in addresses}
        for u in units:
            for target in known.intersection(u.get("directTargets", ())):
                neighbors[u["address"]].add(target)
                neighbors[target].add(u["address"])
        groups = []
        for addr in addresses:
            if not groups or groups[-1][-1] not in neighbors[addr]:
                groups.append([])
            groups[-1].append(addr)
        for group in groups:
            files = {anchors[a] for a in group if a in anchors}
            if len(files) == 1 and all(neighbors[a].issubset(group) for a in group):
                key, = files
                owners.update((a,key) for a in group)

    if not spans and not anchors and any(u.get("origin") == "control-flow" for u in units):
        # Without unwind information, keep a directly reached hidden callee with
        # its caller. Connected components are provisional file boundaries.
        parent = {a: a for a in owners}
        def root(addr):
            while parent[addr] != addr:
                parent[addr] = parent[parent[addr]]
                addr = parent[addr]
            return addr
        for u in units:
            for target in u.get("directTargets", ()):
                if target in parent:
                    parent[root(target)] = root(u["address"])
        for addr in owners:
            owners[addr] = ("references", root(addr))
    # Each function belongs to at most one CU. Avoid a linear scan of all DIEs per function.
    addresses = [u["address"] for u in units]
    for lo, hi, key in sorted(spans, key=lambda s: s[0] - s[1]):
        for addr in addresses[bisect_right(addresses, lo-1):bisect_right(addresses, hi-1)]:
            owners[addr] = key
    # Compiler-emitted startup routines often have no DWARF PC range.
    # The local STT_FILE anchor can still identify the unique owning CU.
    dwarf_files = {}
    for key,(name, _, cu, _) in details.items():
        if cu:
            dwarf_files.setdefault(PurePosixPath(name).name, []).append(key)
    for addr,key in owners.items():
        if key[0] == "STT_FILE":
            matches = dwarf_files.get(PurePosixPath(details[key][0]).name, [])
            if len(matches) == 1:
                owners[addr] = matches[0]
    by_address = {u["address"]: u for u in units}
    for caller in units:
        for target in caller.get("directTargets", ()):
            callee = by_address.get(target)
            if callee and owners[target] != owners[caller["address"]] and callee.get("local"):
                # LLD localizes hidden globals in the final DSO. A cross-CU call
                # still needs a link-visible definition in the recovered object.
                callee.update(local=False, hidden=True)
    grouped = {}
    for unit in units:
        grouped.setdefault(owners[unit["address"]], []).append(unit)
    result, used = [], set()
    for i, (key, funcs) in enumerate(grouped.items()):
        name, lang, cu, flags = details.get(key, ("", language, None, []))
        path = source_path(name, i, lang)
        if path in used:
            path = str(PurePosixPath(path).with_suffix("")) + f"_{i}" + PurePosixPath(path).suffix
        while path in used:
            path = str(PurePosixPath(path).with_suffix("")) + "_2" + PurePosixPath(path).suffix
        used.add(path)
        contents, skipped = header(cu)
        result.append(dict(source=path, language=lang, flags=flags, evidence=key[0], originalFile=name,
                           header=f"include/tu_{i:02}.h", headerText=contents, unsupportedTypes=skipped,
                           initializersOnly=bool(funcs and all(u["name"].startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init"))
                                                               for u in funcs)),
                           object=f"unit_{i:02}.o", cuOffset=cu.cu_offset if cu else None, addresses=[u["address"] for u in funcs]))
    return result


def dependency_types(plan, paths, original=None):
    """Attach independently named DWARF declarations from resolved direct DT_NEEDED libraries."""
    if not plan:
        return
    headers, evidence, exported = {}, [], {}
    for n, path in enumerate(paths):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            if not elf.has_dwarf_info(strict=True) or elf["e_machine"] != "EM_X86_64":
                continue
            chunks = []
            skipped = []
            for cu in elf.get_dwarf_info(follow_links=False).iter_CUs():
                source, unknown = header(cu, prefix=f"so2src_dep{n}_", exported=exported)
                if source != "#pragma once\n":
                    chunks.append(source.removeprefix("#pragma once\n"))
                skipped.extend(unknown)
        if chunks:
            name = f"include/dep_{n:02}.h"
            headers[name] = "#pragma once\n" + "\n".join(chunks)
        if chunks or skipped:
            evidence.append(dict(library=path.name, unsupportedTypes=skipped))
    if original and exported:
        with original.open("rb") as stream:
            elf = ELFFile(stream)
            if elf.has_dwarf_info(strict=True):
                dwarf = elf.get_dwarf_info(follow_links=False)
                for tu in plan:
                    if tu.get("cuOffset") is not None:
                        cu = dwarf.get_CU_at(tu["cuOffset"])
                        text, tu["unsupportedTypes"] = header(cu, external=exported)
                        declarations = [PurePosixPath(n).name for n in tu.get("extraHeaders", ())
                                        if PurePosixPath(n).name.startswith("so2src_factory_")]
                        prefix = "".join(f'#include "{n}"\n' for n in declarations)
                        tu["headerText"] = text.replace("#pragma once\n","#pragma once\n"+prefix,1)
    if headers:
        includes = "".join(f'#include "{PurePosixPath(name).name}"\n' for name in headers)
        for tu in plan:
            tu["headerText"] = tu["headerText"].replace("#pragma once\n", "#pragma once\n" + includes, 1)
        plan[0].setdefault("extraHeaders", {}).update(headers)
    if evidence:
        plan[0]["dependencyTypes"] = evidence


def parts(source, plan):
    texts = source.split(SEPARATOR)
    if len(texts) != len(plan):
        raise ValueError("编译单元数与工程清单不一致")
    return texts


def source_policy(plan):
    headers = {str(PurePosixPath(n).relative_to("include")) for u in plan for n in
               [u["header"], *u.get("extraHeaders", ())]}
    return dict(controlled_headers=headers, data_sections=plan[0].get("dataSections") if plan else None)


def draft(folder):
    plan = project_units(folder)
    if not plan:  # Runs checkpointed before project-based source generation.
        return (folder / "candidate.c").read_bytes()
    texts = []
    for unit in plan:
        contents = (folder / unit["source"]).read_text()
        include = f'#include "{PurePosixPath(unit["header"]).name}"\n'
        if unit.get("explicitHeader"):
            texts.append(contents)
            continue
        if not contents.startswith(include):
            raise ValueError("工程源文件缺少登记的头文件 " + unit["source"])
        texts.append(contents[len(include):])
    return SEPARATOR.join(texts).encode()


def materialize(folder, source, plan):
    if not plan:
        (folder / "candidate.c").write_text(source)
        return
    explicit = {}
    for unit, body in zip(plan, parts(source, plan), strict=True):
        path, hdr = folder / unit["source"], folder / unit["header"]
        path.parent.mkdir(parents=True, exist_ok=True)
        hdr.parent.mkdir(exist_ok=True)
        hdr.write_text(unit["headerText"])
        leading = re.match(r'\s*(?:(?://[^\n]*\n|/\*.*?\*/)\s*)*#\s*include\s*"([^"]+)"', body, re.S)
        explicit[unit["source"]] = bool(leading and leading[1] == hdr.name)
        path.write_text(body if explicit[unit["source"]] else f'#include "{hdr.name}"\n' + body)
    manifest = {"units": []}
    for tu in plan:
        row = {k: v for k, v in tu.items() if k != "headerText"}
        row["explicitHeader"] = explicit[tu["source"]]
        if "extraHeaders" in tu:
            for name, contents in tu["extraHeaders"].items():
                (folder / name).write_text(contents)
            row["extraHeaders"] = list(tu["extraHeaders"])
        manifest["units"].append(row)
    (folder / "project.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2))


def inputs(plan):
    return [path for tu in plan for path in (tu["source"], tu["header"], *tu.get("extraHeaders", ()))]


def cmake(plan, auxiliary=()):
    files = ["build.sh", *inputs(plan), *auxiliary]
    lines = ["cmake_minimum_required(VERSION 3.16)", "project(recovered NONE)",
             "set(inputs " + " ".join(files) + ")", "foreach(input IN LISTS inputs)",
             '  configure_file("${input}" "${CMAKE_CURRENT_BINARY_DIR}/project/${input}" COPYONLY)',
             "endforeach()"]
    extra = " ".join([*(name for tu in plan for name in tu.get("extraHeaders", ())), *auxiliary])
    for tu in plan:
        obj = tu["object"]
        lines.extend([f"add_custom_command(OUTPUT project/{obj}",
                      f'  COMMAND sh "${{CMAKE_CURRENT_BINARY_DIR}}/project/build.sh" {obj}',
                      f'  DEPENDS build.sh {tu["source"]} {tu["header"]} {extra}'.rstrip(), "  VERBATIM)"])
    objects = " ".join("project/" + tu["object"] for tu in plan)
    lines.extend(["add_custom_command(OUTPUT candidate.so",
                  '  COMMAND sh "${CMAKE_CURRENT_BINARY_DIR}/project/build.sh" link',
                  '  COMMAND "${CMAKE_COMMAND}" -E copy "${CMAKE_CURRENT_BINARY_DIR}/project/candidate.so" candidate.so',
                  "  DEPENDS build.sh " + objects, "  VERBATIM)", "add_custom_target(recovered ALL DEPENDS candidate.so)"])
    return "\n".join(lines) + "\n"
