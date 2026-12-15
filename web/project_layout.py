"""Infer translation-unit ownership and materialize a reproducible multi-file project."""

from bisect import bisect_right
from contextlib import closing, nullcontext
from hashlib import file_digest, sha256
import difflib
from pathlib import Path, PurePosixPath
import json
import re
import sqlite3

from rebuild import project_units, valid_input

import elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.descriptions import describe_form_class
from elftools.dwarf.ranges import BaseAddressEntry
from dwarf_header_gen import attribute, header
from forensics import source_paths, streaming
from forensics.capacity import BatchCache
from toolchains import recorded_flags

Snapshot = dict[str, bytes]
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
    relative = source_paths.relative_file(name) or source_paths.relative_file(PurePosixPath(name).name)
    path = PurePosixPath(relative or f"tu_{index:02}")
    if len(path.parts) == 1 or path.parts[0] != "src":
        path = "src" / path
    return str(path.with_suffix(".cpp" if language == "c++" else ".c"))


def infer(elf, dwarf, units, language, spans, *, defer_headers=False, progress=streaming.quiet):
    owners, details = {}, {}
    if dwarf:
        for cu in dwarf.iter_CUs():
            top = cu.get_top_DIE()
            key = ("DWARF", cu.cu_offset)
            lang = attribute(top, "language")
            name = attribute(top, "name", b"").decode(errors="replace")
            producer = attribute(top, "producer", b"").decode(errors="replace")
            details[key] = (name, "c++" if lang in CPP else "c" if lang in {1, 2, 12, 29, 44} else language, cu, recorded_flags(producer))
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
    for u in streaming.tracked(units, progress, "匹配函数所属文件"):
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
            members = set(group)
            if len(files) == 1 and all(neighbors[a].issubset(members) for a in group):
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
    result, names = [], source_paths.Names()
    for i, (key, funcs) in enumerate(streaming.tracked(grouped.items(), progress, "整理编译单元", "个编译单元")):
        name, lang, cu, flags = details.get(key, ("", language, None, []))
        directory = attribute(cu.get_top_DIE(), "comp_dir", b"").decode(errors="replace") if cu else ""
        original = source_paths.relative_file(name, directory)
        path = names.reserve(source_path(original or name, i, lang))
        types = names.reserve(f"include/so2src_types_{PurePosixPath(path).stem}.h")
        contents, skipped = header(streaming.detached(cu) if cu and not defer_headers else None)
        result.append(dict(source=path, language=lang, flags=flags, evidence=key[0], originalFile=name,
                           originalPath=original, headerOrigins={}, header=types,
                           headerText=contents, unsupportedTypes=skipped,
                           initializersOnly=bool(funcs and all(u["name"].startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init"))
                                                               for u in funcs)),
                           object=f"unit_{i:02}.o", cuOffset=cu.cu_offset if cu else None, addresses=[u["address"] for u in funcs]))
    return result


def _definitions(elf):
    """Source-level declaration repair may use only unique, actually defined functions."""
    lookup = {}
    for name in (".symtab", ".dynsym"):
        table = elf.get_section_by_name(name)
        if table:
            for symbol in table.iter_symbols():
                if symbol["st_info"]["type"] == "STT_FUNC" and type(symbol["st_shndx"]) is int:
                    lookup.setdefault(symbol.name, set()).add(symbol["st_value"])
    return {name: next(iter(addresses)) for name, addresses in lookup.items() if len(addresses) == 1}


def _data_bindings(elf):
    """Resolve imported C++ static data, including initial-exec TLS."""
    from forensics import itanium

    dynamic = elf.get_section_by_name(".dynsym")
    if not dynamic or elf["e_machine"] != "EM_X86_64":
        return {}
    symbols = list(dynamic.iter_symbols())
    undefined = {s.name: s for s in symbols if s["st_shndx"] == "SHN_UNDEF" and s.name}
    names = {n for n, sym in undefined.items()
             if n.startswith("_Z") and sym["st_info"]["type"] in ("STT_TLS", "STT_OBJECT", "STT_NOTYPE")}
    if not names:
        return {}
    slots = {}
    for section in elf.iter_sections():
        if section["sh_type"] != "SHT_RELA" or elf.get_section(section["sh_link"]).name != ".dynsym":
            continue
        for rel in section.iter_relocations():
            idx = rel["r_info_sym"]
            if idx >= len(symbols) or symbols[idx].name not in names:
                continue
            slots.setdefault(symbols[idx].name, set()).add(rel["r_info_type"])
    result = {}
    trees, _ = itanium.parse({k for k, v in slots.items() if v == {18} or v == {6}})
    for symbol, tree in trees.items():
        path = itanium.qualified(tree)
        # R_X86_64_TPOFF64. Never infer a static offset or materialize
        # the descriptor. The target compiler and loader own both.
        if not path:
            continue
        if slots.get(symbol) == {6} and undefined[symbol]["st_info"]["type"] != "STT_TLS":
            result[path] = dict(symbol=symbol, model="global") if path not in result else None
            continue
        if slots.get(symbol) != {18} or undefined[symbol]["st_info"]["type"] != "STT_TLS":
            continue
        wrapper = "_ZTH" + symbol[2:]
        hook = undefined.get(wrapper)
        if hook and hook["st_info"]["bind"] != "STB_WEAK":
            continue
        binding = dict(symbol=symbol, model="initial-exec", initializer=wrapper if hook else None)
        if path in result:
            binding = None
        result[path] = binding
    return {k: v for k, v in result.items() if v}


def target_layout(plan, path, profile, *, pending=None, progress=streaming.quiet, work=None, snapshot=None, cache_dir=None):
    """Render a target-specific header and a separate, addressable probe inventory."""
    declarations = {}
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if not elf.has_dwarf_info(strict=True):
            return declarations
        dwarf = elf.get_dwarf_info(follow_links=False)
        defined = _definitions(elf)
        bindings = _data_bindings(elf)
        from forensics.layout_pipeline import render
        return render(plan, dwarf, profile, defined, bindings, pending, progress,
                      work=work, snapshot=snapshot, path=path, cache_dir=cache_dir)


def complete_headers(plan, pending, declarations, graph):
    """Bind public headers to the ordinary preamble or to a proved startup, before freezing inputs."""
    nodes = graph["entities"]
    effects, other = {}, set()
    for edge in graph["edges"]:
        provider = edge["from"]
        if edge["kind"] == "initializer-effect" and edge["confidence"] == "confirmed":
            effects.setdefault(provider, set()).add(edge["to"])
        else:
            other.add(provider)
    for tu in plan:
        file = tu["source"]
        draft = pending.get(file)
        if not draft:
            continue
        suffix = draft["suffix"]
        if not tu["headerText"].endswith(suffix):
            raise ValueError("generated header preamble changed before publication")
        preamble = tu["headerText"].removesuffix(suffix)
        for name, providers in draft["includes"].items():
            owners = set().union(*(effects.get(p, set()) for p in providers))
            if (not tu.get("initializersOnly") and len(owners) == 1 and not other.intersection(providers)
                    and all(p in effects for p in providers)):
                owner = nodes[next(iter(owners))]
                if owner["tu"] == file:
                    declarations[file].setdefault("startupHeaders", {}).setdefault(owner["key"], []).append(name)
                    continue
            preamble += f"#include <{name}>\n"
        tu["headerText"] = preamble + suffix


def shared_inline_headers(plan, declarations, evidence, names):
    """Reserve a common source header, without merging the CUs or their proofs.

    A matching project path or linkage name alone cannot certify a shared
    origin. Require the same DWARF 5 file checksum, source location, external
    linkage, language and compiler options. Keep each concrete inline instance.
    """
    by_cu = {tu["cuOffset"]: tu for tu in plan if tu["language"] == "c++" and tu.get("cuOffset") is not None}
    if len(by_cu) < 2:
        return
    groups = {}
    for key, node in evidence.get("inlineDefinitions", {}).items():
        tu = by_cu.get(node["declaration"]["cu"])
        if (not tu or node["origin"] != "project" or not node.get("external")
                or not all(node.get(k) for k in ("file", "fileMD5", "line", "qualified", "linkage"))):
            continue
        witness = [node[k] for k in ("file", "fileMD5", "line", "qualified", "linkage", "role")]
        identity = sha256(json.dumps([*witness, tu["flags"]], ensure_ascii=True).encode()).hexdigest()
        groups.setdefault(identity, []).append((tu, "inline:" + key, node))
    for users in groups.values():
        if len({tu["source"] for tu, _, _ in users}) < 2:
            continue
        paths = {node.get("projectPath") for _, _, node in users}
        path = paths.pop() if len(paths) == 1 else None
        origin = source_paths.header_origin(path, [node["line"] for _, _, node in users], "inline")
        name = names.header(origin, "inline.hpp")
        for tu, provider, _ in users:
            tu.setdefault("extraHeaders", {})[name] = "#pragma once\n"
            tu.setdefault("headerOrigins", {})[name] = origin
            declarations[tu["source"]].setdefault("sharedInlines", {})[provider] = name


def _dependency_units(stream, elf, prefix, db, progress):
    cache = None
    if db is not None:
        stream.seek(0)
        fingerprint = file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        # The prefix is part of emitted type names. Bump the schema when
        # changing dependency header generation or exported type semantics.
        cache = BatchCache(db, ["dependency-types-v1", fingerprint, prefix, elftools.__version__])
    dwarf = elf.get_dwarf_info(follow_links=False)
    total = dwarf.debug_info_sec.size if dwarf.has_debug_info else 0
    completed = restored = 0
    progress("分析链接依赖", 0, total, "字节", dependency=Path(stream.name).name)
    for cu in streaming.compilation_units(dwarf):
        key = cache.key(cu.cu_offset) if cache else None
        row = cache.read(key) if cache else None
        if row is None:
            exports = {}
            source, unknown = header(cu, prefix=prefix, exported=exports)
            if cache:
                cache.save(key, (source, unknown, exports))
        else:
            source, unknown, specs = row
            exports = {name: tuple(spec) for name, spec in specs.items()}
            restored += cu.size
        completed += cu.size
        progress("分析链接依赖", completed, total, "字节", restored=restored,
                 dependency=Path(stream.name).name)
        yield source, unknown, exports


def dependency_types(plan, paths, original=None, *, profile=None, declarations=None, pending=None,
                     progress=streaming.quiet, work=None, cache_dir=None):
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
            connection = (closing(sqlite3.connect(cache_dir / "dependency-types.sqlite", timeout=30))
                          if cache_dir else nullcontext())
            with connection as db:
                for source, unknown, exports in _dependency_units(stream, elf, f"so2src_dep{n}_", db, progress):
                    exported.update(exports)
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
                defined = _definitions(elf)
                bindings = _data_bindings(elf)
                if profile:
                    from forensics.layout_pipeline import render
                    manifests = render(plan, dwarf, profile, defined, bindings, pending, progress, work=work, external=exported, path=original)
                    if declarations is not None:
                        declarations.update(manifests)
                else:
                    for tu in plan:
                        if tu.get("cuOffset") is not None:
                            cu = streaming.detached(dwarf.get_CU_at(tu["cuOffset"]))
                            tu["headerText"], tu["unsupportedTypes"] = header(cu, external=exported)
    if headers:
        includes = "".join(f'#include "{PurePosixPath(name).name}"\n' for name in headers)
        for tu in plan:
            tu["headerText"] = tu["headerText"].replace("#pragma once\n", "#pragma once\n" + includes, 1)
        plan[0].setdefault("extraHeaders", {}).update(headers)
    if evidence:
        plan[0]["dependencyTypes"] = evidence


def _path(name):
    if (not isinstance(name, str) or "\\" in name or "\0" in name
            or not valid_input(name) or PurePosixPath(name).suffix not in {".c", ".cpp", ".h", ".hpp"}):
        raise ValueError(f"无效的工程路径 {name!r}")
    return name


def _checked_file(folder, name):
    path = folder / _path(name)
    if path.resolve() != folder.resolve() / name:
        raise ValueError("工程文件不能经过符号链接 " + name)
    return path


def paths(plan):
    names = [tu["source"] for tu in plan] or ["candidate.c"]
    if any(not _path(name).endswith((".c", ".cpp")) for name in names):
        raise ValueError("无效的编译单元路径")
    if len(names) != len(set(names)):
        raise ValueError("编译单元路径重复")
    return [_path(n) for n in names]


def inputs(plan):
    names = paths(plan)
    for tu in plan:
        for name in (tu["header"], *tu.get("extraHeaders", ())):
            if not _path(name).startswith("include/") or not name.endswith((".h", ".hpp")):
                raise ValueError("头文件必须位于 include/ " + name)
            if name not in names:
                names.append(name)
    return names


def include(tu):
    return f'#include "{PurePosixPath(tu["header"]).relative_to("include")}"\n'.encode()


def leading_header(body):
    match = re.match(rb'\s*(?:(?://[^\n]*\n|/\*.*?\*/)\s*)*#\s*include\s*"([^"]+)"', body, re.S)
    return match[1].decode() if match else None


def _bytes(text):
    if isinstance(text, str):
        return text.encode()
    if not isinstance(text, bytes):
        raise TypeError("工程文件需要 UTF-8 字节")
    text.decode()
    return text


def headers(plan):
    result = {}
    for tu in plan:
        for key, value in [(tu["header"], tu["headerText"]), *tu.get("extraHeaders", {}).items()]:
            data = _bytes(value)
            if result.setdefault(_path(key), data) != data:
                raise ValueError("同一头文件有冲突内容 " + key)
    return result


def snapshot(plan, bodies) -> Snapshot:
    """Assemble new TUs once. Thereafter offsets refer to the exact bytes compiled."""
    inputs(plan)
    source = headers(plan)
    for name, body in zip(paths(plan), bodies, strict=True):
        source[name] = _bytes(body)
    for tu in plan:
        name = tu["source"]
        header = str(PurePosixPath(tu["header"]).relative_to("include"))
        if leading_header(source[name]) != header:
            source[name] = include(tu) + source[name]
    return source


def texts(source: Snapshot, plan):
    return [source[name].decode() for name in paths(plan)]


def replace_sources(source: Snapshot, plan, bodies) -> Snapshot:
    """Apply per-TU transformations without regenerating any project header."""
    return {**source, **{name: _bytes(body) for name, body in zip(paths(plan), bodies, strict=True)}}


def versions(source: Snapshot):
    return {_path(name): sha256(data).hexdigest() for name, data in source.items()}


def fingerprint(source: Snapshot):
    return sha256(json.dumps(versions(source), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def diff(previous: Snapshot, source: Snapshot, turn):
    return "".join(
        line for name in sorted(previous.keys() | source.keys())
        for line in difflib.unified_diff(
            previous.get(name, b"").decode().splitlines(True), source.get(name, b"").decode().splitlines(True),
            fromfile=f"r{turn-1}/{name}", tofile=f"r{turn}/{name}")
    )


def load_legacy_snapshot(data, plan, *, order=None, digests=None) -> Snapshot:
    """One-way import of a pre-project checkpoint. Never guess unlabelled TU order."""
    separator = b"\n/* --- so2src translation unit --- */\n"
    if isinstance(plan, Path):
        root = plan.parent if plan.name == "project.json" else plan
        project = project_units(root)
        inputs(project)
        plan = [dict(tu, headerText=_checked_file(root, tu["header"]).read_bytes(),
                     extraHeaders={k: _checked_file(root, k).read_bytes() for k in tu.get("extraHeaders", ())})
                for tu in project]
    parts = _bytes(data).split(separator)
    names = paths(plan)
    if len(parts) != len(names):
        raise ValueError("编译单元数与工程清单不一致")
    if order is not None and list(order) != names:
        raise ValueError("编译单元路径顺序不符")
    owned = {str(PurePosixPath(tu["header"]).relative_to("include")) for tu in plan}
    for tu, body in zip(plan, parts):
        expected = str(PurePosixPath(tu["header"]).relative_to("include"))
        actual = leading_header(body)
        if actual != expected:
            # Old drafts could omit an implicitly inserted header. A second
            # independent order witness is necessary for multiple such units.
            if (actual in owned or tu.get("explicitHeader")
                    or (len(plan) > 1 and order is None and not digests)):
                raise ValueError("旧草稿头文件前缀或单元顺序不符 " + tu["source"])
    result = snapshot(plan, parts)
    if digests is not None:
        actual = versions(result)
        if not set(names) <= digests.keys() or any(actual.get(k) != v for k, v in digests.items()):
            raise ValueError("旧草稿文件摘要不符")
    return result


def source_policy(plan):
    headers = {str(PurePosixPath(n).relative_to("include")) for u in plan for n in
               [u["header"], *u.get("extraHeaders", ())]}
    return dict(controlled_headers=headers, data_sections=plan[0].get("dataSections") if plan else None)


def draft(folder, *, legacy_plan=()) -> Snapshot:
    plan = project_units(folder)
    if plan and (folder / "candidate.c").is_file() and not any(
            _checked_file(folder, n).exists() for n in paths(plan)):
        return load_legacy_snapshot(_checked_file(folder, "candidate.c").read_bytes(), folder)
    if not plan and legacy_plan:
        return load_legacy_snapshot(_checked_file(folder, "candidate.c").read_bytes(), legacy_plan)
    source = {n: _bytes(_checked_file(folder, n).read_bytes()) for n in inputs(plan)}
    for tu in plan:
        if not tu.get("explicitHeader") and not source[tu["source"]].startswith(include(tu)):
            raise ValueError("工程源文件缺少登记的头文件 " + tu["source"])
    return source


def materialize(folder, source: Snapshot, plan):
    names = inputs(plan)
    if not isinstance(source, dict) or set(names) != source.keys():
        raise ValueError("快照文件与工程清单不一致")
    files = {n: _checked_file(folder, n) for n in names}
    if (folder / "project.json").is_symlink():
        raise ValueError("工程清单不能是符号链接")
    for data in source.values():
        if not isinstance(data, bytes):
            raise TypeError("工程快照必须逐文件保存字节")
        data.decode()
    for name, path in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source[name])
    if not plan:
        return
    manifest = {"units": []}
    for tu in plan:
        row = {k: v for k, v in tu.items() if k != "headerText"}
        row["explicitHeader"] = True
        if "extraHeaders" in tu:
            row["extraHeaders"] = list(tu["extraHeaders"])
        manifest["units"].append(row)
    (folder / "project.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2))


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
