"""Restore ABI names for a method where a C alias left a local vtable relocation."""
from collections import defaultdict

from elftools.common.exceptions import DWARFError, ELFError
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_RELOC_TYPE_x64 as RELOC
from elftools.elf.relocation import RelocationSection

import clang_frontend
from permuter import parameter_records
from permuter.ast_edits import apply, attribute, children, only, span, terminated


def _witness(entities, file, name, *, pointer=False):
    return only([n for n in entities.values() if n["kind"] == "TypeNode" and n.get("tu") == file
                 and n.get("qualified") == name and n.get("origin") != "system"
                 and (n.get("layout") == "dwarf-exact" or (pointer and n.get("declaration")))
                 and not n.get("templateArguments")])


def _forward(job, tu, declarations, qualified, additions, checks):
    """Only insert a nested forward declaration into its exact project-owned parent."""
    owner, _, name = qualified.rpartition("::")
    if not all(n.isascii() and n.isidentifier() for n in qualified.split("::")):
        return False
    file = tu["source"]
    record = only([r for r in job.facts.get("records", {}).values()
                   if r["tu"] == file and r["qualified"] == owner and r["span"]])
    if not record or record["file"] not in (tu["header"], *tu.get("editableHeaders", ())):
        return False
    data = job.raw[record["file"]]
    parent = _witness(job.graph["entities"], file, owner)
    nested = _witness(job.graph["entities"], file, qualified, pointer=True)
    if (not parent or parent["size"] != record["size"] or not nested
            or nested["cu"] != parent["cu"] or nested["namespace"] != parent["namespace"]):
        return False
    with job.original.open("rb") as stream:
        dwarf = ELFFile(stream).get_dwarf_info()
        child = dwarf.get_DIE_from_refaddr(nested["die"])
        if child.get_parent().offset != parent["die"] or child.tag != nested["tag"]:
            return False
    lo, stop = record["span"]
    node = only([n for n, path in declarations if path == record["file"] and n.get("kind") == "CXXRecordDecl"
                 and n.get("completeDefinition") and n["range"]["begin"]["offset"] == lo
                 and n["range"]["end"]["offset"] + n["range"]["end"]["tokLen"] == stop])
    if not node or node.get("name") != record["name"]:
        return False
    end = node["range"]["end"]["offset"]
    existing = [c for c in children(node) if c.get("name") == name]
    if existing:
        if any(c["kind"] != "CXXRecordDecl" for c in existing):
            return False
    else:
        access = node.get("tagUsed") in ("struct", "union")
        for c in children(node):
            if c.get("kind") == "AccessSpecDecl":
                access = c.get("access") == "public"
        tag = {"DW_TAG_class_type": "class", "DW_TAG_structure_type": "struct",
               "DW_TAG_union_type": "union"}.get(nested["tag"])
        if not tag or not access or data[end:stop] != b"}":
            return False
        additions[record["file"], end].add(f"    {tag} {name};\n".encode())
    checks[owner] = dict(qualified=owner, record=record["id"], size=record["size"], kind=record["kind"],
                         alignment=parent.get("alignment") or record["align"], offsets={},
                         ownerDIE=parent["die"], nestedDIE=nested["die"])
    return True


def _parameters(job, tu, signature, body, target):
    """Join original DIE identities to actual canonical parameters, never to their source spelling."""
    actual = parameter_records.read(job.prior, tu, job.built, target)
    params = [p for p in signature["parameters"] if not p.get("artificial")]
    if (not actual or actual["offset"] != body.get("loc", {}).get("offset")
            or actual["qualified"] != signature.get("qualified") or len(actual["parameters"]) != len(params)):
        return
    result = {}
    for wanted, found in zip(params, actual["parameters"], strict=True):
        if not found or wanted.get("name") == found["name"]:
            continue
        name = found["name"]
        mods = [m for m in wanted["modifiers"] if m != "typedef"]
        record = _witness(job.graph["entities"], tu["source"], wanted["name"], pointer=True)
        if (not name.isascii() or not name.isidentifier() or not found["opaque"] or not wanted["indirect"]
                or not record or record["id"] != wanted.get("record") or found["file"] != tu["source"]
                or not mods or found["mode"] != mods[0] or sorted(found["qualifiers"]) != sorted(mods[1:])):
            return
        site = dict(offset=found["offset"], qualified=record["qualified"], record=record["id"])
        if result.setdefault(name, site) != site:
            return
    return result


def _proposal(job, tu, declarations, roots, export, target, signature):
    file = tu["source"]
    raw = job.raw[file]
    local = [n for n, path in declarations if path == file]
    methods = [n for n in local if n["kind"] == "CXXMethodDecl" and n.get("mangledName") == target]
    bodies = [m for m in methods if any(c.get("kind") == "CompoundStmt" for c in children(m))]
    body = only(bodies)
    if not body:
        return
    aliases = [n for n in local if n.get("kind") == "FunctionDecl" and n.get("mangledName") == export
               and (attribute(n, "AliasAttr") or {}).get("aliasee") == target]
    alias = only(aliases)
    if not alias or not (bounds := span(alias, 0, raw)):
        return
    wrapper = only([n for n in local if n.get("kind") == "LinkageSpecDecl"
                    and any(c is alias for c in children(n))])
    if wrapper and not wrapper.get("hasBraces"):
        bounds = span(wrapper, 0, raw)
        if not bounds or bounds[1] != span(alias, 0, raw)[1]:
            return
    if not (stop := terminated(bounds[1], raw)):
        return
    edits, additions, checks = defaultdict(list), defaultdict(set), {}
    edits[file].append((bounds[0], stop, b""))
    # Clang supplies the explicit attribute range; inheritance never creates another write.
    public = False
    for decl in methods:
        attr = attribute(decl, "VisibilityAttr")
        if not attr:
            continue
        location = span(attr, 0, raw)
        if attr.get("visibility") != "hidden" or not location:
            return
        edits[file].append((*location, b'visibility("default")'))
        public = True
    if not public or not (types := _parameters(job, tu, signature, body, target)):
        return
    for name, site in types.items():
        desired = site["qualified"]
        fwd = only([n for n in local if n.get("kind") == "CXXRecordDecl" and n.get("name") == name
                    and not n.get("isImplicit")])
        if (not fwd or fwd.get("loc", {}).get("offset") != site["offset"]
                or fwd.get("completeDefinition") or not (where := span(fwd, 0, raw))
                or not any(fwd is n for root in roots for n in children(root))
                or not terminated(where[1], raw)
                or not _forward(job, tu, declarations, desired, additions, checks)):
            return
        edits[file].append((*where, f"using {name} = {desired}".encode()))
    for (path, pos), text in additions.items():
        edits[path].append((pos, pos, b"".join(sorted(text))))
    updated = dict(job.raw)
    for path, changes in edits.items():
        result = apply(updated[path], changes)
        if not result:
            return
        updated[path] = result
    return updated, dict(file=file, export=export, previous=target, types=types,
                         constraints=list(checks.values()))


def _slots(path, export, *, relative):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".dynsym")
        if not symbols or elf["e_machine"] != "EM_X86_64":
            return set()
        symbol = only(symbols.get_symbol_by_name(export) or ())
        if (not symbol or symbol["st_info"]["type"] != "STT_FUNC" or not symbol["st_size"]
                or not isinstance(symbol["st_shndx"], int) or symbol["st_other"]["visibility"] != "STV_DEFAULT"):
            return set()
        result = set()
        data = [s for s in elf.iter_sections() if s["sh_flags"] & SH_FLAGS.SHF_ALLOC
                and not s["sh_flags"] & SH_FLAGS.SHF_EXECINSTR and s["sh_type"] == "SHT_PROGBITS"]
        for table in elf.iter_sections():
            if (not isinstance(table, RelocationSection) or not table["sh_flags"] & SH_FLAGS.SHF_ALLOC
                    or not table.is_RELA() or elf.get_section(table["sh_link"]).name != ".dynsym"):
                continue
            for r in table.iter_relocations():
                if relative:
                    if (r["r_info_type"] != RELOC["R_X86_64_RELATIVE"] or r["r_info_sym"]
                            or r["r_addend"] != symbol["st_value"]):
                        continue
                elif (r["r_info_type"] != RELOC["R_X86_64_64"] or r["r_addend"]
                      or symbols.get_symbol(r["r_info_sym"]).name != export):
                    continue
                site = r["r_offset"]
                section = only([s for s in data if 0 <= site - s["sh_addr"] <= s["sh_size"] - elf.elfclass // 8])
                if section:
                    result.add((section.name, site))
        return result


def confirm(folder, profile, tu, proof, report):
    if not report["abiEqual"] or not report["dataChecks"]["compatible"]:
        raise ValueError("incomplete-dynamic-repair")
    name = proof["export"]
    roots = clang_frontend.tree(folder, tu, profile)
    methods = [n for n, file in clang_frontend.declaration_files(roots, {"CXXMethodDecl"})
               if file == tu["source"] and n.get("mangledName") == name
               and any(c.get("kind") == "CompoundStmt" for c in children(n))]
    if not only(methods):
        raise ValueError("missing-revised-method")
    slots = _slots(folder / "candidate.so", name, relative=False)
    if not all(tuple(slot) in slots for slot in proof["slots"]):
        raise ValueError("unresolved-dynamic-reference")


def proposals(job, old, new):
    if not job.facts or job.previous["dataChecks"]["relocationsEqual"]:
        return
    wanted = {name for _, name in old["order"].get(".text", ())}
    for group in new["aliases"]:
        export = only(set(group) & wanted)
        target = only(set(group) - wanted)
        if not export or not target:
            continue
        fn = only([r for r in job.graph["entities"].values() if r["kind"] == "FuncNode"
                   and r.get("name") == export and not r.get("external")])
        signature = fn and fn.get("signature")
        if (not signature or signature.get("linkage") != export or signature.get("variadic")
                or not signature.get("parameters")):
            continue
        slots = _slots(job.original, export, relative=False) & _slots(
            job.prior / "candidate.so", export, relative=True)
        if not slots:
            continue
        for tu in job.project:
            if tu["language"] != "c++" or tu["source"] != fn["tu"]:
                continue
            roots = clang_frontend.tree(job.prior, tu, job.built)
            kinds = {"CXXRecordDecl", "CXXMethodDecl", "FunctionDecl", "LinkageSpecDecl"}
            declarations = list(clang_frontend.declaration_files(roots, kinds))
            try:
                result = _proposal(job, tu, declarations, roots, export, target, signature)
            except (DWARFError, ELFError, KeyError, ValueError, OSError):
                continue
            if result:
                source, proof = result
                yield tu, source, dict(proof, slots=[list(slot) for slot in sorted(slots)])
