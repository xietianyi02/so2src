"""Read emitted startup slots. Only the optional synthetic registration can be omitted."""
from collections import defaultdict
from pathlib import Path

from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_RELOC_TYPE_x64

from obj_verify import Image
import rebuild
from verifier import static_init
import verify_boundaries


def slots(path, *, complete=False):
    """Resolve aligned ET_REL registrations to function spans, including aliases."""
    with path.open("rb") as stream:
        image = Image(ELFFile(stream))
        if image.linked:
            raise ValueError("expected relocatable startup input")
        width = image.elf.elfclass // 8
        names = defaultdict(lambda: defaultdict(list))
        for name, bodies in image.functions.items():
            for span in bodies:
                names[span[:2]][span].append(name)
        result = []
        for index, section in enumerate(image.sections):
            if section["sh_type"] != "SHT_INIT_ARRAY":
                continue
            size = section["sh_size"]
            if complete and (size % width or set(image.relocations[index]) != set(range(0, size, width))):
                raise ValueError("incomplete startup relocation table")
            for offset, ref in sorted(image.relocations[index].items()):
                if (not ref or ref.kind != ENUM_RELOC_TYPE_x64["R_X86_64_64"]
                        or offset % width or offset + width > size):
                    if complete:
                        raise ValueError("ambiguous startup relocation")
                    continue
                target = (ref.section, ref.value + ref.addend)
                if complete and len(names[target]) != 1:
                    raise ValueError("ambiguous startup target")
                for span, aliases in names[target].items():
                    result.append(dict(section=index, array=section.name, offset=offset, target=list(span),
                                       symbols=sorted(set(aliases)), pureTrap=verify_boundaries._trap(image, span)))
        return result


def _signature(sites):
    return [{k: s[k] for k in ("array", "symbols", "pureTrap")} for s in sites]


def reusable(folder, plan, units, selected, init, isolated):
    """A duplicate requires one generated trap and one *owned*, isolated constructor.

    Never drop a user registration, choose between independent constructors,
    count an alias twice, or use a claimed function as a barrier.
    """
    result = {}
    generated = static_init.TRAP_NAME
    reserved = {generated, f"_ZL{len(generated)}{generated}v"}
    for tu in plan:
        src, obj = tu["source"], tu["object"]
        if init.entries.get(src, {}).get("object") != obj:
            continue
        sites = slots(folder / obj, complete=True)
        traps = [s for s in sites if s["pureTrap"]]
        synthetic = [s for s in traps if len(s["symbols"]) == 1 and s["symbols"][0] in reserved]
        if len(synthetic) != 1 or len(traps) != 2 or traps[0]["target"] == traps[1]["target"]:
            continue
        extra, = synthetic
        live, = [s for s in traps if s is not extra]
        if extra["array"] != ".init_array" or len(live["symbols"]) != 1:
            continue
        symbol, = live["symbols"]
        keys = [verify_boundaries.key(u) for u in units if u["name"] == symbol and u["address"] in tu["addresses"]]
        if len(keys) != 1 or keys[0] in selected or symbol in reserved:
            continue
        owned = [r for r in isolated if r["key"] == keys[0] and r["name"] == symbol and r["file"] == src
                 and r.get("reference") == "unrecovered/" + src]
        if len(owned) == 1:
            result[obj] = dict(key=keys[0], symbol=symbol, line=owned[0]["line"], file=src,
                               objectBefore=rebuild.digest(folder / obj), existing=live, synthetic=extra,
                               retained=_signature([s for s in sites if s is not extra]))
    return result


def _definitions(elf, symbol, size):
    """STT_FILE owns subsequent local symbols until the next file marker."""
    table = elf.get_section_by_name(".symtab")
    owner = None
    for entry in table.iter_symbols() if table else ():
        if entry["st_info"]["type"] == "STT_FILE":
            owner = entry.name
        elif (entry.name == symbol and entry["st_info"]["type"] == "STT_FUNC"
              and isinstance(entry["st_shndx"], int) and entry["st_size"] == size):
            yield entry, owner if entry["st_info"]["bind"] == "STB_LOCAL" else None


def _priority(array):
    if array == ".init_array":
        return 65535
    prefix, dot, value = array.rpartition(".")
    if prefix != ".init_array" or not dot or not value.isdecimal() or int(value) > 65535:
        raise ValueError("unknown startup registration priority")
    return int(value)


def _linked(image, symbol, code, owner):
    """Bind a unique defined entry to exactly one live dynamic initializer."""
    dynamic = image.elf.get_section_by_name(".dynamic")
    if not image.linked or not dynamic:
        return
    entries = list(_definitions(image.elf, symbol, len(code)))
    if owner:
        entries = [(s, file) for s, file in entries if file == owner]
    if len(entries) != 1:
        return
    (entry, file), = entries
    address = entry["st_value"]
    sec, off = image.locate(address)
    if (sec is None or sec != entry["st_shndx"] or not image.sections[sec]["sh_flags"] & SH_FLAGS.SHF_EXECINSTR
            or image.data(sec)[off:off + len(code)] != code):
        return
    tags = {t.entry.d_tag: t.entry.d_val for t in dynamic.iter_tags()}
    start, size = tags.get("DT_INIT_ARRAY"), tags.get("DT_INIT_ARRAYSZ")
    if (not start or not size or start % 8 or size % 8
            or not all(tags.get(k) for k in ("DT_RELA", "DT_RELASZ", "DT_RELAENT"))):
        return
    section, offset = image.locate(start)
    if (section is None or image.sections[section]["sh_type"] != "SHT_INIT_ARRAY"
            or offset + size > image.sections[section]["sh_size"]):
        return
    table = dynamic.get_relocation_tables().get("RELA")
    relative = ENUM_RELOC_TYPE_x64["R_X86_64_RELATIVE"]
    sites = [r["r_offset"] for r in table.iter_relocations() if r["r_info_type"] == relative
             and not r["r_info_sym"] and r["r_addend"] == address and r["r_offset"] in range(start, start + size, 8)]
    if len(sites) != 1:
        return
    slot, = sites
    ref = image.relocations[None].get(slot)
    if ref and ref.kind == relative and not ref.name and ref.addend == address:
        return dict(owner=file, address=address, slot=slot)


def confirm(folder, reused):
    """Read back the regenerated objects and the DSO before any delivery claim."""
    plan = {t["object"]: t["source"] for t in rebuild.project_units(folder)}
    matches = {}
    with (folder / "candidate.so").open("rb") as fp:
        linked = Image(ELFFile(fp))
        for obj, proof in reused.items():
            actual = slots(folder / obj, complete=True)
            traps = [s for s in actual if s["pureTrap"]]
            if (plan.get(obj) != proof["file"] or len(traps) != 1 or traps[0]["symbols"] != [proof["symbol"]]
                    or traps[0]["target"][2] != proof["existing"]["target"][2]
                    or _signature(actual) != proof["retained"]):
                raise ValueError("startup registration changed during isolation")
            index, start, size = traps[0]["target"]
            with (folder / obj).open("rb") as stream:
                elf = ELFFile(stream)
                code = elf.get_section(index).data()[start:start + size]
                owned = [(s, file) for s, file in _definitions(elf, proof["symbol"], size)
                         if (s["st_shndx"], s["st_value"]) == (index, start)]
                if len(owned) != 1:
                    raise ValueError("ambiguous startup object ownership")
                (entry, owner), = owned
                if entry["st_info"]["bind"] == "STB_LOCAL" and owner not in (proof["file"], Path(proof["file"]).name):
                    raise ValueError("ambiguous startup file ownership")
            match = _linked(linked, proof["symbol"], code, owner)
            if len(code) != size or not match:
                raise ValueError("missing linked startup barrier")
            match["priority"] = _priority(traps[0]["array"])
            matches[obj] = dict(objectAfter=rebuild.digest(folder / obj), confirmed=traps[0], linked=True,
                                linkedEntry=match)
    ordered = sorted((m["linkedEntry"] for m in matches.values()), key=lambda item: item["slot"])
    if (any(len({m[field] for m in ordered}) != len(ordered) for field in ("slot", "address"))
            or [m["priority"] for m in ordered] != sorted(m["priority"] for m in ordered)):
        raise ValueError("ambiguous linked startup registration order")
    for obj, match in matches.items():
        reused[obj].update(match)
