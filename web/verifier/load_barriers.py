"""Read emitted startup slots. Only the optional synthetic registration can be omitted."""
from collections import defaultdict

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


def _linked(image, symbol, code):
    """The retained stub must be addressed by a live, relative dynamic initializer."""
    table = image.elf.get_section_by_name(".symtab")
    dynamic = image.elf.get_section_by_name(".dynamic")
    if not table or not dynamic:
        return False
    entries = [s for s in table.get_symbol_by_name(symbol) or () if isinstance(s["st_shndx"], int)
               and s["st_info"]["type"] == "STT_FUNC" and s["st_size"] == len(code)]
    tags = {t.entry.d_tag: t.entry.d_val for t in dynamic.iter_tags()}
    start, size = tags.get("DT_INIT_ARRAY"), tags.get("DT_INIT_ARRAYSZ")
    if not start or not size or size % 8 or len(entries) != 1:
        return False
    address = entries[0]["st_value"]
    sec, off = image.locate(address)
    return (sec is not None and image.data(sec)[off:off + len(code)] == code and
            any((ref := image.relocations[None].get(pos)) and ref.kind == ENUM_RELOC_TYPE_x64["R_X86_64_RELATIVE"]
                and not ref.name and ref.addend == address for pos in range(start, start + size, 8)))


def confirm(folder, reused):
    """Read back the regenerated objects and the DSO before any delivery claim."""
    with (folder / "candidate.so").open("rb") as fp:
        linked = Image(ELFFile(fp))
        for obj, proof in reused.items():
            actual = slots(folder / obj, complete=True)
            traps = [s for s in actual if s["pureTrap"]]
            if (len(traps) != 1 or traps[0]["symbols"] != [proof["symbol"]]
                    or _signature(actual) != proof["retained"]):
                raise ValueError("startup registration changed during isolation")
            index, start, size = traps[0]["target"]
            with (folder / obj).open("rb") as stream:
                code = ELFFile(stream).get_section(index).data()[start:start + size]
            if len(code) != size or not _linked(linked, proof["symbol"], code):
                raise ValueError("missing linked startup barrier")
            proof.update(objectAfter=rebuild.digest(folder / obj), confirmed=traps[0], linked=True)
