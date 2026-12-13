"""Read back actual temporary constructor barriers. A failed check can only yield a diagnostic."""
from collections import defaultdict

from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_RELOC_TYPE_x64

from obj_verify import Image
from synthesis import versions
from verifier import static_init
import verify_boundaries


def _slots(path):
    """Describe the initialization relocations and their unique function spans, including aliases."""
    with path.open("rb") as stream:
        image = Image(ELFFile(stream))
        width = image.elf.elfclass // 8
        names = defaultdict(lambda: defaultdict(list))
        for name, bodies in image.functions.items():
            for span in bodies:
                names[span[:2]][span].append(name)
        result = []
        for index, section in enumerate(image.sections):
            if section["sh_type"] != "SHT_INIT_ARRAY":
                continue
            for offset, ref in sorted(image.relocations[index].items()):
                if (not ref or ref.kind != ENUM_RELOC_TYPE_x64["R_X86_64_64"]
                        or offset % width or offset + width > section["sh_size"]):
                    continue
                target = (ref.section, ref.value + ref.addend)
                for span, aliases in names[target].items():
                    result.append(dict(section=index, offset=offset, target=list(span), symbols=sorted(set(aliases)),
                                       pureTrap=verify_boundaries._trap(image, span)))
        return result


def conflicts(folder, plan, units, selected, init):
    entries = {e["object"]: e for e in init.entries.values()}
    by_object = {t["object"]: t for t in plan}
    required = entries.keys() | verify_boundaries.unclaimed_startup(folder, units, selected)
    for name in sorted(required):
        try:
            verify_boundaries.require_load_traps(folder, [name])
        except ValueError as exc:
            # Use the very same barrier requirement as publication. Never
            # choose one of several constructors, drop a trap or change the
            # selected set to make the temporary snapshot appear valid.
            tu = by_object.get(name)
            if not tu:
                yield dict(stage="initialization", reason="LOAD_TRAP_CONFLICT", object=name, diagnostic=str(exc),
                           consumers=[], affectedProviders=[], slots=[], distinctTraps=None)
                continue
            symbols, startup = defaultdict(list), set(entries.get(name, {}).get("keys", ()))
            for unit in units:
                if unit["address"] not in tu["addresses"]:
                    continue
                key = verify_boundaries.key(unit)
                symbols[unit["name"]].append(key)
                if unit["name"].startswith(static_init.INITIALIZERS) and key not in selected:
                    startup.add(key)
            sites = _slots(folder / name)
            traps = [site for site in sites if site["pureTrap"]]
            providers = {symbols[s][0] for site in traps for s in site["symbols"] if len(symbols[s]) == 1}
            yield dict(stage="initialization", reason="LOAD_TRAP_CONFLICT", object=name, file=tu["source"],
                       consumers=sorted(startup), affectedProviders=sorted(providers - selected - startup),
                       objectSha256=versions.version(folder / name), diagnostic=str(exc), slots=sites,
                       distinctTraps=len({tuple(site["target"]) for site in traps}))
