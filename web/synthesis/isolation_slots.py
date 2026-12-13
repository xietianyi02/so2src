"""Read back actual temporary constructor barriers. A failed check can only yield a diagnostic."""
from collections import defaultdict

from synthesis import versions
from verifier import load_barriers, static_init
import verify_boundaries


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
            sites = load_barriers.slots(folder / name)
            traps = [site for site in sites if site["pureTrap"]]
            providers = {symbols[s][0] for site in traps for s in site["symbols"] if len(symbols[s]) == 1}
            yield dict(stage="initialization", reason="LOAD_TRAP_CONFLICT", object=name, file=tu["source"],
                       consumers=sorted(startup), affectedProviders=sorted(providers - selected - startup),
                       objectSha256=versions.version(folder / name), diagnostic=str(exc), slots=sites,
                       distinctTraps=len({tuple(site["target"]) for site in traps}))
