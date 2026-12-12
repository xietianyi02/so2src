"""Lower bounds from the ORIGINAL SysV argument accesses, including rejected functions."""

from collections import defaultdict

from elftools.elf.elffile import ELFFile
from iced_x86 import OpKind, Register

from forensics.constraints import analyze
from verify_boundaries import key
import clang_frontend
import source_batches
from verifier import consumers, nested, record_bounds

HEADER = "include/so2src_boundaries.h"


def collect(original, units):
    records, unknown = {}, {}
    with original.open("rb") as stream:
        elf = ELFFile(stream)
        for u in units:
            addr, size = u["address"], u["size"]
            start = next(elf.address_offsets(addr, size), None)
            if start is None:
                unknown[key(u)] = dict(undecoded=True)
                continue
            stream.seek(start)
            facts, insns = analyze(stream.read(size), addr, max_insns=size)
            uses = set()
            for layout in facts["layouts"]:
                records[key(u), layout["argument"]] = layout["fields"]
                for field in layout["fields"]:
                    uses.update(use["pc"] for use in field["uses"])
            # Indexed loads, aliases at CFG merges and unknown bases must not
            # silently turn a prefix into a claim about the full object size.
            unbound = [
                hex(pc)
                for pc, ins in insns.items()
                if any(ins.op_kind(n) == OpKind.MEMORY for n in range(ins.op_count))
                and not ins.is_ip_rel_memory_operand
                and ins.memory_base != Register.RSP
                and hex(pc) not in uses
            ]
            if unbound or facts["truncated"]:
                unknown[key(u)] = dict(undecoded=facts["truncated"], unassigned=unbound)
    return records, unknown


def render(observations, units, exact, groups):
    """Coalesce possible aliases only as opaque access views, never as type identities."""
    records, unknown = observations
    addresses = {key(u): u["address"] for u in units}
    views = defaultdict(list)
    for (symbol, arg), fields in records.items():
        group = groups.get((symbol, arg), f"0x{addresses[symbol]:x}/arg{arg}")
        views[group].append(dict(key=symbol, argument=arg, fields=fields))
    lines = [
        "#pragma once",
        "/* Access views only. Sizes are lower bounds, not sizeof the original object. */",
        "#ifdef __cplusplus",
        "#define SO2SRC_BOUND static_assert",
        "#else",
        "#define SO2SRC_BOUND _Static_assert",
        "#endif",
    ]
    report = []
    for label, sources in views.items():
        name = f"so2src_access_{addresses[sources[0]['key']]:x}_{sources[0]['argument']}"
        lines.extend(["", f"/* {label} */", f"struct {name} {{"])
        cuts = {0}
        for src in sources:
            for f in src["fields"]:
                cuts.update([f["offset"], f["end"]])
        marks = sorted(cuts)
        spans, checks = [], []
        for lo, hi in zip(marks, marks[1:]):
            touched = [s["key"] for s in sources if any(f["offset"] < hi and lo < f["end"] for f in s["fields"])]
            unseen = sorted(set(touched) - exact)
            spans.append(dict(offset=lo, end=hi, unrecovered=unseen))
            reason = "UNRECOVERED" if unseen else "observed" if touched else "gap"
            lines.append(f"    unsigned char opaque_{lo:x}[{hi - lo}]; /* Opaque Span [{lo}, {hi}) {reason} */")
            checks.append(
                f'SO2SRC_BOUND(__builtin_offsetof(struct {name}, opaque_{lo:x}) == {lo}, "opaque offset");'
            )
        lines.extend(["};", *checks, f'SO2SRC_BOUND(sizeof(struct {name}) == {marks[-1]}, "view size");'])
        report.append(dict(name=name, scope=label, minBytes=marks[-1], spans=spans, sources=sources))
    lines.append("#undef SO2SRC_BOUND")
    return "\n".join(lines) + "\n", dict(header=HEADER, views=report, unknown=unknown, scanned=len(units))


def _prefix(view, fields, identity, exact):
    """Name only scalar fields whose measured Clang ranges have an exact access."""
    observed = {
        (u["offset"], u["width"])
        for src in view["sources"]
        if src["key"] in exact
        for f in src["fields"]
        for u in f["uses"]
    }
    cursor, members = 0, []

    def opaque(stop):
        if stop > cursor:
            members.append((cursor, f"opaque_{cursor:x}",
                            f"unsigned char opaque_{cursor:x}[{stop-cursor}]; /* Opaque Span */"))

    if len(fields) != len(identity["fields"]):
        return None
    for field, info in zip(fields, identity["fields"], strict=True):
        offset, width = info["offset"], info["size"]
        span = info["span"]
        if (not info["scalar"] or not info["name"].isidentifier() or offset < cursor or width < 1
                or not span or not field.start_byte <= span[0] < span[1] <= field.end_byte):
            return None
        if (offset, width) in observed:
            opaque(offset)
            members.append((offset, info["name"], field.text.decode()))
            cursor = offset + width
    opaque(view["minBytes"])
    return members


def _records(raw, lang):
    # Visit definitions inside another definition of the same kind too.
    pending = [source_batches.parse(raw.decode(), lang)]
    while pending:
        rec = pending.pop()
        if rec.type in ("struct_specifier", "class_specifier", "union_specifier"):
            if rec.child_by_field_name("name") and rec.child_by_field_name("body"):
                yield rec
        pending.extend(reversed(rec.named_children))


def _simple(assessment, rec, info, view, exact, raw, lang):
    fact = record_bounds.evidence(info, [view])
    name = info["name"]
    body = rec.child_by_field_name("body")
    fields = [f for f in body.named_children if f.type != "comment"]
    if not rec.next_sibling or rec.next_sibling.type != ";" or info["bases"] or rec.type != "struct_specifier":
        assessment.reject(fact, "RECORD_BOUNDARY_UNAVAILABLE")
        return
    members = _prefix(view, [] if info["methods"] else fields, info, exact)
    if members is None:
        assessment.reject(fact, "UNPROVEN_FIELD_LAYOUT")
        return
    replacement = " /* Observed prefix only */ " + " ".join(decl for _, _, decl in members)
    start = body.end_byte - 1 if info["methods"] else body.start_byte + 1
    stop = body.end_byte - 1
    check = "static_assert" if lang == "c++" else "_Static_assert"
    checks = [
        f' {check}(__builtin_offsetof(struct {name}, {field}) == {off}, "observed offset");'
        for off, field, _ in members
    ]
    checks.append(f' {check}(sizeof(struct {name}) >= {view["minBytes"]}, "access span");')
    end = rec.next_sibling.end_byte
    assessment.patches[info["file"]].extend([
        (start, stop, replacement.encode() + b"\n" * raw[start:stop].count(b"\n")),
        (end, end, "".join(checks).encode()),
    ])
    assessment.proven.append(dict(fact, constraint="ACCESS_LOWER_BOUND"))


def guard_records(source, layout, exact, *, original, profile, plan, facts):
    """Plan edits on the untouched candidate. Type identity comes from the consuming TU."""
    result = record_bounds.Assessment()
    by_group = {v["scope"]: v for v in layout["views"]}
    records, mixed, identities = {}, defaultdict(list), {}
    units = {tu["source"]: tu for tu in plan}
    used = consumers.used_records(facts)
    owners = {r["container"] for r in facts["records"].values() if r.get("container")}
    direct = {e["from"] for e in facts["edges"] if e["kind"] != "field-value"}
    for uid, info in facts["records"].items():
        views = [by_group[g] for g in sorted(set(info.get("groups", ()))) if g in by_group]
        file, owner = info["file"], info["tu"]
        lang = units[owner]["language"]
        # A folded sizeof, a by-value argument or an inlined member read
        # may have no surviving register-based access. Check the owning
        # aggregate and any independently consumed nested records.
        contained = info.get("container")
        aggregate = (lang == "c++" and not info["methods"] and
                     (uid in owners and (views or any(f["embedded"] for f in info["fields"]))
                      or contained and (views or uid in direct)))
        if not views and not (uid in used and (aggregate or info["methods"] and info["fields"] or info["bases"])):
            continue
        if (file, lang) not in records:
            raw = (source / file).read_bytes()
            records[file, lang] = raw, list(_records(raw, lang))
        raw, nodes = records[file, lang]
        span = info["span"]
        matches = [r for r in nodes if span and r.end_byte == span[1] and span[0] <= r.start_byte <= info["offset"]
                   and r.child_by_field_name("name").start_byte == info["offset"]]
        if len(matches) != 1:
            result.reject(record_bounds.evidence(info, views), "RECORD_BOUNDARY_UNAVAILABLE")
            continue
        rec, = matches
        if rec.parent.type == "template_declaration":
            # A template argument is a separate layout. It is never safe to
            # patch its primary template or silently use a different specialization.
            result.reject(record_bounds.evidence(info, views), "TEMPLATE_LAYOUT_UNPROVEN")
        elif aggregate:
            nested.check(result, source, units[owner], profile, original, rec, info, views, facts["records"])
        elif info["methods"] and info["fields"] or info["bases"] or len(views) > 1:
            identities[owner, rec.id] = info
            mixed[owner].append((rec, views))
        elif views:
            _simple(result, rec, info, views[0], exact, raw, lang)
    for owner, entries in mixed.items():
        result.extend(record_bounds.edits(source, units[owner], profile, original, entries,
                      identities={rec.id: identities[owner, rec.id] for rec, _ in entries}))
    for name, edits in result.patches.items():
        result.patches[name] = sorted(set(edits))
    return result


def forward_unused(folder, assessment, plan, profile):
    """Drop unproved bodies only when all affected TUs accept a forward declaration."""
    for issue in assessment.unproven:
        file = issue["file"]
        users = [t for t in plan if file == t["source"] or file.startswith("include/")]
        if not users or any(t["language"] != "c++" for t in users):
            continue
        path = folder / file
        raw = path.read_bytes()
        matches = [rec for rec in _records(raw, "c++") if record_bounds._qualified(rec) == issue["type"]]
        if len(matches) != 1:
            continue
        rec, = matches
        if (rec.parent.type == "template_declaration" or not rec.next_sibling or rec.next_sibling.type != ";"
                or next(source_batches.descendants(rec, "function_definition"), None)):
            continue
        body = rec.child_by_field_name("body")
        start, stop = body.start_byte, body.end_byte
        path.write_bytes(raw[:start] + b"\n" * raw[start:stop].count(b"\n") + raw[stop:])
        if not all(clang_frontend.tree(folder, t, profile) for t in users):
            path.write_bytes(raw)
            continue
        reference = f"unrecovered/{file}.records.hpp"
        dest = folder / reference
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("ab") as saved:
            saved.write(rec.text + b";\n")
        issue.update(forwardDeclaration=True, reference=reference)
