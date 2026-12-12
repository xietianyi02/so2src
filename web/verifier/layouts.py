"""Lower bounds from the ORIGINAL SysV argument accesses, including rejected functions."""

from collections import defaultdict
import re

from elftools.elf.elffile import ELFFile
from iced_x86 import OpKind, Register

from forensics.constraints import analyze
from verify_boundaries import key
import source_batches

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


def _prefix(view, fields, exact):
    """Rebuild only simple scalar prefixes. An unproved field gets no public name."""
    widths = {"char": 1, "short": 2, "int": 4, "long": 8, "long long": 8, "float": 4, "double": 8}
    observed = {
        (u["offset"], u["width"])
        for src in view["sources"]
        if src["key"] in exact
        for f in src["fields"]
        for u in f["uses"]
    }
    offset, cursor, members = 0, 0, []

    def opaque(stop):
        if stop > cursor:
            members.append(
                (
                    cursor,
                    f"opaque_{cursor:x}",
                    f"unsigned char opaque_{cursor:x}[{stop - cursor}]; /* Opaque Span */",
                )
            )

    for field in fields:
        match = re.fullmatch(
            r"(?:(?:signed|unsigned)\s+)?(long long|char|short|int|long|float|double)\s+([a-zA-Z_]\w*)\s*;",
            field.text.decode(),
            re.ASCII,
        )
        if not match:
            raise ValueError("无法证明无调试信息的字段布局 " + view["scope"])
        width = widths[match[1]]
        offset = (offset + width - 1) // width * width
        if (offset, width) in observed:
            opaque(offset)
            members.append((offset, match[2], field.text.decode()))
            cursor = offset + width
        offset += width
    opaque(view["minBytes"])
    return members


def guard_records(dest, files, layout, exact, *, original=None, profile=None):
    """Lock draft record definitions that would otherwise truncate observed accesses.

    DWARF-generated records already have target sizeof and member checks. For
    guessed simple records represent just the observed prefix, including reads
    and writes of the unrecovered functions. Recheck compiled users afterwards.
    """
    targets = defaultdict(list)
    for view in layout["views"]:
        if view["scope"].startswith(("arg/", "this/")):
            targets[view["scope"].split("/")[-1].split("::")[-1]].append(view)
    if not targets:
        return
    import rebuild
    from verifier import record_bounds
    units = {t["source"]: t for t in rebuild.project_units(dest)}
    for helper in (profile or {}).get("layout", {}).get("helpers", {}):
        if re.fullmatch(r"bindings_unit_\d+\.cpp", helper):
            units[helper] = dict(source=helper, language="c++")
    for path in files:
        if not path.endswith((".c", ".cpp", ".h", ".hpp")):
            continue
        raw = (dest / path).read_bytes()
        if not any(name.encode() in raw for name in targets):
            continue
        root = source_batches.parse(raw.decode(), "c" if path.endswith(".c") else "c++")
        edits, mixed = [], []
        for record in source_batches.descendants(root, "struct_specifier"):
            tag = record.child_by_field_name("name")
            body = record.child_by_field_name("body")
            if (
                not tag
                or not body
                or tag.text.decode() not in targets
                or record.parent.type == "template_declaration"
            ):
                continue
            name = tag.text.decode()
            # The debug header's assertions already lock the actual target
            # offsets. Never silently extend a record past its known size.
            size = re.search(rb"SO2SRC_ASSERT\(sizeof\(struct " + re.escape(tag.text) + rb"\) == (\d+),", raw)
            if size and path.startswith("include/"):
                if any(v["minBytes"] > int(size[1]) for v in targets[name]):
                    raise ValueError("原库访问超出已知结构体边界 " + name)
                continue
            if not record.next_sibling or record.next_sibling.type != ";":
                raise ValueError("无法确定结构体声明范围 " + name)
            fields = [f for f in body.named_children if f.type != "comment"]
            methods = [f for f in fields if any(source_batches.descendants(f, "function_declarator"))]
            if methods and len(methods) != len(fields):
                if original and profile and path in units and units[path]["language"] == "c++":
                    mixed.append((record, targets[name]))
                    continue
                raise ValueError("无法安全改写混合成员 " + name)
            if len(targets[name]) != 1:
                raise ValueError("结构体来源不唯一 " + name)
            (view,) = targets[name]
            members = _prefix(view, [] if methods else fields, exact)
            replacement = " /* Observed prefix only */ " + " ".join(decl for _, _, decl in members)
            start = body.end_byte - 1 if methods else body.start_byte + 1
            stop = body.end_byte - 1
            edits.append((start, stop, replacement.encode() + b"\n" * raw[start:stop].count(b"\n")))
            check = "static_assert" if path.endswith((".cpp", ".hpp")) else "_Static_assert"
            checks = [
                f' {check}(__builtin_offsetof(struct {name}, {field}) == {off}, "observed offset");'
                for off, field, _ in members
            ]
            checks.append(f' {check}(sizeof(struct {name}) >= {view["minBytes"]}, "access span");')
            end = record.next_sibling.end_byte
            edits.append((end, end, "".join(checks).encode()))
        if mixed:
            edits.extend(record_bounds.edits(dest, units[path], profile, original, mixed))
        if edits:
            for lo, hi, chunk in sorted(edits, reverse=True):
                raw = raw[:lo] + chunk + raw[hi:]
            (dest / path).write_bytes(raw)
