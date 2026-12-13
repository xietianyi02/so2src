"""Anchor windows to full target function images, never to a textual disassembly."""
from bisect import bisect_left
from contextlib import contextmanager
from dataclasses import dataclass
from functools import cached_property
from hashlib import sha256
from itertools import pairwise

from iced_x86 import FlowControl

import block_diff
from forensics import exception_regions, source_lines
from function_diff import decode
import obj_verify
import run_metrics


def interval(rows):
    return rows[0].insn.ip, rows[-1].insn.next_ip


def assembly(rows):
    return [dict(pc=hex(r.insn.ip), instruction=str(r.insn), encoding=r.raw.hex()) for r in rows]


def _regions(image, section, base, size):
    raw = exception_regions.for_body(image, section, base, size)
    if raw is None:
        raise ValueError("unresolved-exception-region")
    return [(a-base, b-base, pad-base, list(filters)) for a, b, pad, filters in raw]


@dataclass
class Pair:
    original: object
    candidate: object
    section: int
    left: dict
    right: dict
    original_start: int
    start: int
    version: str
    original_regions: list
    regions: list

    @cached_property
    def sites(self):
        return sorted(self.candidate.relocations[self.section])

    def calls(self, rows, original):
        """Show both sides of the mismatch without pairing by ordinal or guessing an indirect target."""
        for row in rows:
            if row.insn.flow_control not in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
                continue
            site = dict(pc=hex(row.insn.ip), indirect=row.insn.flow_control == FlowControl.INDIRECT_CALL)
            if original:
                site["target"] = self.original.original_target(row) if row.target is not None else None
            else:
                pos = row.insn.ip + row.field[0] if row.field else None
                rels = self.candidate.relocations[self.section]
                if pos in rels:
                    rel = rels[pos]
                    if rel:
                        site["relocation"] = dict(type=rel.kind, symbol=rel.name, addend=rel.addend)
                        site["target"] = self.candidate.object_target(rel, row.insn.next_ip-pos, row, None)
                    else:
                        site["target"] = None
                else:
                    site["target"] = (self.candidate.function(self.section, row.target)
                                      if row.target is not None else None)
            yield site

    def comparison(self, a, b):
        lo, hi = interval(a)
        start, end = interval(b)
        return obj_verify.compare_body(self.original, self.candidate, dict(address=lo, size=hi-lo),
                                       (self.section, start, end-start), assembly=False)

    def exact(self, a, b):
        if len(a) != len(b):
            return False
        # Cheap common case while walking a long paired basic block.
        if len(a) == 1 and a[0].target is None and b[0].target is None:
            lo, hi = interval(b)
            if bisect_left(self.sites, lo) == bisect_left(self.sites, hi):
                return a[0].raw == b[0].raw
        return self.comparison(a, b)["object_exact"]

    def proof(self, a, b):
        result = self.comparison(a, b)
        if not result["object_exact"]:
            raise ValueError("anchor-code-or-reference-regression")
        lo, hi = interval(a)
        start, end = interval(b)
        def protected(regions, begin, stop, base):
            return [(a, b, pad, filters) for a, b, pad, filters in regions
                    if begin - base < b and a < stop - base or begin - base <= pad < stop - base]
        old = protected(self.original_regions, lo, hi, self.original_start)
        new = protected(self.regions, start, end, self.start)
        if old != new:
            raise ValueError("anchor-cleanup-conflict")
        return dict(original=[hex(lo), hex(hi)], candidate=[hex(start), hex(end)],
                    encodingSha256=sha256(b"".join(r.raw for r in b)).hexdigest(),
                    relocationSha256=run_metrics.identity(result["relocations"]),
                    cleanupSha256=run_metrics.identity(new))


@contextmanager
def images(job, key, folder):
    fn = job.graph["entities"]["func:" + key]
    base, size = fn["address"], fn["size"]
    with obj_verify.object_images(job.original, folder / "candidate.o", job.units) as (original, outputs):
        objects = [image for image, addresses in outputs if addresses is None or base in addresses]
        if len(objects) != 1 or len(objects[0].functions[fn["name"]]) != 1:
            raise ValueError("ambiguous-subtree-function")
        image, = objects
        span, = image.functions[fn["name"]]
        section, start, length = span
        idx, offset = original.locate(base)
        version = source_lines.fingerprint(image, span)
        if idx is None or not version:
            raise ValueError("missing-subtree-image")
        a = decode(original.data(idx)[offset:offset+size], base)
        b = decode(image.data(section)[start:start+length], start)
        if not a or not b:
            raise ValueError("undecoded-subtree-image")
        yield Pair(original, image, section, a, b, base, start, version,
                   _regions(original, None, base, size), _regions(image, section, start, length))


def _protected(regions, base, bounds):
    begin, stop = bounds
    return any(begin < base + hi and base + lo < stop or begin <= base + pad < stop
               for lo, hi, pad, _ in regions)


def _scopes(job, key, lo, hi):
    """Inlined instances may nest. Neither an instance seam nor a cleanup path is editable."""
    relevant = []
    for edge in job.graph["edges"]:
        if edge["to"] != "func:" + key or job.graph["entities"][edge["from"]]["kind"] != "InlineNode":
            continue
        site = edge["evidenceRef"]
        for a, b in site.get("ranges", ()):
            if lo < b and a < hi:
                if a > lo or b < hi:
                    raise ValueError("inline-instance-boundary")
                relevant.append(dict(instance=site["instance"], scope=[a, b], provider=edge["from"]))
    if relevant:
        scopes = sorted((s["scope"][0], -s["scope"][1]) for s in relevant)
        if len(set(scopes)) != len(scopes) or any(b > d for (_, b), (_, d) in pairwise(scopes)):
            raise ValueError("ambiguous-inline-instance")
    calls = job.evidence[key].get("callEvidence", {})
    tree = calls.get("scopeTree", {})
    for site in calls.get("callSites", ()):
        if (site.get("landingPad") and lo < int(site["end"], 16) and int(site["start"], 16) < hi):
            raise ValueError("active-exception-scope")
    if any(lo <= int(n["pc"], 16) < hi for n in tree.get("nodes", ())):
        raise ValueError("cleanup-chain")
    return relevant, tree


def adjacent(old, new, proofs, *, prefix):
    """Keep nearby guard and fallthrough blocks when the closest block is only a transfer."""
    pairs = list(zip(old, new, proofs, strict=True))
    side = reversed(pairs) if prefix else iter(pairs)
    blocks = []
    remaining = 8
    for original, candidate, proof in side:
        keep = slice(-remaining, None) if prefix else slice(None, remaining)
        blocks.append(dict(original=assembly(original[keep]), candidate=assembly(candidate[keep]),
                           proof=proof, truncated=len(original) > remaining))
        remaining -= len(original)
        if remaining <= 0:
            break
    return list(reversed(blocks)) if prefix else blocks


def locate(job, key):
    alignment = job.rows[key]["object"].get("alignment", {})
    with images(job, key, job.prior) as pair:
        if alignment.get("candidateVersion", pair.version) != pair.version:
            raise ValueError("stale-aligned-image")
        sides_a, sides_b, a, b = block_diff.anchored_window(pair.left, pair.right, alignment, pair.exact)
        lo, hi = interval(a)
        if (_protected(pair.original_regions, pair.original_start, (lo, hi))
                or _protected(pair.regions, pair.start, interval(b))):
            raise ValueError("active-exception-scope")
        scopes, tree = _scopes(job, key, lo, hi)
        anchors = [[pair.proof(x, y) for x, y in zip(old, new, strict=True)]
                   for old, new in zip(sides_a, sides_b, strict=True)]
        return dict(version=pair.version, instructions=len(pair.left),
                    prefix=anchors[0], suffix=anchors[1], original=interval(a), candidate=interval(b),
                    candidatePCs=[r.insn.ip for r in b], assembly=dict(original=assembly(a), candidate=assembly(b)),
                    calls=dict(original=list(pair.calls(a, True)), candidate=list(pair.calls(b, False))),
                    adjacent=dict(prefix=adjacent(sides_a[0], sides_b[0], anchors[0], prefix=True),
                                  suffix=adjacent(sides_a[1], sides_b[1], anchors[1], prefix=False)),
                    regions=pair.regions, originalRegions=pair.original_regions, inline=scopes, scopeTree=tree)


def confirm(job, key, folder, window):
    """Every locked block must still match in full, including its relocations and cleanup identity."""
    with images(job, key, folder) as pair:
        if pair.regions != window["regions"]:
            raise ValueError("anchor-exception-regression")
        old, new = [block_diff._blocks(list(rows.values()))[0] for rows in (pair.left, pair.right)]
        prefix, suffix = len(window["prefix"]), len(window["suffix"])
        if len(new) < prefix + suffix:
            raise ValueError("lost-anchor-blocks")
        for field, blocks in (("prefix", slice(None, prefix)), ("suffix", slice(-suffix, None))):
            for a, b, before in zip(old[blocks], new[blocks], window[field], strict=True):
                after = pair.proof(a, b)
                # A middle edit may move a suffix. Compare its complete bytes and
                # normalized relocation proofs, not the new address by itself.
                if any(before[k] != after[k] for k in before if k != "candidate"):
                    raise ValueError("anchor-identity-regression")
