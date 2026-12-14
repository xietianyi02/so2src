"""Job-local progress and short-lived pyelftools compilation units."""

from collections import deque
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
import gc
import json
from multiprocessing import get_context
import resource
import sqlite3
import sys
from time import monotonic, time

import elftools
from elftools.dwarf.compileunit import CompileUnit


class Progress:
    def __init__(self, work):
        self.path = work / "evidence-progress.json"
        self.label = None
        self.log = work / "evidence-steps.jsonl"

    def __call__(self, label, completed=0, total=None, unit="项", **details):
        now = monotonic()
        changed = label != self.label
        if changed:
            self.label = label
            self.started = now
            self.last = None
        elif self.last is not None and now - self.last < 1 and completed != total:
            return
        self.last = now
        row = dict(label=label, completed=completed, total=total, unit=unit,
                   elapsed=now - self.started, updated=time(), **details)
        if changed:
            scale = 1 if sys.platform == "darwin" else 1024
            row["processPeakRSS"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale
            with self.log.open("a") as log:
                log.write(json.dumps(row, ensure_ascii=False) + "\n")
        tmp = self.path.with_suffix(".new")
        tmp.write_text(json.dumps(row, ensure_ascii=False))
        tmp.replace(self.path)


def quiet(*args, **kwargs):
    pass


def tracked(items, progress, label):
    progress(label, 0, len(items), "函数")
    for done, item in enumerate(items, 1):
        yield item
        progress(label, done, len(items), "函数")


class UnitScope:
    """Keep cross-CU reference identity local to one traversal.

    The shared DWARFInfo indexes CU headers, never their full DIE trees.
    pyelftools still resolves relative forms and validates DIE boundaries.
    """
    def __init__(self, dwarf):
        self.dwarf = dwarf
        self.units = {}

    def __getattr__(self, key):
        return getattr(self.dwarf, key)

    def unit(self, cu):
        if cu.cu_offset not in self.units:
            self.units[cu.cu_offset] = CompileUnit(cu.header, self, cu.structs,
                                                  cu.cu_offset, cu.cu_die_offset)
        return self.units[cu.cu_offset]

    def get_DIE_from_refaddr(self, refaddr, cu=None):
        if cu is None:
            cu = self.dwarf.get_CU_containing(refaddr)
        return self.unit(cu).get_DIE_from_refaddr(refaddr)


def detached(cu):
    return UnitScope(cu.dwarfinfo).unit(cu)


def batches(items, size):
    """Periodically reclaim cycles even when a previous CU has reached gen 2."""
    pending = 0
    for item in items:
        yield item
        pending += size(item)
        if pending >= 4 << 20:
            gc.collect()
            pending = 0
    if pending:
        gc.collect()


def compilation_units(dwarf):
    for cu in batches(dwarf.iter_CUs(), lambda c: c.size):
        yield detached(cu)


def translation_units(dwarf, plan):
    def pairs():
        for tu in plan:
            offset = tu.get("cuOffset")
            if offset is not None:
                yield tu, dwarf.get_CU_at(offset)
    for tu, cu in batches(pairs(), lambda pair: pair[1].size):
        yield tu, detached(cu)


def scan_unit(cu):
    """Only retain address evidence, never the DIEs or their parents."""
    from project_layout import ranges
    spans, symbols = list(ranges(cu.get_top_DIE(), cu.dwarfinfo)), []
    for die in cu.iter_DIEs():
        if die.tag != "DW_TAG_subprogram":
            continue
        intervals = list(ranges(die, cu.dwarfinfo))
        spans.extend(intervals)
        if len(intervals) == 1:
            symbol = die.attributes.get("DW_AT_linkage_name") or die.attributes.get("DW_AT_name")
            if symbol and isinstance(symbol.value, bytes):
                symbols.append((*intervals[0], symbol.value.decode(errors="replace")))
    return spans, symbols


def _open_snapshot(path):
    from elftools.elf.elffile import ELFFile
    global _debug, _scanned
    with path.open("rb") as stream:
        _debug = ELFFile(stream).get_dwarf_info(follow_links=False)
    _scanned = 0


def _scan_offset(offset):
    global _scanned
    cu = _debug.get_CU_at(offset)
    result = scan_unit(detached(cu))
    _scanned += cu.size
    if _scanned >= 4 << 20:
        gc.collect()
        _scanned = 0
    return result


def _indexed_rows(dwarf, db, path, total):
    def read(cu):
        return db.execute("SELECT data FROM ranges WHERE offset=?", (cu.cu_offset,)).fetchone()

    def combine(cu, row, task):
        if row:
            spans, symbols = json.loads(row[0])
        else:
            spans, symbols = task.result() if task else scan_unit(detached(cu))
            with db:
                db.execute("INSERT INTO ranges VALUES (?, ?)",
                           (cu.cu_offset, json.dumps((spans, symbols))))
        return cu, spans, symbols

    # Each spawned parser loads its own section streams. Limit replication
    # by the expanded size, never by the library identity or symbol count.
    expanded = sum(s.size for k, s in vars(dwarf).items() if k.endswith("_sec") and s)
    from forensics.capacity import Capacity, MIB
    workers = Capacity().slots(cost=expanded + 512 * MIB)
    if total < 8 << 20 or workers < 2:
        for cu in batches(dwarf.iter_CUs(), lambda c: c.size):
            yield combine(cu, read(cu), None)
        return
    with ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn"),
                             initializer=_open_snapshot, initargs=(path,)) as pool:
        pending = deque()
        for cu in dwarf.iter_CUs():
            row = read(cu)
            task = None if row else pool.submit(_scan_offset, cu.cu_offset)
            pending.append((cu, row, task))
            if len(pending) == 2 * workers:
                yield combine(*pending.popleft())
        while pending:
            yield combine(*pending.popleft())


def address_index(dwarf, work, digest, progress):
    """Persist only this snapshot's completed CU ranges. No model data."""

    total = dwarf.debug_info_sec.size if dwarf.has_debug_info else 0
    label = "索引 DWARF 地址范围"
    progress(label, 0, total, "字节")
    if work is None:
        for cu in compilation_units(dwarf):
            spans, symbols = scan_unit(cu)
            yield cu, spans, symbols
        return
    with closing(sqlite3.connect(work / "cu-index.sqlite")) as db:
        version = (digest, elftools.__version__, 1)
        db.execute("CREATE TABLE IF NOT EXISTS source (digest, parser, schema_version)")
        db.execute("CREATE TABLE IF NOT EXISTS ranges (offset INTEGER PRIMARY KEY, data TEXT)")
        if db.execute("SELECT * FROM source").fetchone() != version:
            with db:
                db.execute("DELETE FROM ranges")
                db.execute("DELETE FROM source")
                db.execute("INSERT INTO source VALUES (?, ?, ?)", version)
        for cu, spans, symbols in _indexed_rows(dwarf, db, work / "original.so", total):
            yield cu, spans, symbols
            progress(label, cu.cu_offset + cu.size, total, "字节")
