"""Admission control for independent work within one evidence job."""

from concurrent.futures import FIRST_COMPLETED, wait
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from threading import Lock, Event, Thread
from time import time
import zlib

import psutil


MIB = 1024 ** 2


def ceiling():
    # Leave capacity for the parser, UI and OS even on high-core-count hosts.
    cpus = psutil.cpu_count() or 1
    try:
        configured = int(os.environ.get("SO2SRC_EVIDENCE_WORKERS", "6"))
    except ValueError:
        configured = 6
    return max(1, min(configured, cpus - 1))


def spare():
    memory = psutil.virtual_memory()
    return memory.available - max(1024 * MIB, memory.total // 10)


class Capacity:
    def __init__(self):
        self.maximum = ceiling()
        self.cpus = psutil.cpu_count() or 1

    def slots(self, active=0, cost=768 * MIB):
        return max(1, min(self.maximum, active + spare() // cost))


class ProbeWindow(Capacity):
    """Keep the reader ahead of compilers without counting queued units as workers."""

    def __init__(self, work):
        super().__init__()
        self.lock = Lock()
        self.stop = Event()
        self.running = self.waiting = 0
        self.pipeline = {}
        self.path = work / "layout-load.json" if work else None
        self.thread = Thread(target=self.monitor, daemon=True, name="layout-load")

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join()
        if self.path:
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                pass

    def depth(self, cost):
        # Only read ahead when there is room beyond the running pool.
        extra = min(2, max(0, spare() // cost - 1))
        return self.maximum + extra

    def stages(self, readers, phases):
        with self.lock:
            self.pipeline = dict(readers=readers, preparing=phases.count("prepare"),
                                 finishing=phases.count("finish"), ready=phases.count("ready"))

    def enqueue(self):
        with self.lock:
            self.waiting += 1

    @contextmanager
    def worker(self):
        with self.lock:
            self.waiting -= 1
            self.running += 1
        try:
            yield
        finally:
            with self.lock:
                self.running -= 1

    def monitor(self):
        while not self.stop.wait(1):
            with self.lock:
                row = dict(updated=time(), running=self.running, queued=self.waiting,
                           maximum=self.maximum, **self.pipeline)
            if self.path:
                try:
                    temp = self.path.with_suffix(".tmp")
                    temp.write_text(json.dumps(row))
                    temp.replace(self.path)
                except OSError:
                    pass  # Telemetry is optional.


class BatchCache:
    """Content-keyed compressed tool results. Use one connection per thread."""

    def __init__(self, db, context):
        self.db = db
        self.prefix = sha256(json.dumps(context, sort_keys=True).encode()).hexdigest()
        db.execute("CREATE TABLE IF NOT EXISTS batches (id TEXT PRIMARY KEY, data BLOB, digest TEXT)")

    def key(self, item):
        return sha256(json.dumps([self.prefix, item]).encode()).hexdigest()

    def read(self, key):
        row = self.db.execute("SELECT data,digest FROM batches WHERE id=?", (key,)).fetchone()
        if row and isinstance(row[0], bytes) and sha256(row[0]).hexdigest() == row[1]:
            try:
                return json.loads(zlib.decompress(row[0]))
            except (ValueError, zlib.error):
                return None
        return None

    def save(self, key, result):
        self.save_many([(key, result)])

    def save_many(self, entries):
        rows = []
        for key, result in entries:
            data = zlib.compress(json.dumps(result, separators=(",", ":")).encode(), 1)
            rows.append((key, data, sha256(data).hexdigest()))
        if rows:
            with self.db:
                self.db.executemany("INSERT OR REPLACE INTO batches VALUES (?,?,?)", rows)


def ordered(pool, workers, items, run, progress, label, total, unit, *,
            weight=lambda item: 1, cache=None, identify=None, reusable=None, cost=0, partial=None):
    """Bound both unfinished and out-of-order work; account on completion, emit in order."""
    iterator = enumerate(items)
    pending, ready, spilled = {}, {}, {}
    # Checkpointed batches need only an ordered reference while an earlier
    # slow batch is running. Never retain their payloads in the reorder window.
    def room():
        return len(ready) + len(pending) < 2 * workers and len(spilled) < 64 * workers

    completed = restored = output = 0
    exhausted = False

    def report():
        extra = partial([item for _, item, _ in pending.values()]) if partial else {}
        progress(label, completed + extra.pop("done", 0), total, unit,
                 poolSize=workers, inFlight=len(pending), buffered=len(ready) + len(spilled),
                 restored=restored + extra.pop("restored", 0), **extra)

    report()
    while not exhausted or pending or ready or spilled:
        while not exhausted and len(pending) < workers and room():
            if pending and cost and spare() < cost:
                break
            entry = next(iterator, None)
            if entry is None:
                exhausted = True
                break
            index, item = entry
            key = cache.key(identify(item)) if cache else None
            result = cache.read(key) if cache else None
            if result is not None:
                ready[index] = item, result
                restored += weight(item)
                completed += weight(item)
            else:
                pending[pool.submit(run, item)] = index, item, key
        while output in ready or output in spilled:
            if output in spilled:
                item, key = spilled.pop(output)
                payload = cache.read(key)
                if payload is None:
                    raise ValueError("待合并取证分片校验失败")
                yield item, payload
                del payload
            else:
                yield ready.pop(output)
            output += 1
        report()
        if (not exhausted and len(pending) < workers and room()
                and (not cost or spare() >= cost)):
            continue
        if pending:
            done, _ = wait(pending, timeout=1, return_when=FIRST_COMPLETED)
            for task in done:
                index, item, key = pending.pop(task)
                result = task.result()
                if cache and (reusable is None or reusable(result)):
                    cache.save(key, result)
                    if index != output:
                        spilled[index] = item, key
                    else:
                        ready[index] = item, result
                else:
                    ready[index] = item, result
                completed += weight(item)
                del task, result
            done.clear()
            report()
