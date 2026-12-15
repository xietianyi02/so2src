"""Spawn a short-lived evidence process without sharing the web server or its DB handles."""

from concurrent.futures import ProcessPoolExecutor
from multiprocessing import get_context
from threading import Condition, Lock
import traceback
from types import SimpleNamespace

from forensics.stages import EvidenceStages
from run_store import RunStore
from toolchains.build import BuildStages


class EvidenceWorker(EvidenceStages, BuildStages):
    def folder(self, state):
        return self.root / state["job"]


def _collect(state, root, db, entries, paths, directories, snapshot):
    worker = EvidenceWorker()
    worker.root = root
    worker.store = RunStore(db)
    library = SimpleNamespace(lock=Lock(), paths=paths, entries=entries)
    worker.ws = SimpleNamespace(library=library, debug_directories=directories)
    try:
        from forensics.shared_cache import acquire
        work = worker.folder(state)
        name = next((entry["name"] for entry in entries if entry["id"] == state["lib"]), "ELF")
        with acquire(work, snapshot, name) as cache:
            worker.cache_dir = cache
            if state.get("scheduler") != "graph":
                return worker.evidence(state)
            from forensics import evidence_bundle, streaming
            restored, reason = evidence_bundle.restore(worker, state, snapshot, streaming.Progress(work))
            if restored is not None:
                return restored
            changes, payload = worker.evidence(state)
            saved = evidence_bundle.save(worker, state, snapshot, changes, payload)
            payload["bundleStatus"] = f"{reason} · {saved}"
            return changes, payload
    except Exception:
        traceback.print_exc()
        raise


# Each snapshot has an exclusive cache lease. Wait before spawning a worker
# so duplicate inputs neither contend for that lease nor occupy both slots.
_slots = Condition()
_active_snapshots = set()


def isolated(runner, state):
    from elf_verify import digest
    from forensics.streaming import Progress
    work = runner.folder(state)
    Progress(work)("等待取证进程")
    snapshot = digest(work / "original.so")
    with _slots:
        _slots.wait_for(lambda: len(_active_snapshots) < 2 and snapshot not in _active_snapshots)
        _active_snapshots.add(snapshot)
    try:
        library = runner.ws.library
        with library.lock:
            entries = [dict(id=e["id"], name=e["name"]) for e in library.entries]
            paths = dict(library.paths)
        with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn")) as pool:
            return pool.submit(_collect, state, runner.root, runner.store.path, entries, paths,
                               getattr(runner.ws, "debug_directories", ()), snapshot).result()
    finally:
        with _slots:
            _active_snapshots.remove(snapshot)
            _slots.notify_all()
