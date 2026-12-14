"""Spawn a short-lived evidence process without sharing the web server or its DB handles."""

from concurrent.futures import ProcessPoolExecutor
from multiprocessing import get_context
from threading import Lock
import traceback
from types import SimpleNamespace

from forensics.stages import EvidenceStages
from run_store import RunStore
from toolchains.build import BuildStages


class EvidenceWorker(EvidenceStages, BuildStages):
    def folder(self, state):
        return self.root / state["job"]


def _collect(state, root, db, entries, paths, directories):
    worker = EvidenceWorker()
    worker.root = root
    worker.store = RunStore(db)
    library = SimpleNamespace(lock=Lock(), paths=paths, entries=entries)
    worker.ws = SimpleNamespace(library=library, debug_directories=directories)
    try:
        return worker.evidence(state)
    except Exception:
        traceback.print_exc()
        raise


# The queue can run other stages concurrently. Admit only one full ELF image
# at a time, with bounded parallelism inside the image.
_slot = Lock()


def isolated(runner, state):
    from forensics.streaming import Progress
    Progress(runner.folder(state))("等待取证进程")
    with _slot:
        library = runner.ws.library
        with library.lock:
            entries = [dict(id=e["id"], name=e["name"]) for e in library.entries]
            paths = dict(library.paths)
        with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn")) as pool:
            return pool.submit(_collect, state, runner.root, runner.store.path, entries, paths,
                               getattr(runner.ws, "debug_directories", ())).result()
