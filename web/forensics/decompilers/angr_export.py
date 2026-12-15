"""Isolated angr workers. Every CFG uses the full input and the same entry seeds."""
from base64 import b64encode
from collections import deque
import logging
from multiprocessing import get_context
from multiprocessing.connection import wait
from pathlib import Path
import signal
import sys
from time import monotonic

import psutil


MIB = 1024 ** 2


def expired(*_):
    raise TimeoutError("angr exceeded 60 seconds")


def _worker(pipe, binary, targets):
    # Import native libraries only inside the fresh interpreter. Never fork
    # a process with a live loader, solver, or knowledge base.
    import angr

    logging.getLogger("angr").setLevel(logging.ERROR)
    project = angr.Project(binary, auto_load_libs=False, use_sim_procedures=False)
    image = project.loader.main_object
    entries, seeds = {}, []
    with open(targets) as source:
        for line in source:
            address, offset, requested = map(int, line.split())
            mapped = address - image.linked_base + image.mapped_base
            if image.addr_to_offset(mapped) != offset:
                mapped = None
            else:
                seeds.append(mapped)
            if requested:
                entries[address] = mapped
    cfg = project.analyses.CFGFast(normalize=True, function_starts=seeds)
    signal.signal(signal.SIGALRM, expired)
    pipe.send(None)
    while True:
        try:
            address = pipe.recv()
        except EOFError:
            return
        start = monotonic()
        status = "ok"
        try:
            mapped = entries[address]
            if mapped is None:
                raise ValueError("ELF mapping mismatch")
            fn = cfg.kb.functions.get(mapped)
            if fn is None or fn.addr != mapped or fn.is_simprocedure:
                raise ValueError("no native function at exact entry")
            signal.alarm(60)
            result = project.analyses.Decompiler(fn, cfg=cfg.model, use_cache=False, update_cache=False)
            text = result.codegen.text if result.codegen else ""
            if not text.strip():
                raise ValueError("empty decompilation")
        except Exception as exc:
            status, text = "error", f"{type(exc).__name__}: {exc}"
        finally:
            signal.alarm(0)
        elapsed = int((monotonic() - start) * 1000)
        pipe.send((address, status, elapsed, text))


def _row(sink, address, status, elapsed, text):
    encoded = b64encode(text.encode("utf-8", "replace")).decode("ascii")
    sink.write(f"{address}\t{status}\t{elapsed}\t{encoded}\n")


def export(binary, targets, output, limit):
    with open(targets) as source:
        todo = deque(addr for addr, _, requested in (map(int, line.split()) for line in source) if requested)
    if not todo:
        return
    limit = min(int(limit), len(todo))
    ctx = get_context("spawn")
    workers = {}
    active = {}
    peak = Path(binary).stat().st_size

    def start():
        parent, child = ctx.Pipe()
        proc = ctx.Process(target=_worker, args=(child, binary, targets))
        try:
            proc.start()
        except OSError:
            parent.close()
            raise
        finally:
            child.close()
        workers[parent] = proc

    def stop(pipe):
        proc = workers.pop(pipe)
        pipe.close()
        if proc.is_alive():
            proc.terminate()
        proc.join(timeout=2)
        if proc.is_alive():
            proc.kill()
            proc.join()
        proc.close()

    with open(output, "w", encoding="ascii", buffering=1) as sink:
        previous = None
        sample_at = 0
        retire = False
        try:
            start()
            while workers:
                counts = len(workers), len(active)
                if previous != counts:
                    sink.write(f"@pool\t{counts[0]}\t{counts[1]}\n")
                    previous = counts
                for pipe in wait(list(workers), timeout=1):
                    address = active.pop(pipe, None)
                    try:
                        row = pipe.recv()
                    except (EOFError, OSError):
                        stop(pipe)
                        if address is not None:
                            _row(sink, address, "error", 0, "angr worker exited during decompilation")
                        # Do not keep spawning replacements after a failed load or crash.
                        limit = len(workers)
                        if not workers and todo:
                            raise RuntimeError("angr workers stopped before completing the requested entries")
                        continue
                    if address is not None:
                        if not row or row[0] != address:
                            raise ValueError("angr worker returned an unexpected entry")
                        _row(sink, *row)
                    elif row is not None:
                        raise ValueError("unexpected angr startup message")
                    if retire and len(workers) > 1:
                        stop(pipe)
                        retire = False
                    elif todo:
                        address = todo.popleft()
                        try:
                            pipe.send(address)
                        except OSError:
                            todo.appendleft(address)
                            stop(pipe)
                            limit = len(workers)
                            if not workers:
                                raise
                            continue
                        active[pipe] = address
                    else:
                        stop(pipe)
                if not todo:
                    # A late CFG may still be loading after every address was assigned.
                    for pipe in workers.keys() - active.keys():
                        stop(pipe)
                    continue
                now = monotonic()
                if not active or now < sample_at:
                    continue
                sample_at = now + 1
                measured = True
                for proc in workers.values():
                    try:
                        peak = max(peak, psutil.Process(proc.pid).memory_info().rss)
                    except psutil.Error:
                        measured = False
                memory = psutil.virtual_memory()
                spare = memory.available - max(1024 * MIB, memory.total // 10)
                cost = peak * 5 // 4 + 512 * MIB
                # Measure a complete CFG before admitting more. Reserve for all
                # new processes now, even if their RSS has not risen yet.
                retire = False
                if measured and len(active) == len(workers) and spare >= cost:
                    for _ in range(min(limit - len(workers), spare // cost, len(todo))):
                        try:
                            start()
                        except OSError:
                            # Existing workers can still finish the queue.
                            limit = len(workers)
                            break
                elif spare < 0 and len(workers) > 1:
                    # Discard a cold, unassigned replica first. Active workers
                    # finish their current entry before retiring.
                    cold = workers.keys() - active.keys()
                    if cold:
                        stop(next(iter(cold)))
                    else:
                        retire = True
        finally:
            for pipe in list(workers):
                stop(pipe)


if __name__ == "__main__":
    export(*sys.argv[1:])
