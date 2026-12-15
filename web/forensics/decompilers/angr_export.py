"""One isolated interpreter and one normalized CFG per input."""
from base64 import b64encode
import gc
from importlib.metadata import version
import json
import logging
import signal
import sys
from time import monotonic


def expired(*_):
    raise TimeoutError("angr exceeded 60 seconds")


def _decompiler(project):
    # Private hook, scoped to the inspected version and this project's KB.
    if version("angr") != "10.0.8":
        return project.analyses.Decompiler
    from angr.analyses.decompiler.decompiler import Decompiler

    initialized = None

    class ImageDecompiler(Decompiler):
        def _set_global_variables(self):
            nonlocal initialized
            manager = self.kb.variables["global"]
            if manager is not initialized:
                # The stock pass scans every ELF symbol to fill missing globals.
                # Publish only after success, including in the event of SIGALRM.
                super()._set_global_variables()
                initialized = manager

    return project.analyses[ImageDecompiler]


def _build(project, seeds, sink, start):
    last = None

    def report(percentage, text=None, cfg=None, *, ready=False, **kwargs):
        nonlocal last
        now = monotonic()
        if not ready and last is not None and now - last < 1:
            return
        last = now
        data = dict(percent=100 if ready else min(99.9, round(float(percentage), 1)),
                    seconds=round(now - start, 1))
        if cfg is not None:
            data.update(nodes=len(cfg.graph), functions=len(cfg.functions))
        sink.write("@cfg\t" + json.dumps(data) + "\n")

    # Keep every verified entry (including cache hits), symbols, unwind data
    # and control-flow discoveries. Avoid speculative scans of unclaimed bytes.
    options = dict(function_prologues=False, force_smart_scan=False, force_complete_scan=False) if seeds else {}
    cfg = project.analyses.CFGFast(normalize=True, function_starts=seeds,
                                   progress_callback=report, **options)
    report(100, cfg=cfg, ready=True)
    return cfg.model


def _code(decompile, project, model, mapped):
    if mapped is None:
        raise ValueError("ELF mapping mismatch")
    fn = project.kb.functions.get(mapped)
    if fn is None or fn.addr != mapped or fn.is_simprocedure:
        raise ValueError("no native function at exact entry")
    result = decompile(fn, cfg=model, use_cache=False, update_cache=False)
    text = result.codegen.text if result.codegen else ""
    if not text.strip():
        raise ValueError("empty decompilation")
    return text


def export(binary, targets, output, limit):
    start = monotonic()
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

    with open(output, "w", encoding="ascii", buffering=1) as sink:
        model = _build(project, seeds, sink, start)
        del seeds
        gc.collect()
        decompile = _decompiler(project)
        signal.signal(signal.SIGALRM, expired)
        sink.write("@pool\t1\t1\n")
        for address, mapped in entries.items():
            start = monotonic()
            status = "ok"
            try:
                signal.alarm(60)
                text = _code(decompile, project, model, mapped)
            except Exception as exc:
                status, text = "error", f"{type(exc).__name__}: {exc}"
            finally:
                signal.alarm(0)
            elapsed = int((monotonic() - start) * 1000)
            encoded = b64encode(text.encode("utf-8", "replace")).decode("ascii")
            sink.write(f"{address}\t{status}\t{elapsed}\t{encoded}\n")


if __name__ == "__main__":
    export(*sys.argv[1:])
