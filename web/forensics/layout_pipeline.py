"""Independent DWARF readers, bounded concurrent target compilers, job-local checkpoints."""

from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from contextlib import ExitStack, closing
from multiprocessing import get_context
from threading import local
import gc
from hashlib import sha256
import inspect
import json
import logging
import os
from pathlib import Path
import shutil
import sqlite3

import elftools

import run_metrics

from dwarf_header_gen import TargetLayouts, header
from forensics import dwarf, header_probe, streaming
from forensics.capacity import ProbeWindow, MIB, spare


def identity(data):
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _generator_key(profile):
    """Only code which interprets the CU, emits declarations or probes target headers."""
    from project_layout import ranges
    from source_batches import compiler_init

    root = Path(__file__).resolve().parent.parent
    sources = [
        "dwarf_header_gen.py", "forensics/dwarf.py", "forensics/source_paths.py",
        "forensics/cpp_declarations.py", "forensics/itanium.py", "forensics/itanium_ast.cpp",
        "forensics/header_probe.py", "forensics/target_headers.py",
    ]
    if profile.get("kind") == "blink":
        sources.extend(("blink_toolchain.py", "gnu_guest.py", "target_paths.py"))
    files = [(name, sha256((root / name).read_bytes()).hexdigest()) for name in sources]
    # These modules also contain unrelated schedulers and evidence passes.
    helpers = (streaming.UnitScope, streaming.detached, ranges, compiler_init,
               _prepare, _finalize, header_probe._command)
    return identity(["layout-generator-v2", files, [inspect.getsource(fn) for fn in helpers]])


def context_keys(profile, snapshot, pending, work, *, defined, bindings):
    """Invalidate previous work when tools, search roots or generator inputs change."""
    if not snapshot:
        return ()
    digest = sha256()
    update = digest.update

    def stamp(path):
        try:
            meta = path.stat()
        except FileNotFoundError:
            if not path.is_symlink():
                raise
            meta = path.lstat()
        update(repr((str(path), meta.st_dev, meta.st_ino, meta.st_mode, meta.st_size,
                            meta.st_mtime_ns, meta.st_ctime_ns)).encode())

    try:
        update(_generator_key(profile).encode())
        # Key on the actual ELF symbol and ABI inputs, not every project_layout edit.
        update(identity(defined).encode())
        # Qualified C++ names are tuples. Preserve scope boundaries as arrays,
        # since JSON object keys cannot represent tuples.
        update(identity(sorted(bindings.items())).encode())
        languages = profile.get("targetHeaderLanguages") or [profile["language"]]
        if "c++" in languages:
            import ziglang
            cxx = shutil.which("clang++") or shutil.which("c++")
            if not cxx:
                raise ValueError("C++ compiler unavailable for layout fingerprint")
            stamp(Path(cxx).resolve())
            abi = Path(ziglang.__file__).parent / "lib/libcxxabi"
            stamp(abi / "src/demangle/ItaniumDemangle.h")
            for directory in (abi / "src/demangle", abi / "include"):
                for file in sorted(directory.rglob("*.h")):
                    stamp(file)
        for lang in languages:
            _, command = header_probe._command(dict(profile, language=lang))
            update(repr(command).encode())
            stamp(Path(shutil.which(command[0]) or command[0]).resolve())
        if profile.get("kind") == "blink":
            roots = {"toolchain": Path(profile["root"]), "sysroot": Path(profile["sysroot"])}
            stamp(roots["toolchain"] / "blink")
            stamp(roots["toolchain"] / profile["cc"])
            for scope, files in profile.get("lockedInputs", {}).items():
                for name in sorted(files):
                    stamp(roots[scope] / name)
        if profile.get("kind") != "oci":
            visited = set()
            def visit(path):
                path = path.resolve()
                if path in visited:
                    return
                if path == Path(path.anchor):
                    raise ValueError("unbounded include root")
                visited.add(path)
                stamp(path)
                for child in sorted(path.iterdir()):
                    if child.is_dir():
                        if child.is_symlink():
                            # Do not recursively follow links outside the target tree.
                            if not any(child.resolve().is_relative_to(root) for root in roots):
                                raise ValueError("untracked include directory")
                        visit(child)
                    else:
                        stamp(child)
            roots = {root for _, root in dwarf.header_roots(profile) if root.is_dir()}
            if not roots:
                raise ValueError("no accessible target header roots")
            for root in sorted(roots):
                visit(root)
        env = {k: os.environ.get(k) for k in ("PATH", "SDKROOT", "COMPILER_PATH", "GCC_EXEC_PREFIX")}

        def key(config):
            return identity([snapshot, elftools.__version__, config, pending, digest.hexdigest(), env])

        if profile.get("linkMode", "shared") == "shared":
            # The original shared-library profile omitted the default mode.
            # Also read entries written while the default was explicit.
            base = {k: v for k, v in profile.items() if k != "linkMode"}
            return key(base), key(dict(base, linkMode="shared"))
        return (key(profile),)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, ImportError) as exc:
        # An incomplete inventory cannot justify reusing earlier declarations.
        logging.getLogger(__name__).warning("Layout cache disabled: %s: %s", type(exc).__name__, exc)
        return ()


class Probes:
    def __init__(self, pool, work, window):
        self.window = window
        self.pool = pool
        self.work = work
        self.shared = {}
        self.hits = 0

    def check(self, source, *args):
        with self.window.worker():
            records, rejected = header_probe.check(*args)
        for probe in records:
            run_metrics.record(self.work, "headerProbe", phase="interface", file=source, **probe)
        return records, rejected

    def submit(self, source, profile, includes, types, forwards):
        key = identity([profile, includes, types, forwards])
        future = self.shared.get(key)
        if future is not None and future.done():
            records, _ = future.result()
            if records and not records[-1]["ok"]:
                future = None
        if future is not None:
            self.hits += 1
            return future
        self.window.enqueue()
        future = self.pool.submit(self.check, source, profile, includes, types, forwards)
        self.shared[key] = future
        if len(self.shared) > 128:
            del self.shared[next(iter(self.shared))]
        return future


def render(plan, debug, profile, defined, bindings, pending, progress, *,
           work=None, snapshot=None, external=None, path=None, cache_dir=None):
    units = [tu for tu in plan if tu.get("cuOffset") is not None]
    if not units:
        return {}
    label = "分析目标类型布局" if external is None else "合并依赖类型布局"
    total = len(units)
    progress(label, 0, total)
    keys = (context_keys(profile, snapshot, pending is not None, work, defined=defined, bindings=bindings)
            if work and external is None else ())
    capacity = ProbeWindow(work)
    active, results = {}, {}
    restored = 0

    def apply(tu, row):
        text, skipped, manifest, includes = row
        tu.update(headerText=text, unsupportedTypes=skipped)
        results[tu["source"]] = manifest
        if pending is not None:
            pending[tu["source"]] = includes

    with closing(sqlite3.connect((cache_dir or work) / "layout-index.sqlite" if keys else ":memory:")) as db, capacity, \
            ThreadPoolExecutor(max_workers=capacity.maximum, thread_name_prefix="header") as pool:
        db.execute("CREATE TABLE IF NOT EXISTS layouts (id TEXT PRIMARY KEY, data TEXT, digest TEXT)")
        probes = Probes(pool, work, capacity)

        def publish():
            progress(label, len(results), total, "项", active=len(active), restored=restored,
                     shared=probes.hits, checkpointed=bool(keys))

        def collect(index, row):
            tu, token = todo[index]
            records = row[2]["headerProbes"]
            # A completed compiler rejection leaves a valid partial manifest.
            # Preserve its rejected types. Do not persist process exceptions.
            if token and (not records or records[-1]["ok"] or records[-1].get("sha256")):
                data = json.dumps(row, ensure_ascii=False)
                with db:
                    db.execute("INSERT OR REPLACE INTO layouts VALUES (?,?,?)",
                               (token, data, sha256(data.encode()).hexdigest()))
            apply(tu, row)

        todo = []
        for tu in units:
            tokens = [identity([key, tu["cuOffset"], tu["language"], tu["source"]]) for key in keys]
            for token in tokens:
                cached = db.execute("SELECT data,digest FROM layouts WHERE id=?", (token,)).fetchone()
                if cached and sha256(cached[0].encode()).hexdigest() == cached[1]:
                    apply(tu, json.loads(cached[0]))
                    restored += 1
                    break
            else:
                todo.append((tu, tokens[0] if tokens else None))
        publish()
        if todo:
            # Resolve headers before giving the local stream exclusively to its reader.
            sizes = [debug.get_CU_at(tu["cuOffset"]).size for tu, _ in todo]
            context = (profile, defined, bindings, external, pending is not None)
            with ExitStack() as stack:
                readers = _readers(stack, debug, path, context, sizes, capacity)
                _schedule(readers, todo, sizes, capacity, probes, active, publish, collect)
    return {tu["source"]: results[tu["source"]] for tu in units}


# The local reader owns the evidence process's existing streams. A second
# interpreter opens the same snapshot with independent cursors and DIE caches.
_reader = local()


def _init_reader(debug, path, context):
    if debug is None:
        from elftools.elf.elffile import ELFFile
        with path.open("rb") as stream:
            debug = ELFFile(stream).get_dwarf_info(follow_links=False)
    _reader.debug = debug
    _reader.context = context
    _reader.units = {}
    _reader.released = 0


def _readers(stack, debug, path, context, sizes, capacity):
    first = stack.enter_context(ThreadPoolExecutor(
        max_workers=1, thread_name_prefix="dwarf", initializer=_init_reader,
        initargs=(debug, None, context)))
    readers = [first]
    expanded = sum(section.size for name, section in vars(debug).items()
                   if name.endswith("_sec") and section)
    if (path is not None and len(sizes) > 1 and capacity.cpus > 1
            and spare() >= expanded + 1024 * MIB):
        readers.append(stack.enter_context(ProcessPoolExecutor(
            max_workers=1, mp_context=get_context("spawn"), initializer=_init_reader,
            initargs=(None, path, context))))
    return readers


def _prepare(index, offset, language):
    profile, defined, bindings, external, _ = _reader.context
    cu = streaming.detached(_reader.debug.get_CU_at(offset))
    # Only immutable probe inputs cross the process boundary. Keep the CU
    # and its partially resolved types here until its probe result comes back.
    layouts = TargetLayouts(cu, "so2src_", external, dict(profile, language=language),
                            defined, bindings, submit=lambda *args: args)
    _reader.units[index] = (cu, layouts)
    request = layouts.probe_future
    del layouts.probe_future
    return request


def _finalize(index, result):
    cu, layouts = _reader.units.pop(index)
    layouts.finish(result)
    manifest = {}
    includes = {} if _reader.context[-1] else None
    text, skipped = header(cu, prepared=layouts, manifest=manifest, pending_includes=includes)
    del cu, layouts
    _reader.released += 1
    if not _reader.units or _reader.released >= 3 or spare() < 1536 * MIB:
        gc.collect()
        _reader.released = 0
    return text, skipped, manifest, includes


def _schedule(readers, todo, sizes, capacity, probes, active, publish, collect):
    """One coordinator owns futures, probe deduplication, progress and SQLite."""
    cursor = 0
    while active or cursor < len(todo):
        # Multiple units may share one check. Retain each unit's reader affinity.
        for index, (reader, phase, future) in list(active.items()):
            if phase == "ready" or not future.done():
                continue
            value = future.result()
            if phase == "prepare":
                check = probes.submit(todo[index][0]["source"], *value)
                active[index] = reader, "check", check
            elif phase == "check":
                active[index] = reader, "ready", future
            else:
                del active[index]
                collect(index, value)
            del value

        busy = {r for r, phase, _ in active.values() if phase in ("prepare", "finish")}
        for reader in readers:
            if reader in busy:
                continue
            ready = next((i for i, (r, phase, _) in active.items()
                          if r is reader and phase == "ready"), None)
            if cursor < len(todo):
                cost = max(768 * MIB, 384 * MIB + 128 * sizes[cursor])
                # Account for the other reader's in-flight allocation before
                # expanding another unit. One oversized unit can always advance.
                reserved = sum(max(768 * MIB, 384 * MIB + 128 * sizes[i])
                               for i, (_, phase, _) in active.items() if phase == "prepare")
                room = not active or (len(active) < capacity.depth(cost) and spare() >= cost + reserved)
                # Prefer feeding idle compilers, but bound the finalization backlog.
                feeding = sum(phase in ("prepare", "check") for _, phase, _ in active.values())
                if room and (ready is None or feeding < capacity.maximum):
                    tu = todo[cursor][0]
                    task = reader.submit(_prepare, cursor, tu["cuOffset"], tu["language"])
                    active[cursor] = reader, "prepare", task
                    cursor += 1
                    continue
            if ready is not None:
                result = active[ready][2].result()
                active[ready] = reader, "finish", reader.submit(_finalize, ready, result)
                del result

        capacity.stages(len(readers), [phase for _, phase, _ in active.values()])
        publish()
        tasks = [f for _, phase, f in active.values() if phase != "ready"]
        if tasks:
            wait(tasks, timeout=1, return_when=FIRST_COMPLETED)
