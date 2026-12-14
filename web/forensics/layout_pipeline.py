"""One DWARF reader, bounded concurrent target compilers, job-local checkpoints."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import closing
from functools import partial
import gc
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import sqlite3

import elftools

import run_metrics

from dwarf_header_gen import TargetLayouts, header
from forensics import dwarf, header_probe, streaming
from forensics.capacity import Capacity, MIB


def identity(data):
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def context_key(profile, snapshot, pending):
    """Invalidate previous work when tools, search roots or generator inputs change."""
    if not snapshot:
        return None
    digest = sha256()
    def stamp(path):
        try:
            meta = path.stat()
        except FileNotFoundError:
            if not path.is_symlink():
                raise
            meta = path.lstat()
        digest.update(repr((str(path), meta.st_dev, meta.st_ino, meta.st_mode, meta.st_size,
                            meta.st_mtime_ns, meta.st_ctime_ns)).encode())

    try:
        source = Path(__file__).resolve().parent
        for file in sorted([*source.glob("*.py"), *source.glob("*.cpp"), *source.parent.glob("*.py")]):
            digest.update(file.read_bytes())
        languages = profile.get("targetHeaderLanguages") or [profile["language"]]
        for lang in languages:
            _, command = header_probe._command(dict(profile, language=lang))
            digest.update(repr(command).encode())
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
                return None
            for root in sorted(roots):
                visit(root)
        return identity([snapshot, elftools.__version__, profile, pending, digest.hexdigest(),
                         {k: os.environ.get(k) for k in ("PATH", "SDKROOT", "COMPILER_PATH", "GCC_EXEC_PREFIX")}])
    except (OSError, RuntimeError, ValueError, KeyError):
        # An incomplete inventory cannot justify reusing earlier declarations.
        return None


class Probes:
    def __init__(self, pool, work):
        self.pool = pool
        self.work = work
        self.shared = {}
        self.hits = 0

    def check(self, source, *args):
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
        future = self.pool.submit(self.check, source, profile, includes, types, forwards)
        self.shared[key] = future
        if len(self.shared) > 128:
            del self.shared[next(iter(self.shared))]
        return future


def render(plan, debug, profile, defined, bindings, pending, progress, *,
           work=None, snapshot=None, external=None):
    units = [tu for tu in plan if tu.get("cuOffset") is not None]
    if not units:
        return {}
    label = "分析目标类型布局" if external is None else "合并依赖类型布局"
    total = len(units)
    progress(label, 0, total)
    key = context_key(profile, snapshot, pending is not None) if work and external is None else None
    capacity = Capacity()
    active, results = {}, {}
    restored = 0

    def apply(tu, row):
        text, skipped, manifest, includes = row
        tu.update(headerText=text, unsupportedTypes=skipped)
        results[tu["source"]] = manifest
        if pending is not None:
            pending[tu["source"]] = includes

    with closing(sqlite3.connect(work / "layout-index.sqlite" if key else ":memory:")) as db, \
            ThreadPoolExecutor(max_workers=capacity.maximum, thread_name_prefix="header") as pool:
        db.execute("CREATE TABLE IF NOT EXISTS layouts (id TEXT PRIMARY KEY, data TEXT, digest TEXT)")
        probes = Probes(pool, work)

        def publish():
            progress(label, len(results), total, "项", active=len(active), restored=restored,
                     shared=probes.hits, checkpointed=bool(key))

        def finish(index):
            tu, cu, layouts, token = active.pop(index)
            layouts.finish(layouts.probe_future.result())
            manifest = {}
            includes = {} if pending is not None else None
            text, skipped = header(cu, prepared=layouts, manifest=manifest, pending_includes=includes)
            row = (text, skipped, manifest, includes)
            records = manifest["headerProbes"]
            if token and (not records or records[-1]["ok"]):
                data = json.dumps(row, ensure_ascii=False)
                with db:
                    db.execute("INSERT OR REPLACE INTO layouts VALUES (?,?,?)",
                               (token, data, sha256(data.encode()).hexdigest()))
            apply(tu, row)
            publish()

        def drain():
            ready, _ = wait([item[2].probe_future for item in active.values()], return_when=FIRST_COMPLETED)
            for index in list(active):
                if active[index][2].probe_future in ready:
                    finish(index)
            # TargetLayouts and CU DIEs form cycles. Release them before admission.
            gc.collect()

        for index, tu in enumerate(units):
            token = identity([key, tu["cuOffset"], tu["language"], tu["source"]]) if key else None
            if token:
                cached = db.execute("SELECT data,digest FROM layouts WHERE id=?", (token,)).fetchone()
                if cached and sha256(cached[0].encode()).hexdigest() == cached[1]:
                    apply(tu, json.loads(cached[0]))
                    restored += 1
                    publish()
                    continue
            base = debug.get_CU_at(tu["cuOffset"])
            cost = max(768 * MIB, 384 * MIB + 128 * base.size)
            while active and (len(active) >= capacity.slots(len(active), cost)
                              or any(item[2].probe_future.done() for item in active.values())):
                drain()
            cu = streaming.detached(base)
            layouts = TargetLayouts(cu, "so2src_", external, dict(profile, language=tu["language"]),
                                    defined, bindings, submit=partial(probes.submit, tu["source"]))
            active[index] = (tu, cu, layouts, token)
            del cu, layouts
            publish()
        while active:
            drain()
    return {tu["source"]: results[tu["source"]] for tu in units}
