"""Bounded, ordered function evidence batches. No model calls or source decisions."""

from collections import deque
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from time import monotonic
import sqlite3
from functools import lru_cache
import json
from multiprocessing import get_context

from forensics.prior_evidence import previous

from capstone import Cs, CS_ARCH_X86, CS_MODE_64


def groups(units, count, size):
    batch, used = [], 0
    for unit in units:
        if batch and (len(batch) >= count or used + unit["size"] > size):
            yield batch
            batch, used = [], 0
        batch.append(unit)
        used += unit["size"]
    if batch:
        yield batch


@lru_cache(maxsize=1)
def _decoder():
    return Cs(CS_ARCH_X86, CS_MODE_64)


def _decode(rows, imports):
    from elf_verify import compiler_features
    decoder = _decoder()
    hints = dict(endbrEntries=0, gotCalls=0, framePointers=0, stackCanaries=0, v3Functions=0)
    results = []
    for address, raw in rows:
        unit = dict(address=address)
        compiler_features(raw, unit, imports, hints)
        unit["asm"] = "\n".join(f"{pc:#x}  {op} {args}"
                                for pc, _, op, args in decoder.disasm_lite(raw, address))
        results.append(unit)
    return results, hints


def _init_decoder(imports):
    global _imports
    _imports = imports


def _decode_batch(rows):
    return _decode(rows, _imports)


def instructions(stream, text, units, imports, hints, progress, parallel):
    label = "反汇编与编译器特征"
    progress(label, 0, len(units), "函数")
    done = 0

    def read(batch):
        for unit in batch:
            stream.seek(text["sh_offset"] + unit["address"] - text["sh_addr"])
            yield unit["address"], stream.read(unit["size"])

    def merge(batch, output):
        nonlocal done
        results, counts = output
        for unit, fields in zip(batch, results, strict=True):
            if fields["address"] != unit["address"]:
                raise ValueError("反汇编分片地址不符")
            unit.update(fields)
        for key, value in counts.items():
            hints[key] += value
        done += len(batch)
        progress(label, done, len(units), "函数")

    batches = groups(units, 256, 256 << 10)
    from forensics.capacity import Capacity, MIB
    workers = Capacity().slots(cost=384 * MIB) if parallel else 1
    if not parallel or workers == 1 or text["sh_size"] < 2 << 20:
        for batch in batches:
            merge(batch, _decode(read(batch), imports))
        return
    with ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn"),
                             initializer=_init_decoder, initargs=(imports,)) as pool:
        pending = deque()
        for batch in batches:
            pending.append((batch, pool.submit(_decode_batch, list(read(batch)))))
            if len(pending) >= 2 * workers:
                ready, future = pending.popleft()
                merge(ready, future.result())
        for ready, future in pending:
            merge(ready, future.result())


def decompile(work, original, units, kuna, progress, *, snapshot=None, cache_dir=None, stats=None):
    from elf_verify import digest
    from forensics.capacity import BatchCache, Capacity, MIB, ordered
    from stage_runtime import execute
    flags = ["--json", "--omit", "aliases,ranges,line_mappings",
             "--max-fn-seconds", "6", "--max-fn-memory", "640"]

    label = "Kuna 反编译"
    progress(label, 0, len(units), "函数")
    if not kuna:
        for i, unit in enumerate(units, 1):
            yield unit, None, "Kuna 未安装，使用 Capstone 反汇编"
            progress(label, i, len(units), "函数")
        return

    maximum = Capacity().maximum
    workers = min(2, maximum)
    jobs = min(3, maximum // workers)
    limit = 512
    # Each child maps the input. Reserve room for another group of workers
    # in addition to the system reserve already deducted by spare().
    cost = original.stat().st_size + jobs * 640 * MIB

    def valid(fn, unit):
        return (isinstance(fn, dict) and fn.get("address") == unit["address"]
                and not fn.get("error") and isinstance(fn.get("code"), str) and bool(fn["code"].strip()))

    def identity(unit):
        return unit["address"], unit["size"]

    def fetch(batch, lanes):
        if len(batch) == 1:
            args = ["decompile", original, hex(batch[0]["address"]), "--addr"]
        else:
            lanes = min(lanes, len(batch))
            args = ["decompile-all", original, "--jobs", str(lanes)]
            if lanes > 1:
                args.extend(("--jobs-chunk", str((len(batch) + lanes - 1) // lanes)))
            for unit in batch:
                args.extend(("--addr", hex(unit["address"])))
        log = execute([kuna, *args, *flags], work, timeout=60 + 6 * len(batch))
        if log["code"]:
            return {}, log["stderr"][-512:] or f"工具退出 {log['code']}"
        rows = {}
        try:
            for fn in json.loads(log["stdout"])["functions"]:
                key = fn["address"]
                if type(key) is int:
                    rows[key] = fn if key not in rows else None
        except (KeyError, TypeError, ValueError) as exc:
            return {}, str(exc)
        return rows, ""

    tool = digest(kuna)
    context = ["decompile-function-v2", snapshot, tool, flags]
    # Spool results before retrying. Only addresses of missing functions
    # survive each pass in memory, so unrelated failures share one tool load.
    with TemporaryDirectory(dir=work) as tmp, ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="decompile") as pool:
        path = ((cache_dir or work) if snapshot else Path(tmp)) / "decompile-functions.sqlite"
        with closing(sqlite3.connect(path, timeout=30)) as db:
            store = BatchCache(db, context)
            negatives = BatchCache(db, ["terminal-v1", context])
            pending, errors = [], {}
            for i, unit in enumerate(units, 1):
                key = identity(unit)
                if not valid(store.read(store.key(key)), unit):
                    error = negatives.read(negatives.key(key))
                    if isinstance(error, str) and error:
                        errors[key] = error
                    else:
                        pending.append(unit)
                if i % 1024 == 0:
                    progress(label, i - len(pending), len(units), "函数", restored=i - len(pending),
                             failed=len(errors))
            if pending and not errors:
                prior = previous(work, cache_dir, snapshot, "Kuna", len(units),
                                 {u["address"] for u in pending})
                if prior:
                    errors.update((identity(u), prior[u["address"]][1]) for u in pending)
                    negatives.save_many((negatives.key(k), v) for k, v in errors.items())
                    pending.clear()
            restored = len(units) - len(pending)
            if stats is not None:
                stats.update(restored=restored - len(errors), cachedFailures=len(errors))

            lock = Lock()

            def resolve(batch):
                nonlocal processed, outstanding
                started = monotonic()
                rows, reason = fetch(batch, lanes)
                elapsed = monotonic() - started
                good, missing = [], []
                for unit in batch:
                    fn = rows.get(unit["address"])
                    if valid(fn, unit):
                        good.append((store.key(identity(unit)), fn))
                    else:
                        missing.append(unit)
                with closing(sqlite3.connect(path, timeout=30)) as writer:
                    BatchCache(writer, context).save_many(good)
                retry = attempt == 0 or (attempt == 1 and reason and len(batch) > 1)
                with lock:
                    # Retain the initial failure as well as the outcome of each retry.
                    with (work / "kuna-batches.jsonl").open("a") as log:
                        entry = dict(round=attempt+1, seconds=round(elapsed, 3),
                                     addresses=[hex(u["address"]) for u in batch],
                                     accepted=len(good), retry=bool(retry and missing),
                                     failures={hex(u["address"]): reason or str(
                                         (rows.get(u["address"]) or {}).get("error") or "无有效结果"
                                     )[:512] for u in missing})
                        log.write(json.dumps(entry, ensure_ascii=False)+"\n")
                    processed += len(good) if retry else len(batch)
                    outstanding -= len(batch)
                return missing, reason, retry, entry["failures"]

            # Serial Kuna mode isolates pool failures without a separate
            # binary load per missing address. Split failed commands once more.
            for attempt, (size, lanes) in enumerate(((limit, jobs), (64, 1), (8, 1))):
                if not pending:
                    break
                again = []
                processed = len(units) - len(pending)
                outstanding = len(pending)

                def report(step, done, total, unit, **details):
                    with lock:
                        count, remaining = processed, outstanding
                    details.update(restored=restored, jobsPerBatch=lanes, batchLimit=size, retryRound=attempt+1,
                                   retrying=remaining if attempt else 0)
                    progress(step, count, len(units), unit, **details)

                batches = groups(pending, size, 512 << 10)
                for batch, (missing, reason, retry, failures) in ordered(
                        pool, workers, batches, resolve, report, label, len(pending), "函数",
                        weight=len, cost=cost if lanes > 1 else original.stat().st_size + 896 * MIB):
                    if retry:
                        again.extend(missing)
                    else:
                        terminal = []
                        for unit in missing:
                            key = identity(unit)
                            error = failures[hex(unit["address"])]
                            errors[key] = error
                            if not reason and error != "无有效结果":
                                terminal.append((negatives.key(key), error))
                        negatives.save_many(terminal)
                pending = again

            progress(label, len(units), len(units), "函数", restored=restored, failed=len(errors))
            for i, unit in enumerate(units, 1):
                key = identity(unit)
                fn = store.read(store.key(key))
                if key not in errors and not valid(fn, unit):
                    raise ValueError("反编译函数检查点校验失败")
                yield unit, fn, errors.get(key, "")
                progress("合并反编译证据与源码安全检查", i, len(units), "函数")
