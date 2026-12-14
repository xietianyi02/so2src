"""Bounded, ordered function evidence batches. No model calls or source decisions."""

from collections import deque
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
import json
from multiprocessing import get_context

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


def decompile(work, original, units, kuna, progress):
    from stage_runtime import execute
    flags = ["--json", "--omit", "aliases,ranges,line_mappings",
             "--max-fn-seconds", "6", "--max-fn-memory", "640"]

    def fetch(batch):
        if not kuna:
            return {}, "Kuna 未安装，使用 Capstone 反汇编"
        if len(batch) == 1:
            args = ["decompile", original, hex(batch[0]["address"]), "--addr"]
        else:
            args = ["decompile-all", original, "--jobs", "1"]
            for unit in batch:
                args.extend(("--addr", hex(unit["address"])))
        log = execute([kuna, *args, *flags], work, timeout=8 + 6 * len(batch))
        if log["code"]:
            return {}, log["stderr"] or f"工具退出 {log['code']}"
        rows = {}
        try:
            for fn in json.loads(log["stdout"])["functions"]:
                key = fn["address"]
                if type(key) is int:
                    rows[key] = fn if key not in rows else None
        except (KeyError, TypeError, ValueError) as exc:
            return {}, str(exc)
        return rows, ""

    label = "收集函数反编译证据"
    done = 0
    progress(label, done, len(units), "函数")
    for batch in groups(units, 128, 128 << 10):
        rows, error = fetch(batch)
        for unit in batch:
            address = unit["address"]
            fn = rows.get(address)
            reason = error
            if kuna and len(batch) > 1 and (not fn or fn.get("error")):
                # Missing or ambiguous addresses get the original single-entry path.
                single, reason = fetch([unit])
                fn = single.get(address)
            yield unit, fn, reason
            done += 1
            progress(label, done, len(units), "函数")
