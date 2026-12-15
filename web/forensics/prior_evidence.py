"""Read terminal rows from pre-outcome-cache workbench jobs, never source drafts."""
from contextlib import closing
import json
import sqlite3
import zlib


def previous(work, cache, snapshot, engine, total, missing):
    # Older views lack a context identifier. Require the same cache generation
    # and exact agreement with the current context's entire success/miss split.
    if not missing or len(missing) >= total or cache is None or cache == work:
        return {}
    for marker in work.parent.glob("*/cache-generation"):
        folder = marker.parent
        if folder == work or folder.is_symlink() or marker.is_symlink():
            continue
        try:
            if marker.read_text() != cache.name:
                continue
            path = folder / "decompiler-views.sqlite"
            if not path.is_file() or path.is_symlink():
                continue
            with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                if db.execute("SELECT snapshot FROM metadata").fetchone() != (snapshot,):
                    continue
                # Require evidence that both engines finished, not placeholder
                # rows written when a tool process was interrupted.
                with (folder / "evidence-steps.jsonl").open() as stream:
                    if not any(json.loads(line)["label"] == "angr 反编译" for line in stream):
                        continue
                if db.execute("SELECT count(*) FROM views WHERE engine=?", (engine,)).fetchone()[0] != total:
                    continue
                rows = {}
                for address, code, error, ms in db.execute(
                        "SELECT address,code,error,millis FROM views WHERE engine=? AND (code IS NULL OR error!='')",
                        (engine,)):
                    va = int(address, 16)
                    if va not in missing or not error or va in rows:
                        break
                    if engine == "Ghidra":
                        if not error.startswith("首次反编译失败 · ") or ms is None:
                            break
                        if code is not None and not zlib.decompress(code).decode().strip():
                            break
                    elif engine != "Kuna" or error != "重试后反编译结果仍缺失或无效" or code is not None:
                        break
                    rows[va] = (code, error, ms)
                else:
                    if rows.keys() != missing:
                        continue
                    if engine == "Kuna":
                        # The legacy view used a generic error. Recover actual
                        # per-entry diagnostics from the final batch responses.
                        with (folder / "kuna-batches.jsonl").open() as stream:
                            for line in stream:
                                batch = json.loads(line)
                                if batch["retry"]:
                                    continue
                                for address, reason in batch["failures"].items():
                                    va = int(address, 16)
                                    if va in rows and isinstance(reason, str) and reason:
                                        rows[va] = (None, reason[:512], None)
                    return rows
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, zlib.error):
            continue
    return {}
