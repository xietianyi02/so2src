"""SQLite job queue and durable records used by the graph and the web UI."""

from contextlib import closing
from datetime import datetime, timezone
import json
import sqlite3
from uuid import uuid4


UNFINISHED = ("queued", "running", "paused")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class RunStore:
    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS jobs(
                    id TEXT PRIMARY KEY, batch TEXT, lib TEXT, name TEXT, state TEXT,
                    stage TEXT, reason TEXT, changed TEXT, UNIQUE(batch, lib));
                CREATE TABLE IF NOT EXISTS events(
                    seq INTEGER PRIMARY KEY, job TEXT, stage TEXT, turn INTEGER, started TEXT,
                    finished TEXT, payload TEXT, UNIQUE(job, stage, turn));
                CREATE TABLE IF NOT EXISTS job_dependencies(
                    consumer TEXT, soname TEXT, provider TEXT, cyclic INTEGER,
                    PRIMARY KEY(consumer,soname));
                CREATE TABLE IF NOT EXISTS evidence_pauses(
                    batch TEXT NOT NULL, lib TEXT NOT NULL, released INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(batch,lib));
                CREATE TABLE IF NOT EXISTS isolated_batches(batch TEXT PRIMARY KEY);
                CREATE INDEX IF NOT EXISTS events_by_job ON events(job, seq);
            """)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=20)
        db.row_factory = sqlite3.Row
        return db

    def enqueue(self, db, batch, names, edges=()):
        libs = db.execute(
            "SELECT lib FROM members WHERE batch=? ORDER BY rowid", (batch,)
        ).fetchall()
        if not libs:
            raise ValueError("批次不存在或没有输入库")
        db.executemany(
            "INSERT OR IGNORE INTO jobs VALUES(?,?,?,?,?,?,?,?)",
            [
                (
                    uuid4().hex,
                    batch,
                    lib,
                    names.get(lib, lib),
                    "queued",
                    "input",
                    "等待调度",
                    now(),
                )
                for (lib,) in libs
            ],
        )

        jobs = dict(db.execute("SELECT lib,id FROM jobs WHERE batch=?", (batch,)))
        db.executemany("INSERT OR IGNORE INTO job_dependencies VALUES(?,?,?,?)",
                       [(jobs[c], name, jobs[p], cyclic) for c, name, p, cyclic in edges])

    def providers(self, consumer):
        with closing(self.connect()) as db:
            return {r["soname"]: dict(r) for r in db.execute(
                """SELECT d.soname,d.cyclic,j.id,j.lib,j.state FROM job_dependencies AS d
                   JOIN jobs AS j ON j.id=d.provider WHERE d.consumer=?""", (consumer,))}

    def batch_scope(self, job):
        """An explicitly isolated job can only consult the selected workspace files."""
        with closing(self.connect()) as db:
            return frozenset(lib for lib, in db.execute(
                """SELECT m.lib FROM jobs j JOIN isolated_batches b ON b.batch=j.batch
                   JOIN jobs m ON m.batch=b.batch WHERE j.id=?""", (job,))) or None

    def summaries(self):
        with closing(self.connect()) as db:
            return [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM jobs ORDER BY changed DESC,rowid DESC"
                )
            ]

    def detail(self, key):
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM jobs WHERE id=?", (key,)).fetchone()
            if row is None:
                return None
            events = []
            for r in db.execute(
                "SELECT stage,turn,started,finished,payload FROM events WHERE job=? ORDER BY seq",
                (key,),
            ):
                events.append(dict(r) | {"payload": json.loads(r["payload"])})
            return dict(row) | {"events": events}

    def recover_jobs(self):
        # Called only by the new workspace lock owner before it starts any worker.
        with closing(self.connect()) as db, db:
            db.execute("UPDATE jobs SET state='queued' WHERE state='running'")

    def resume(self, ids):
        if not isinstance(ids, list) or not ids or not all(isinstance(key, str) for key in ids):
            raise ValueError("请选择已完成 ELF 取证的任务")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for key in dict.fromkeys(ids):
                row = db.execute(
                    "SELECT batch,lib FROM jobs WHERE id=? AND state='paused' AND stage='evidence'",
                    (key,),
                ).fetchone()
                if not row or not db.execute(
                    "UPDATE evidence_pauses SET released=1 WHERE batch=? AND lib=? AND released=0",
                    (row["batch"], row["lib"]),
                ).rowcount:
                    raise ValueError("任务未在等待继续，请刷新任务状态")
                db.execute(
                    "UPDATE jobs SET state='queued',stage='source',reason=?,changed=? WHERE id=?",
                    ("取证已完成，等待调度源码生成", now(), key),
                )

    def next_job(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            # Evidence reads provider types from the original inputs. Only the
            # released source/build phase needs to wait for rebuilt providers.
            row = db.execute(
                """SELECT j.*,e.released AS evidenceReleased FROM jobs AS j
                   LEFT JOIN evidence_pauses e ON e.batch=j.batch AND e.lib=j.lib
                   WHERE j.state='queued' AND (e.released=0 OR NOT EXISTS (
                    SELECT 1 FROM job_dependencies d JOIN jobs p ON p.id=d.provider
                    WHERE d.consumer=j.id AND d.cyclic=0 AND p.state IN ('running','queued','paused')))
                   ORDER BY j.rowid LIMIT 1"""
            ).fetchone()
            if row:
                db.execute(
                    "UPDATE jobs SET state='running', changed=? WHERE id=?",
                    (now(), row["id"]),
                )
                return dict(row)

    def event(self, job, stage, turn, summary, payload=None):
        at = now()
        with closing(self.connect()) as db, db:
            db.execute(
                """INSERT INTO events(job,stage,turn,started,finished,payload) VALUES(?,?,?,?,?,?)
                     ON CONFLICT(job,stage,turn) DO UPDATE SET finished=excluded.finished,payload=excluded.payload""",
                (
                    job,
                    stage,
                    turn,
                    at,
                    at if payload is not None else None,
                    json.dumps(payload or {}, ensure_ascii=False),
                ),
            )
            db.execute(
                "UPDATE jobs SET stage=?,reason=?,changed=? WHERE id=?",
                (stage, summary, at, job),
            )

    def finish(self, key, status, reason):
        with closing(self.connect()) as db, db:
            db.execute(
                "UPDATE jobs SET state=?,reason=?,changed=? WHERE id=?",
                (status, reason, now(), key),
            )
