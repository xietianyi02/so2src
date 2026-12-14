"""Local so2src workbench. The ELF Atlas reader is shared with the existing inspector."""

import argparse
import run_metrics
import run_progress
import source_view
from zipfile import BadZipFile
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from http.server import ThreadingHTTPServer
import json
import os
import target_paths
from pathlib import Path
import sqlite3
import sys
import tempfile
import re
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import uuid4

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
sys.path.insert(0, str(ROOT.parent / "elf-inspector"))
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from serve import AtlasHandler, DIST, Library, UPLOAD_LIMIT
from run_store import RunStore
from instruction_view import render as instruction_view
from toolchains import default_data
from executor import Runner
from synthesis import model_settings
from synthesis.providers import ModelUnavailable


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def metadata(path):
    with path.open("rb") as file:
        elf = ELFFile(file)
        return dict(arch=elf.get_machine_arch(), bits=elf.elfclass, kind=elf["e_type"])


import batch_dependencies


class Workspace:
    def __init__(self, directory, data):
        self.label = "/".join(directory.resolve().parts[-2:])
        self.library = Library(directory)
        self.data = data
        self.uploads = data / "inputs"
        self.uploads.mkdir(parents=True, exist_ok=True)
        self.db = data / "workspace.sqlite"
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS imports(id TEXT PRIMARY KEY,name TEXT NOT NULL,size INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS batches(id TEXT PRIMARY KEY,name TEXT NOT NULL,created TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS members(batch TEXT NOT NULL,lib TEXT NOT NULL,PRIMARY KEY(batch,lib));
            """)
            for key, name, size in db.execute("SELECT id,name,size FROM imports"):
                path = self.uploads / key
                if path.is_file():
                    self.library.paths[key] = path
                    self.library.entries.append(dict(id=key, name=name, size=size))
        self.store = RunStore(self.db)
        for entry in self.library.entries:
            try:
                entry.update(metadata(self.library.paths[entry["id"]]))
            except Exception:
                entry.update(arch="未知", bits=None, kind="未知")

    def import_file(self, name, stream, length):
        if not name.strip() or len(name) > 255 or any(ord(c) < 32 for c in name):
            raise ValueError("文件名称无效")
        name = Path(name).name
        with tempfile.NamedTemporaryFile(dir=self.uploads, delete=False) as sink:
            stage = Path(sink.name)
        try:
            digest = sha256()
            remaining = length
            with stage.open("wb") as out:
                while remaining:
                    chunk = stream.read(min(remaining, 1024**2))
                    if not chunk:
                        raise ValueError("文件传输不完整")
                    out.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
            meta = metadata(stage)
            if meta["kind"] != "ET_DYN":
                raise ValueError("请选择 ET_DYN 共享对象")
            key = "input-" + digest.hexdigest()
            entry = dict(id=key, name=name, size=length, **meta)
            with self.library.lock:
                if key in self.library.paths:
                    return next(i for i in self.library.entries if i["id"] == key)
                os.replace(stage, self.uploads / key)
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute(
                        "INSERT OR IGNORE INTO imports VALUES (?,?,?)",
                        (key, name, length),
                    )
                self.library.paths[key] = self.uploads / key
                self.library.entries.append(entry)
            return entry
        finally:
            stage.unlink(missing_ok=True)

    def batches(self, jobs):
        states = {}
        costs = {}
        for job in jobs:
            states.setdefault(job["batch"], []).append(job["state"])
            work = self.data / "runs" / job["id"]
            if job["state"] == "running":
                # Notify the UI when a long source stage issues a new request
                # or receives a usage receipt, without fetching all job events.
                job["activity"] = [p.stat().st_size if p.is_file() else 0
                                   for p in (work/"activity.jsonl", work/"model-calls.jsonl")]
            elif job["state"] != "queued" and (work / "metrics.json").is_file():
                costs.setdefault(job["batch"], []).append(dict(metrics=run_metrics.read(work)))

        def status(key):
            items = states.get(key, [])
            if not items:
                return "draft"
            if "running" in items:
                return "running"
            if "queued" in items:
                return "queued"
            if all(i == "passed" for i in items):
                return "passed"
            return items[0] if len(set(items)) == 1 else "partial"

        with closing(sqlite3.connect(self.db)) as db:
            members = {}
            for batch, lib in db.execute(
                "SELECT batch,lib FROM members ORDER BY rowid"
            ):
                members.setdefault(batch, []).append(lib)
            return [
                dict(id=i, name=n, created=c, libs=members.get(i, []), status=status(i),
                     metrics=run_metrics.aggregate(costs[i]) if i in costs and len(costs[i]) == len(states[i]) else None)
                for i, n, c in db.execute(
                    "SELECT id,name,created FROM batches ORDER BY rowid DESC"
                )
            ]

    def create_batch(self, fields):
        if not isinstance(fields, dict):
            raise ValueError("批次数据无效")
        name = fields.get("name")
        ids = fields.get("libs")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 96:
            raise ValueError("请填写 1–96 字的批次名称")
        if (
            not isinstance(ids, list)
            or not ids
            or not all(isinstance(i, str) and i in self.library.paths for i in ids)
        ):
            raise ValueError("请选择已登记的输入库")
        ids = list(dict.fromkeys(ids))
        key = fields.get("requestId", uuid4().hex)
        if not isinstance(key, str) or not re.fullmatch("[0-9a-f]{32}", key):
            raise ValueError("无效的提交标识")
        start = fields.get("start") is True
        batch = dict(
            id=key,
            name=name.strip(),
            created=stamp(),
            libs=ids,
            status="queued" if start else "draft",
        )
        with closing(sqlite3.connect(self.db)) as db, db:
            created = db.execute(
                "INSERT OR IGNORE INTO batches VALUES (?,?,?)",
                (batch["id"], batch["name"], batch["created"]),
            ).rowcount
            if created:
                db.executemany(
                    "INSERT INTO members VALUES (?,?)", ((key, i) for i in ids)
                )
            else:
                existing = db.execute(
                    "SELECT name,created FROM batches WHERE id=?", (key,)
                ).fetchone()
                members = [
                    row[0]
                    for row in db.execute(
                        "SELECT lib FROM members WHERE batch=? ORDER BY rowid", (key,)
                    )
                ]
                if existing[0] != batch["name"] or members != ids:
                    raise ValueError("提交标识已被另一组输入使用")
                batch["created"] = existing[1]
            if start:
                self.enqueue(db, key)
        return batch

    def enqueue(self, db, key):
        names = {item["id"]: item["name"] for item in self.library.entries}
        members = [r[0] for r in db.execute("SELECT lib FROM members WHERE batch=?", (key,))]
        inputs = {lib: (self.library.paths[lib], names[lib]) for lib in members}
        self.store.enqueue(db, key, names, batch_dependencies.edges(inputs))


class Handler(AtlasHandler):
    def end_headers(self):
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def copyfile(self, source, outputfile):
        try:
            super().copyfile(source, outputfile)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def translate_path(self, path):
        raw = unquote(urlsplit(path).path)
        root = DIST if raw.startswith("/atlas/") else STATIC
        parts = raw.removeprefix("/atlas/") if root == DIST else raw.lstrip("/")
        target = (root / parts).resolve()
        if target != root and root not in target.parents:
            return str(root / "_missing_")
        return str(target)

    def list_directory(self, path):
        return self.send_error(404)

    def _download(self, path, prefix):
        name = path.name
        with path.open("rb") as stream:
            self.send_response(200)
            self.send_header(
                "Content-Type",
                "application/zip" if name.endswith("zip") else "application/json",
            )
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="{prefix}-{name}"',
            )
            self.send_header("Content-Length", str(path.stat().st_size))
            self.end_headers()
            self.copyfile(stream, self.wfile)

    def do_GET(self):
        url = urlsplit(self.path)
        ws = self.server.workspace
        if url.path == "/api/model":
            if self.local_request():
                self.json_response(self.server.models.public())
            return
        if url.path == "/api/source":
            if not self.local_request():
                return
            query = parse_qs(url.query, keep_blank_values=True)
            key = query.get("id", [""])[0]
            item = next((a for a in source_view.archives(ws.data) if a["id"] == key), None)
            graph_path = None
            if item:
                path = ws.data / "exports" / item["name"]
            else:
                run = key.removeprefix("candidate-")
                job = next((j for j in ws.store.summaries() if j["id"] == run), None)
                if not job or job["state"] in ("queued", "running"):
                    return self.json_response({"error": "此任务尚无可浏览的源码"}, 404)
                path = ws.data / "runs" / job["id"] / ("candidate.zip" if run != key else "project.zip")
                if run == key:
                    graph_path = path.with_name("dependency-graph.json")
            try:
                return self.json_response(source_view.browse(path, query.get("file", [None])[0], graph_path=graph_path))
            except FileNotFoundError:
                return self.json_response({"error": "未找到交付源码"}, 404)
            except (BadZipFile, OSError, ValueError, KeyError) as exc:
                return self.json_response({"error": "无法读取源码 · " + str(exc)}, 422)
        if url.path in ("/api/job", "/api/artifact", "/api/instructions"):
            if not self.local_request():
                return
            query = parse_qs(url.query)
            identifier = query.get("id", [""])[0]
            if url.path == "/api/artifact" and identifier.startswith("export-"):
                item = next((a for a in source_view.archives(ws.data) if a["id"] == identifier), None)
                if not item or not item["downloadable"] or query.get("file") != ["project.zip"]:
                    return self.json_response({"error": "归档工程不存在"}, 404)
                self._download(ws.data / "exports" / item["name"] / "project.zip", item["name"])
                return
            job = ws.store.detail(identifier)
            if not job:
                return self.json_response({"error": "任务不存在"}, 404)
            if url.path == "/api/job":
                work = ws.data / "runs" / job["id"]
                job["metrics"] = run_metrics.read(work, details=True, running=job["state"] == "running")
                job["progress"] = run_progress.describe(ws.store, work, job)
                if job["state"] == "partial":
                    job["replays"] = list(source_view.related_candidates(ws.data, work))
                return self.json_response(job)
            if url.path == "/api/instructions":
                try:
                    turn = int(query.get("turn", ["0"])[0])
                    if not any(
                        e["stage"] == "verify" and e["turn"] == turn and e["finished"]
                        for e in job["events"]
                    ):
                        return self.json_response({"error": "本轮尚无比对记录"}, 404)
                    path = (
                        ws.data
                        / "runs"
                        / job["id"]
                        / f"attempt-{turn}"
                        / "instructions.jsonl"
                    )
                    if not path.is_file():
                        return self.json_response(
                            {"error": "此历史记录未保存逐指令明细"}, 404
                        )
                    body = instruction_view(path, job, turn, query).encode()
                except ValueError as exc:
                    return self.json_response({"error": str(exc)}, 400)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            name = query.get("file", [""])[0]
            if name not in ("report.json", "project.zip", "candidate.zip", "boundaries.json") or job["state"] in (
                "queued",
                "running",
            ):
                return self.json_response({"error": "产物尚不可用"}, 404)
            path = ws.data / "runs" / job["id"] / name
            if name == "boundaries.json":
                path = path.parent / "delivery" / name
            if not path.is_file():
                return self.json_response({"error": "产物不存在"}, 404)
            self._download(path, job["id"][:8])
            return
        if url.path == "/api/workspace":
            if self.local_request():
                with ws.library.lock:
                    entries = list(ws.library.entries)
                jobs = ws.store.summaries()
                for job in jobs:
                    published = job["state"] not in ("queued", "running")
                    folder = ws.data / "runs" / job["id"]
                    if job["state"] == "running" and job["stage"] == "evidence":
                        if row := run_progress.evidence_progress(folder):
                            job["reason"] = row["label"]
                            if "active" in row:
                                job["evidenceActive"] = row["active"]
                            if row["total"]:
                                job["reason"] += f' · {row["completed"]:,} / {row["total"]:,} {row["unit"]}'
                    job["hasSource"] = published and (folder / "project.zip").is_file()
                    job["hasCandidate"] = published and (folder / "candidate.zip").is_file()
                self.json_response(
                    dict(
                        libraries=entries,
                        batches=ws.batches(jobs),
                        jobs=jobs,
                        exports=list(source_view.archives(ws.data)),
                        directory=ws.label,
                        executor="langgraph",
                        model=self.server.models.public(),
                        sample=self.server.sample,
                    )
                )
            return
        if url.path == "/api/library":
            if not self.local_request():
                return
            key = parse_qs(url.query).get("id", [""])[0]
            path = self.server.library.paths.get(key)
            if path is None:
                return self.json_response({"error": "找不到输入库"}, 404)
            try:
                with path.open("rb") as file:
                    elf = ELFFile(file)
                    dynamic = elf.get_section_by_name(".dynamic")
                    sections = [
                        dict(name=s.name, size=s["sh_size"], address=hex(s["sh_addr"]))
                        for s in elf.iter_sections()
                        if s["sh_flags"] & 4
                    ]
                    self.json_response(
                        dict(
                            arch=elf.get_machine_arch(),
                            bits=elf.elfclass,
                            kind=elf["e_type"],
                            sections=sections,
                            sectionCount=elf.num_sections(),
                            segments=elf.num_segments(),
                            deps=(
                                [t.needed for t in dynamic.iter_tags("DT_NEEDED")]
                                if dynamic
                                else []
                            ),
                        )
                    )
            except (OSError, ValueError, ELFError) as error:
                self.json_response({"error": str(error)}, 422)
            return
        return super().do_GET()

    def do_POST(self):
        url = urlsplit(self.path)
        if url.path not in ("/api/batches", "/api/import", "/api/start", "/api/model"):
            return super().do_POST()
        if not self.local_request():
            return
        if self.headers.get("Origin") != f"http://127.0.0.1:{self.server.server_port}":
            return self.send_error(403)
        if url.path == "/api/model":
            return self.change_model()
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if url.path == "/api/import":
                if not 0 < length <= UPLOAD_LIMIT:
                    return self.json_response(
                        {"error": "文件须在 1 字节至 4 GiB 之间"}, 413
                    )
                if self.headers.get_content_type() != "application/octet-stream":
                    return self.send_error(415)
                name = parse_qs(url.query).get("name", [""])[0]
                result = self.server.workspace.import_file(name, self.rfile, length)
            else:
                if (
                    not 0 < length <= 1024**2
                    or self.headers.get_content_type() != "application/json"
                ):
                    return self.send_error(400)
                fields = json.loads(self.rfile.read(length))
                ws = self.server.workspace
                with self.server.models.lock:
                    if ("modelRevision" in fields and fields["modelRevision"] != self.server.models.revision):
                        raise ValueError("模型设置已更新，请刷新页面并重新确认")
                    if url.path == "/api/start":
                        with closing(sqlite3.connect(ws.db)) as db, db:
                            ws.enqueue(db, fields["id"])
                        result = {"id": fields["id"]}
                    else:
                        result = ws.create_batch(fields)
                self.server.runner.wake.set()
            self.json_response(result, 201)
        except Exception as error:
            self.json_response({"error": str(error) or "输入文件无效"}, 422)

    def change_model(self):
        def busy():
            return any(j["state"] in ("queued", "running") for j in self.server.workspace.store.summaries())

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if (self.path != "/api/model" or not 0 < length <= 16384 or
                    self.headers.get_content_type() != "application/json"):
                return self.send_error(400)
            fields = json.loads(self.rfile.read(length))
            models = self.server.models
            result = models.change(fields, busy)
            self.json_response(dict(result, settings=models.public()))
        except ModelUnavailable as error:
            self.json_response({"error": str(error)}, 422)
        except Exception:
            # Do not echo submitted data, keyring diagnostics or upstream error bodies.
            self.json_response({"error": "模型设置操作失败，请检查字段和本机存储权限"}, 422)


def sample_result():
    result = {}
    for name in ("original", "bucket_rea"):
        path = STATIC / "sample" / (name + ".so")
        with path.open("rb") as file:
            section = ELFFile(file).get_section_by_name(".text")
            result[name] = dict(
                text=section.data().hex(" "),
                address=hex(section["sh_addr"]),
                size=section["sh_size"],
                sha256=sha256(path.read_bytes()).hexdigest(),
            )
    result["source"] = (STATIC / "sample/bucket_rea.c").read_text()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8780)
    parser.add_argument(
        "--library-dir",
        type=Path,
        default=target_paths.library_dir(),
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=default_data(),
    )
    args = parser.parse_args()
    workspace = Workspace(args.library_dir, args.data_dir)
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.workspace = workspace
        server.library = workspace.library
        server.sample = sample_result()
        server.initial_file = None
        server.models = model_settings.workbench = model_settings.WorkbenchModels(workspace.data)
        server.runner = Runner(workspace)
        server.runner.start()
        print(f"so2src workbench http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
