"""Unified ELF inputs, background indexing and bounded result queries."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from hashlib import sha256
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from threading import Event, Lock, Thread
from urllib.parse import parse_qs
from uuid import uuid4

from elftools.elf.elffile import ELFFile
from native_fields import inspect_file
from serve import UPLOAD_LIMIT


def signature(path):
    st = path.stat()
    return f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}"


def digest(path):
    with path.open("rb") as stream:
        h = sha256()
        for block in iter(lambda: stream.read(1024**2), b""):
            h.update(block)
        return h.hexdigest()


class Catalog:
    def __init__(self, workspace):
        self.ws = workspace
        self.root = workspace.data / "elf-analysis"
        self.root.mkdir(mode=0o700, exist_ok=True)
        self.owner = (self.root / "owner.lock").open("a")
        fcntl.flock(self.owner, fcntl.LOCK_EX)
        self.database = self.root / "index-v1.sqlite"
        self.lock = Lock()
        self.wake = Event()
        self.pages = ThreadPoolExecutor(max_workers=2, thread_name_prefix="elf-fields")
        self.pending = {}
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, path TEXT, size INTEGER,
                    meta TEXT, signature TEXT, hash TEXT, hidden INTEGER DEFAULT 0,
                    requested INTEGER DEFAULT 0, error TEXT);
                DROP INDEX IF EXISTS upload_path;
                CREATE UNIQUE INDEX IF NOT EXISTS input_version ON files(path,hash) WHERE meta IS NOT NULL;
                CREATE TABLE IF NOT EXISTS results(hash TEXT PRIMARY KEY, state TEXT, stage TEXT,
                    manifest TEXT, revision INTEGER DEFAULT 0);
                CREATE TABLE IF NOT EXISTS items(hash TEXT, mode TEXT, name TEXT, kind TEXT,
                    tab TEXT, state TEXT, offset INTEGER, details TEXT, search TEXT);
                CREATE INDEX IF NOT EXISTS item_lookup ON items(hash,mode,kind,tab,state);
                CREATE TABLE IF NOT EXISTS pages(hash TEXT, tab TEXT, offset INTEGER, payload TEXT,
                    PRIMARY KEY(hash,tab,offset));
                UPDATE results SET state='queued' WHERE state='running';
            """)
            for row in db.execute("SELECT * FROM files WHERE meta IS NOT NULL"):
                self._attach(row["id"], row["path"], row["hash"], row["size"], json.loads(row["meta"]))
        self.sync()
        Thread(target=self.worker, daemon=True, name="elf-index").start()
        self.wake.set()

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.database, timeout=30)) as db, db:
            db.row_factory = sqlite3.Row
            yield db

    def _attach(self, key, path, digest_key, size, meta):
        # The same stable ID resolves both analysis and batch input across restarts.
        library = self.ws.library
        with library.lock:
            if key not in library.paths:
                library.paths[key] = self.root / digest_key
                library.entries.append(dict(id=key, path=path, name=path.split("/")[-1], size=size, **meta))

    def sync(self):
        with self.ws.library.lock:
            entries = [e for e in self.ws.library.entries if not e["id"].startswith("elf-")]
        with self.lock, self.connect() as db:
            changed = False
            previous = dict(db.execute("SELECT id,signature FROM files WHERE meta IS NULL"))
            for entry in entries:
                key = entry["id"]
                path = self.ws.library.paths[key]
                try:
                    stamp = signature(path)
                except OSError:
                    continue
                if previous.pop(key, None) == stamp:
                    continue
                changed = True
                label = entry["name"]
                if key.startswith("lib-"):
                    label = self.ws.label + "/" + label
                db.execute("""INSERT INTO files(id,path,size,signature) VALUES(?,?,?,?)
                    ON CONFLICT(id) DO UPDATE SET signature=excluded.signature,hash=NULL,
                    path=excluded.path,size=excluded.size,error=NULL""", (key,label,path.stat().st_size,stamp))
            db.executemany("DELETE FROM files WHERE id=?", [(key,) for key in previous])
        if previous or changed:
            self.wake.set()

    def listing(self):
        with self.connect() as db:
            rows = db.execute("SELECT * FROM files ORDER BY path").fetchall()
        with self.ws.library.lock:
            entries = {e["id"]: e for e in self.ws.library.entries}
        return dict(hidden=[r["id"] for r in rows if r["hidden"]],
                    files=[dict(entries[r["id"]], path=r["path"]) for r in rows if r["id"] in entries])

    def ingest(self, path, stream, length, migrating):
        if not 4 <= length <= UPLOAD_LIMIT:
            raise ValueError("单个文件须在 4 字节至 4 GiB 之间")
        if (len(path) > 4096 or any(p in ("", ".", "..") for p in path.split("/"))
                or any(ord(c) < 32 for c in path)):
            raise ValueError("相对路径无效")
        h = sha256()
        with tempfile.NamedTemporaryFile(dir=self.root, delete=False) as tmp:
            stage = Path(tmp.name)
        try:
            with stage.open("wb") as out:
                left = length
                while left:
                    chunk = stream.read(min(left, 1024**2))
                    if not chunk:
                        raise ValueError("文件传输不完整")
                    if left == length and not chunk.startswith(b"\x7fELF"):
                        raise ValueError("缺少 ELF 签名")
                    h.update(chunk)
                    out.write(chunk)
                    left -= len(chunk)
            key = h.hexdigest()
            try:
                with stage.open("rb") as src:
                    elf = ELFFile(src)
                    meta = dict(arch=elf.get_machine_arch(), bits=elf.elfclass, kind=elf["e_type"])
            except Exception as exc:
                raise ValueError("无法读取 ELF 文件头") from exc
            with self.lock, self.connect() as db:
                old = db.execute("SELECT id FROM files WHERE meta IS NOT NULL AND path=? AND hash=?",
                                 (path, key)).fetchone()
                if old:
                    db.execute("UPDATE files SET hidden=0,requested=1 WHERE id=?", (old["id"],))
                    return dict(id=old["id"])
                match = db.execute("""SELECT * FROM files WHERE meta IS NULL AND size=?
                    AND (path=? OR path=?)""", (length,path,self.ws.label.split("/")[0]+"/"+path)).fetchall()
                for row in match:
                    original = self.ws.library.paths[row["id"]]
                    if (row["hash"] or digest(original)) == key and signature(original)==row["signature"]:
                        db.execute("UPDATE files SET hidden=0,requested=1,hash=? WHERE id=?", (key,row["id"]))
                        return dict(id=row["id"])
                dest = self.root / key
                if not dest.exists():
                    os.replace(stage, dest)
                identifier = "elf-" + uuid4().hex
                db.execute("INSERT INTO files(id,path,size,meta,hash,requested) VALUES(?,?,?,?,?,1)",
                           (identifier,path,length,json.dumps(meta),key))
                db.commit()
                self._attach(identifier, path, key, length, meta)
                return dict(id=identifier)
        finally:
            stage.unlink(missing_ok=True)
            self.wake.set()

    def change(self, action, ids):
        with self.lock, self.connect() as db:
            for key in ids:
                if action == "remove":
                    db.execute("UPDATE files SET hidden=1,requested=0 WHERE id=?", (key,))
                elif action == "restore":
                    db.execute("UPDATE files SET hidden=0,requested=1 WHERE id=?", (key,))
                elif action == "retry":
                    db.execute("UPDATE files SET error=NULL WHERE id=?", (key,))
                    db.execute("""UPDATE results SET state='queued' WHERE state='failed'
                                AND hash=(SELECT hash FROM files WHERE id=?)""", (key,))
        self.wake.set()
        return self.listing()

    def cleanup(self):
        with self.lock, self.connect() as db:
            for path in self.root.iterdir():
                if len(path.name)==64 and all(c in "0123456789abcdef" for c in path.name):
                    if not db.execute("SELECT 1 FROM files WHERE hash=? AND meta IS NOT NULL", (path.name,)).fetchone():
                        path.unlink(missing_ok=True)
            unused = "hash NOT IN (SELECT hash FROM files WHERE hash IS NOT NULL)"
            for row in db.execute("SELECT hash FROM results WHERE "+unused).fetchall():
                for table in ("items","pages","results"):
                    db.execute(f"DELETE FROM {table} WHERE hash=?", (row[0],))

    def worker(self):
        import logging
        while True:
            self.wake.wait()
            self.wake.clear()
            try:
                while True:
                    with self.connect() as db:
                        row = db.execute("""SELECT f.* FROM files f LEFT JOIN results r ON f.hash=r.hash
                            WHERE requested AND NOT hidden AND error IS NULL
                            AND (r.state IS NULL OR r.state='queued') ORDER BY size LIMIT 1""").fetchone()
                    if not row:
                        break
                    try:
                        self.index(row)
                    except Exception as exc:
                        with self.connect() as db:
                            db.execute("UPDATE files SET error=? WHERE id=? AND signature IS ?",
                                       (str(exc),row["id"],row["signature"]))
                            db.execute("""UPDATE results SET state='failed',stage=? WHERE state='running'""",
                                       (str(exc),))
                self.cleanup()
            except Exception:
                logging.exception("ELF indexing queue")
                self.wake.wait(5)
                self.wake.set()

    def index(self, row):
        path = self.root / row["hash"] if row["meta"] else self.ws.library.paths[row["id"]]
        key = row["hash"] or digest(path)
        if row["signature"] and signature(path)!=row["signature"]:
            raise ValueError("输入文件已变化，请刷新清单")
        with self.connect() as db:
            db.execute("UPDATE files SET hash=? WHERE id=? AND signature IS ?", (key,row["id"],row["signature"]))
            current = db.execute("SELECT state FROM results WHERE hash=?", (key,)).fetchone()
            if current and current[0] != "queued":
                return
            db.execute("DELETE FROM items WHERE hash=?", (key,))
            db.execute("INSERT OR REPLACE INTO results(hash,state,stage) VALUES(?,'running','解析 ELF 结构')", (key,))
        result = subprocess.run([sys.executable,"-B",str(Path(__file__).with_name("elf_index.py")),
                                 str(self.database),key,str(path)], pass_fds=(self.owner.fileno(),), stderr=subprocess.PIPE, text=True)
        if row["signature"] and signature(path)!=row["signature"]:
            raise ValueError("解析期间输入文件发生了变化")
        with self.connect() as db:
            state, stage = ("ready","已完成") if not result.returncode else (
                "failed", (result.stderr.strip() or f"解析进程退出 {result.returncode}").splitlines()[-1][:500])
            db.execute("UPDATE results SET state=?,stage=?,revision=revision+1 WHERE hash=?", (state,stage,key))

    def status(self, ids):
        with self.connect() as db:
            db.execute("CREATE TEMP TABLE scope(id PRIMARY KEY)")
            db.executemany("INSERT OR IGNORE INTO scope VALUES(?)", [(key,) for key in ids])
            rows = db.execute("""SELECT f.id,f.path,f.requested,f.error,r.state,r.stage,r.revision,
                r.manifest IS NOT NULL AS available FROM scope JOIN files f USING(id)
                LEFT JOIN results r ON f.hash=r.hash WHERE NOT hidden""").fetchall()
            start = any(not row["requested"] for row in rows)
            if start:
                db.execute("UPDATE files SET requested=1 WHERE NOT hidden AND id IN (SELECT id FROM scope)")
        if start:
            self.wake.set()
        return [dict(id=r["id"], path=r["path"], state="failed" if r["error"] else r["state"] or "queued",
                         message=r["error"] or r["stage"] or "等待后台索引", revision=r["revision"],
                         available=bool(r["available"])) for r in rows]

    def fields(self, key, tab, offset):
        with self.connect() as db:
            row = db.execute("""SELECT f.*,r.manifest FROM files f JOIN results r USING(hash)
                                WHERE id=? AND NOT hidden""", (key,)).fetchone()
            if not row or not row["manifest"]:
                raise ValueError("尚无可用索引")
            manifest = json.loads(row["manifest"])
            if not tab:
                return manifest
            if not any(t["id"]==tab and 0<=offset<=t["size"] for t in manifest["tables"]):
                raise ValueError("表或偏移无效")
            args = (row["hash"],tab,offset)
            cached = db.execute("SELECT payload FROM pages WHERE hash=? AND tab=? AND offset=?",args).fetchone()
            if cached:
                return json.loads(cached[0])
        with self.lock:
            if args not in self.pending:
                if len(self.pending)>=64:
                    raise ValueError("分页队列繁忙，请稍后重试")
                future = self.pages.submit(self.page,row,tab,offset)
                self.pending[args] = future
                future.add_done_callback(lambda _: self.pending.pop(args,None))
            return dict(pending=True)

    def page(self,row,tab,offset):
        try:
            path = self.root / row["hash"] if row["meta"] else self.ws.library.paths[row["id"]]
            if row["signature"] and signature(path)!=row["signature"]:
                raise ValueError("输入文件已变化")
            page = inspect_file(path,tab,offset,24)
        except Exception as exc:
            page = dict(error=str(exc) or type(exc).__name__)
        with self.connect() as db:
            db.execute("""INSERT OR REPLACE INTO pages SELECT ?,?,?,?
                          WHERE EXISTS(SELECT 1 FROM results WHERE hash=?)""",
                       (row["hash"],tab,offset,json.dumps(page),row["hash"]))

    def query(self, ids, params):
        mode = params["mode"]
        skip = max(0,int(params.get("page",0))) * 50
        term = params.get("search","").strip().casefold()
        with self.connect() as db:
            db.execute("CREATE TEMP TABLE scope(id PRIMARY KEY)")
            db.executemany("INSERT OR IGNORE INTO scope VALUES(?)", [(key,) for key in ids])
            db.commit()
            db.execute("BEGIN")
            files = db.execute("""SELECT f.id,f.path,r.manifest FROM scope JOIN files f USING(id)
                               JOIN results r USING(hash) WHERE NOT hidden AND manifest IS NOT NULL
                               ORDER BY f.path""").fetchall()
            warnings = []
            tables = []
            for file in files:
                doc = json.loads(file["manifest"])
                warnings.extend(file["path"]+" · "+w for w in doc["warnings"])
                if mode in ("symbols","types","sources"):
                    continue
                for t in doc["tables"]:
                    if mode not in ("overview","advanced",t["category"]):
                        continue
                    if term and term not in (file["path"]+" "+t["name"]).casefold():
                        continue
                    tables.append(dict(t, owner=file["id"], path=file["path"]))
            if mode not in ("symbols","types","sources"):
                return dict(rows=tables[skip:skip+50],total=len(tables),warnings=warnings[:30])
            source = """ FROM scope JOIN files f USING(id) JOIN items i ON f.hash=i.hash
                         WHERE NOT hidden AND i.mode=?"""
            args = [mode]
            if term:
                source += " AND (instr(i.search,?) OR instr(lower(f.path),?) OR instr(lower(i.details),?))"
                args.extend([term]*3)
            if mode=="sources":
                prefix = params.get("prefix","")
                if prefix:
                    source += " AND substr(i.name,1,length(?))=?"
                    args.extend([prefix,prefix])
                tree = {}
                for path,key in db.execute("SELECT i.name,f.id"+source,args):
                    suffix = path[len(prefix):]
                    slash = suffix.find("/",1 if suffix.startswith("/") else 0)
                    folder = slash>=0 and not term
                    label = prefix+suffix[:slash+1] if folder else path
                    tree.setdefault((label,folder),set()).add(key)
                rows = [dict(name=name,folder=folder,owners=sorted(owners))
                        for (name,folder),owners in sorted(tree.items())]
                return dict(rows=rows[skip:skip+50],total=len(rows),warnings=warnings[:30])
            options = {}
            for column in ("kind","tab","state"):
                options[column] = [r[0] for r in db.execute("SELECT DISTINCT i."+column+source,args)]
            for column in options:
                if params.get(column):
                    source += " AND i."+column+"=?"
                    args.append(params[column])
            total = db.execute("SELECT COUNT(*)"+source,args).fetchone()[0]
            rows = db.execute("""SELECT f.id AS owner,f.path,i.name,i.kind,i.tab,i.state,i.offset,i.details"""
                              +source+" ORDER BY f.path,i.rowid LIMIT 50 OFFSET ?",[*args,skip])
            return dict(rows=[dict(dict(row),details=json.loads(row["details"])) for row in rows],
                        total=total,options=options,warnings=warnings[:30])


def handle(handler, url, catalog):
    if not handler.local_request():
        return
    try:
        if handler.command == "GET":
            if url.path == "/api/elf/catalog":
                catalog.sync()
                result = catalog.listing()
            elif url.path == "/api/elf/fields":
                query = {k:v[-1] for k,v in parse_qs(url.query).items()}
                result = catalog.fields(query["id"],query.get("table"),int(query.get("offset","0"),0))
            else:
                return handler.send_error(404)
        else:
            origin = getattr(handler.server,"origin",f"http://127.0.0.1:{handler.server.server_port}")
            if handler.headers.get("Origin") != origin:
                return handler.send_error(403)
            length = int(handler.headers.get("Content-Length",0))
            action = url.path.removeprefix("/api/elf/")
            if action in ("probe","upload"):
                if handler.headers.get_content_type() != "application/octet-stream":
                    return handler.send_error(415)
                if action=="probe":
                    if not 0 < length <= 4096 or length%4:
                        raise ValueError("无效的文件头列表")
                    headers = handler.rfile.read(length)
                    result = [n//4 for n in range(0,length,4) if headers[n:n+4]==b"\x7fELF"]
                else:
                    query = parse_qs(url.query)
                    result = catalog.ingest(query["path"][0],handler.rfile,length,"migration" in query)
            else:
                if not 0 < length <= 4*1024**2 or handler.headers.get_content_type()!="application/json":
                    return handler.send_error(400)
                params = json.loads(handler.rfile.read(length))
                ids = params["ids"]
                if not isinstance(ids,list) or not all(isinstance(k,str) for k in ids):
                    raise ValueError("无效的文件列表")
                if action=="status":
                    result = catalog.status(ids)
                elif action=="query":
                    result = catalog.query(ids,params)
                elif action in ("remove","restore","retry"):
                    result = catalog.change(action,ids)
                else:
                    return handler.send_error(404)
        return handler.json_response(result)
    except (ValueError,KeyError,TypeError,OverflowError,OSError,sqlite3.Error) as exc:
        return handler.json_response(dict(error=str(exc)),422)
