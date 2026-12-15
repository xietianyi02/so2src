"""Per-job, address-keyed pseudocode. Views are evidence, never build inputs."""
from base64 import b64decode
import ast
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic
import zlib

from elftools.elf.elffile import ELFFile
import psutil

from forensics.capacity import ceiling, MIB, spare
from forensics import signature_review
from forensics.prior_evidence import previous

from source_safety import safe_source

ENGINES = ("Kuna", "Ghidra", "angr")
SCRIPTS = Path(__file__).with_name("decompilers")
DATABASE = "decompiler-views.sqlite"


def analysis_key(engine, script):
    """Track analysis changes independently of comments and CFG telemetry."""
    if engine != "angr":
        return sha256(script.read_bytes()).hexdigest()
    tree = ast.parse(script.read_bytes())
    for fn in tree.body:
        if isinstance(fn, ast.FunctionDef) and fn.name == "_build":
            for child in fn.body:
                if isinstance(child, ast.FunctionDef) and child.name == "report":
                    child.body = [ast.Pass()]
    return sha256(ast.dump(tree, include_attributes=False).encode()).hexdigest()


def _analysis_namespace(db, engine, script):
    # Pin the first compatible raw digest so existing entries and outcome
    # checksums remain readable without duplicating the pseudocode BLOBs.
    raw = sha256(script.read_bytes()).hexdigest()
    if engine != "angr":
        return raw
    key = analysis_key(engine, script)
    db.execute("CREATE TABLE IF NOT EXISTS reusable.scripts (analysis TEXT PRIMARY KEY, raw TEXT)")
    db.execute("INSERT OR IGNORE INTO reusable.scripts VALUES (?,?)", (key, raw))
    return db.execute("SELECT raw FROM reusable.scripts WHERE analysis=?", (key,)).fetchone()[0]


def _environment(tools):
    env = os.environ.copy()
    for key in ("SO2SRC_MODEL_API_KEY", "OPENAI_API_KEY", "PYTHONPATH", "PYTHONHOME"):
        env.pop(key, None)
    home = Path(env.get("SO2SRC_JAVA_HOME", tools / "jdk-25/Contents/Home"))
    if home.is_dir():
        env["JAVA_HOME"] = str(home)
        env["PATH"] = str(home / "bin") + os.pathsep + env.get("PATH", os.defpath)
    # Keep memory for the workbench, evidence process, and native decompiler.
    if not env.get("GHIDRA_MAXMEM"):
        heap = min(psutil.virtual_memory().total // 3, max(0, spare()) // 2)
        env.setdefault("GHIDRA_HEADLESS_MAXMEM", f"{max(1024, heap // MIB)}M")
    return env


def _ghidra_lanes(env, requested):
    # analyzeHeadless accepts a numeric heap limit with a k/m/g suffix.
    heap = env.get("GHIDRA_HEADLESS_MAXMEM") or env.get("GHIDRA_MAXMEM") or ""
    try:
        reserved = int(heap[:-1]) * {"k": 1024, "m": MIB, "g": 1024 * MIB}[heap[-1].lower()]
    except (IndexError, KeyError, ValueError):
        return 1
    return max(1, min(ceiling(), requested, (spare() - reserved) // (512 * MIB)))


def _command(engine, tools, original, folder, *, without_dwarf=False):
    files = [folder / "targets.tsv", folder / "results.tsv"]
    if engine == "Ghidra":
        root = Path(os.environ.get("SO2SRC_GHIDRA_HOME", tools / "ghidra_12.2_PUBLIC"))
        script = SCRIPTS / "So2srcExport.java"
        properties = dict(line.split("=", 1) for line in
                          (root / "Ghidra/application.properties").read_text().splitlines()
                          if line.startswith("application."))
        version = properties["application.version"]
        args = [root / "support/analyzeHeadless", folder, "workbench", "-import", original,
                "-deleteProject", "-max-cpu", str(ceiling()), "-analysisTimeoutPerFile", "5400",
                "-scriptPath", SCRIPTS]
        if without_dwarf:
            args.extend(["-preScript", script.name, "without-dwarf"])
        args.extend(["-postScript", script.name, *files])
    else:
        python = Path(os.environ.get("SO2SRC_ANGR_PYTHON", tools / "angr-env/bin/python"))
        script = SCRIPTS / "angr_export.py"
        version = subprocess.check_output(
            [python, "-I", "-c", "from importlib.metadata import version;print(version('angr'))"],
            text=True, timeout=30, env=_environment(tools), stderr=subprocess.STDOUT
        ).strip()
        args = [python, "-I", "-B", script, original, *files]
    if not args[0].is_file():
        raise FileNotFoundError(args[0])
    return version, args, script


def _run(engine, args, folder, tools, targets, heartbeat, pool):
    """Consume flushed records while the engine runs, retaining completed work on failure."""
    output = folder / "results.tsv"
    output.touch()
    log = folder / "backend.log"
    with log.open("wb") as stream, output.open("rb") as results:
        env = _environment(tools)
        lanes = _ghidra_lanes(env, len(targets)) if engine == "Ghidra" else 1
        pool.update(poolSize=lanes, inFlight=0, buffered=0, workerLimit=lanes)
        if engine == "angr":
            pool["cfg"] = {}
        process = subprocess.Popen([*args, str(lanes)], cwd=folder, stdin=subprocess.DEVNULL, stdout=stream,
                                   stderr=subprocess.STDOUT, start_new_session=True,
                                   env=env)
        deadline = monotonic() + 7200
        try:
            while True:
                exited = process.poll() is not None
                pos = results.tell()
                line = results.readline()
                if not line.endswith(b"\n"):
                    results.seek(pos)
                    if exited:
                        break
                    if monotonic() > deadline:
                        raise TimeoutError(f"{engine} 后台进程长时间未返回结果")
                    heartbeat()
                    try:
                        process.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
                    continue
                if engine == "angr" and line.startswith(b"@cfg\t"):
                    if monotonic() > deadline:
                        raise TimeoutError("angr 建图超时")
                    pool["cfg"].update(json.loads(line.split(b"\t", 1)[1]))
                    heartbeat()
                    continue
                if line.startswith(b"@pool\t"):
                    size, active = map(int, line.split()[1:])
                    if not 1 <= size <= lanes or not 0 <= active <= size:
                        raise ValueError("反编译并发统计无效")
                    pool.update(poolSize=size, inFlight=active,
                                peakWorkers=max(active, pool.get("peakWorkers", 0)))
                    heartbeat()
                    continue
                address, state, ms, data = line.rstrip(b"\r\n").split(b"\t", 3)
                address = int(address)
                if address not in targets or state not in (b"ok", b"error"):
                    raise ValueError("反编译结果地址或状态无效")
                text = b64decode(data, validate=True).decode("utf-8", "replace")
                deadline = monotonic() + 300
                yield address, state == b"ok", int(ms), text
            if process.returncode or targets:
                with log.open("rb") as source:
                    source.seek(max(0, log.stat().st_size - 1200))
                    message = source.read().decode("utf8", "replace").strip()
                raise ValueError(f"{engine} 退出码 {process.returncode}，缺少 {len(targets)} 条结果 · {message}")
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()


def _outcome_digest(context, address, code, error, ms):
    header = json.dumps([context, address, error, ms, code is None]).encode()
    return sha256(header + (code or b"")).hexdigest()


def _save_outcome(db, context, address, code, error, ms):
    checksum = _outcome_digest(context, address, code, error, ms)
    db.execute("INSERT OR REPLACE INTO reusable.outcomes VALUES(?,?,?,?,?,?)",
               (context, address, code, error, ms, checksum))


class Views:
    def __init__(self, work, snapshot, policy, units):
        self.work = work
        self.snapshot = snapshot
        self.db = sqlite3.connect(work / DATABASE, timeout=30)
        self.db.executescript("""
            DROP TABLE IF EXISTS views;
            DROP TABLE IF EXISTS metadata;
            DROP TABLE IF EXISTS symbols;
            CREATE TABLE symbols(address TEXT PRIMARY KEY, name TEXT, display TEXT, debug TEXT);
            CREATE TABLE metadata(snapshot TEXT, policy TEXT);
            CREATE TABLE views(engine TEXT, address TEXT, code BLOB, error TEXT, millis INTEGER,
                language TEXT, PRIMARY KEY(address,engine));
        """)
        self.db.execute("INSERT INTO metadata VALUES(?,?)",
                        (snapshot, json.dumps(policy, default=list)))
        labels = signature_review.demangle(u["name"] for u in units)
        self.db.executemany("INSERT INTO symbols(address,name,display) VALUES(?,?,?)",
                            ((hex(u["address"]), u["name"], labels.get(u["name"])) for u in units))
        self.summary = {}
        self.count = 0
        self.db.commit()

    def close(self):
        self.db.close()

    def record(self, engine, address, language, code, error="", ms=None):
        blob = zlib.compress(code.encode(), 1) if code and code.strip() else None
        self.db.execute("INSERT OR REPLACE INTO views VALUES(?,?,?,?,?,?)",
                        (engine, hex(address), blob, "" if blob else error[:800], ms, language))
        self.count += 1
        if self.count % 128 == 0:
            self.db.commit()
        return blob

    def finish(self, engine, version, start, restored=None, error=""):
        self.db.commit()
        total, complete = self.db.execute(
            "SELECT count(*),count(code) FROM views WHERE engine=?", (engine,)).fetchone()
        self.summary[engine] = dict(version=version, total=total, produced=complete,
                                    failed=total-complete, restored=restored,
                                    seconds=round(monotonic()-start, 2), error=error[:1200])

    def coverage(self):
        rows = self.db.execute("""SELECT produced,count(*) FROM (
            SELECT address, count(code) AS produced FROM views GROUP BY address
        ) GROUP BY produced""")
        return {str(count): total for count, total in rows}

    def collect(self, original, units, owners, cache, progress, tools):
        with original.open("rb") as stream:
            text = ELFFile(stream).get_section_by_name(".text")
            offsets = {u["address"]: text["sh_offset"] + u["address"] - text["sh_addr"] for u in units
                       if text["sh_addr"] <= u["address"] < text["sh_addr"] + text["sh_size"]}
        self.db.execute("ATTACH DATABASE ? AS reusable", (str(cache / "extra-pseudocode.sqlite"),))
        self.db.execute("""CREATE TABLE IF NOT EXISTS reusable.entries(
            context TEXT,address TEXT,code BLOB,digest TEXT,PRIMARY KEY(context,address))""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS reusable.outcomes(
            context TEXT,address TEXT,code BLOB,error TEXT,millis INTEGER,digest TEXT,
            PRIMARY KEY(context,address))""")
        for engine in ENGINES[1:]:
            self._collect_one(engine, original, units, owners, offsets, progress, tools, cache)

    def _collect_one(self, engine, original, units, owners, offsets, progress, tools, cache):
        label = f"{engine} 反编译"
        start = monotonic()
        remaining = dict(offsets)
        failed = restored = 0
        total = len(units)
        version, problem = "", ""
        pool = {}
        first_result = None
        function_start = None
        last_save = None
        saved_success = False
        retry = {}
        retried = recovered = 0
        cached_failures = cached_auxiliary = 0

        def report():
            nonlocal function_start, last_save
            if engine == "angr" and pool.get("peakWorkers"):
                if function_start is None:
                    function_start = monotonic()
                pool["functionElapsed"] = round(monotonic() - function_start, 2)
                # Heartbeats also flush pending writes during a slow next function.
                if self.db.in_transaction and (last_save is None or monotonic() - last_save >= 5):
                    self.db.commit()
                    last_save = monotonic()
            progress(label, total-len(remaining), total, "函数", restored=restored + cached_failures,
                     cachedFailures=cached_failures, cachedAuxiliary=cached_auxiliary, failed=failed, engine=engine, retrying=len(retry) if retried else 0, **pool)

        progress(f"准备 {engine} 反编译")
        for unit in units:
            address = unit["address"]
            if address not in offsets:
                self.record(engine, address, owners[address]["language"], "", "不在 .text 文件映射中")
                failed += 1
        try:
            with TemporaryDirectory(dir=self.work) as tmp:
                folder = Path(tmp).resolve()
                version, args, script = _command(engine, tools, original.resolve(), folder)
                identity = sha256(json.dumps([self.snapshot, engine, version,
                    _analysis_namespace(self.db, engine, script), "ELF-VA-v1"]).encode())
                for unit in units:
                    identity.update(f"{unit['address']}:{unit['size']},".encode())
                context = identity.hexdigest()
                for address, code, checksum in self.db.execute(
                        "SELECT address,code,digest FROM reusable.entries WHERE context=?", (context,)):
                    if not isinstance(code, bytes) or sha256(code).hexdigest() != checksum:
                        continue
                    va = int(address, 16)
                    if va not in remaining:
                        continue
                    self.db.execute("INSERT INTO views VALUES(?,?,?,'',NULL,?)",
                                    (engine, address, code, owners[va]["language"]))
                    del remaining[va]
                    restored += 1
                # Ordinary successful entries always win. Terminal errors and
                # no-DWARF output are kept separate from typed pseudocode.
                def restore_outcome(va, code, error, ms):
                    nonlocal cached_failures, cached_auxiliary, failed, restored
                    self.db.execute("INSERT INTO views VALUES(?,?,?,?,?,?)",
                                    (engine, hex(va), code, error, ms, owners[va]["language"]))
                    if code is None:
                        failed += 1
                        cached_failures += 1
                    else:
                        restored += 1
                        cached_auxiliary += 1
                    del remaining[va]

                for address, code, error, ms, checksum in self.db.execute(
                        "SELECT address,code,error,millis,digest FROM reusable.outcomes WHERE context=?",
                        (context,)):
                    va = int(address, 16)
                    if va in remaining and _outcome_digest(context, address, code, error, ms) == checksum:
                        restore_outcome(va, code, error, ms)
                if engine == "Ghidra" and remaining and not (cached_failures or cached_auxiliary):
                    prior = previous(self.work, cache, self.snapshot, engine, total, set(remaining))
                    for va, (code, error, ms) in prior.items():
                        _save_outcome(self.db, context, hex(va), code, error, ms)
                        restore_outcome(va, code, error, ms)
                self.db.commit()
                report()
                if remaining:
                    with (folder / "targets.tsv").open("w") as out:
                        # Keep the same CFG seeds even when most functions are cached.
                        for address, offset in offsets.items():
                            out.write(f"{address}\t{offset}\t{int(address in remaining)}\n")
                    with closing(_run(engine, args, folder, tools, remaining, report, pool)) as rows:
                        for address, ok, ms, text in rows:
                            if first_result is None:
                                first_result = round(monotonic() - start, 2)
                            blob = self.record(engine, address, owners[address]["language"],
                                               text if ok else "", text if not ok else "空结果", ms)
                            if blob:
                                self.db.execute("INSERT OR REPLACE INTO reusable.entries VALUES(?,?,?,?)",
                                                (context, hex(address), blob, sha256(blob).hexdigest()))
                                if engine == "angr" and not saved_success:
                                    self.db.commit()
                                    last_save = monotonic()
                                    saved_success = True
                            else:
                                failed += 1
                                if engine == "Ghidra":
                                    retry[address] = (text[:600] or "空结果", ms)
                                elif not ok and text:
                                    _save_outcome(self.db, context, hex(address), None, text[:800], ms)
                            del remaining[address]
                            pool["inFlight"] = min(pool["inFlight"], len(remaining))
                            report()
            if retry:
                # Keep every successful typed result. Re-import the unmodified
                # ELF in a separate project for failed entries only. Untyped
                # evidence must never populate the ordinary DWARF cache.
                self.db.commit()
                retried = len(retry)
                with TemporaryDirectory(dir=self.work) as tmp:
                    folder = Path(tmp).resolve()
                    _, args, _ = _command(engine, tools, original.resolve(), folder, without_dwarf=True)
                    with (folder / "targets.tsv").open("w") as out:
                        for address in retry:
                            out.write(f"{address}\t{offsets[address]}\t1\n")
                    with closing(_run(engine, args, folder, tools, retry, report, pool)) as rows:
                        for address, ok, ms, text in rows:
                            first_error, first_ms = retry.pop(address)
                            message = "首次反编译失败 · " + first_error
                            blob = None
                            if ok and text.strip():
                                blob = zlib.compress(text.encode(), 1)
                                recovered += 1
                                failed -= 1
                            else:
                                message += " · 未导入 DWARF 重试失败 · " + (text or "空结果")
                            self.db.execute(
                                "UPDATE views SET code=?,error=?,millis=? WHERE engine=? AND address=?",
                                (blob, message[:1200], first_ms + ms, engine, hex(address)))
                            _save_outcome(self.db, context, hex(address), blob, message[:1200], first_ms + ms)
                            if len(retry) % 128 == 0:
                                self.db.commit()
                            pool["inFlight"] = min(pool["inFlight"], len(retry))
                            report()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            problem = str(exc) or type(exc).__name__
            for address in remaining:
                self.record(engine, address, owners[address]["language"], "", "引擎中断或不可用")
            failed += len(remaining)
            remaining.clear()
            pool["inFlight"] = 0
            report()
        self.finish(engine, version, start, restored, problem)
        self.summary[engine].update(peakWorkers=pool.get("peakWorkers", 0),
                                    firstResultSeconds=first_result, cachedFailures=cached_failures,
                                    cachedAuxiliary=cached_auxiliary)
        if "cfg" in pool:
            self.summary[engine]["cfg"] = pool["cfg"]
        if retried:
            self.summary[engine].update(retriedWithoutDwarf=retried, recoveredWithoutDwarf=recovered)


def _comparison(db, work, address):
    views = []
    for engine in ENGINES:
        row = db.execute("SELECT code,error,millis,language FROM views WHERE address=? AND engine=?",
                         (address, engine)).fetchone()
        blob, error, ms, language = row or (None, "尚无取证记录", None, "c++")
        try:
            code = zlib.decompress(blob).decode() if blob else None
        except (zlib.error, UnicodeError):
            code, error = None, "反编译记录损坏"
        views.append(dict(engine=engine, millis=ms, error=error, code=code, language=language))
    return dict(views=views, review=signature_review.review(db, work, address, views))


def bind(request, lookup, work):
    """Expose only this job's requested functions. Do not inline three copies into prompts."""
    path = work / DATABASE
    if not path.is_file():
        return request, lookup
    addresses = set()
    for field in ("functions", "globalInitializers"):
        for unit in request.get(field, ()):
            if isinstance(unit, dict) and isinstance(unit.get("address"), str):
                addresses.add(unit["address"])
    if not addresses:
        return request, lookup
    uri = path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        snapshot, policy = db.execute("SELECT snapshot,policy FROM metadata").fetchone()
        if request.get("originalSha256", snapshot) != snapshot:
            raise ValueError("反编译证据与输入不匹配")
        engines = {name.lower(): name for name in ENGINES}
        catalog = dict(tablePattern="pseudo-<engine>-<address>", engines=list(engines))
        if len(addresses) <= 12:
            catalog["available"] = {
                address: [name.lower() for name, in db.execute(
                    "SELECT engine FROM views WHERE address=? AND code IS NOT NULL", (address,))]
                for address in sorted(addresses)
            }

    def read(table, offset, limit):
        if not table.startswith("pseudo-"):
            if lookup is None:
                raise ValueError("未知取证表")
            return lookup(table, offset, limit)
        _, engine, address = table.split("-", 2)
        if engine not in engines or address not in addresses:
            raise ValueError("超出当前函数取证范围")
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 12:
            raise ValueError("无效的反编译文本页")
        with closing(sqlite3.connect(uri, uri=True)) as db:
            row = db.execute("SELECT code,error,language FROM views WHERE engine=? AND address=?",
                             (engines[engine], address)).fetchone()
        if not row or not row[0]:
            raise ValueError(row[1] if row else "未取得该入口的反编译结果")
        try:
            raw = zlib.decompress(row[0]).decode()
        except (zlib.error, UnicodeError) as exc:
            raise ValueError("反编译记录损坏") from exc
        code = safe_source(raw, language=row[2], **json.loads(policy))
        end = offset + limit * 512
        result = dict(engine=engines[engine], address=address, text=code[offset:end],
                      next=end if end < len(code) else None)
        if offset == 0:
            with closing(sqlite3.connect(uri, uri=True)) as db:
                summary = _comparison(db, work, address)["review"]
            # Only structured counts cross the model boundary. Other engines'
            # raw text still requires its own scoped, safety-checked lookup.
            result["signatureEvidence"] = {key: summary[key] for key in (
                "explicitParameters", "symbolParameters", "dwarfParameters", "toolParameters",
                "hasDwarfResult", "differentHeaders", "ambiguousDwarf")}
        if row[1]:
            result["warning"] = "未导入 DWARF 的重试结果，只作为辅助线索。类型与签名须独立核对。"
        return result

    return dict(request, pseudocodeViews=catalog), read


def browse(work, query):
    """The workbench displays verbatim tool output as text, without executing it."""
    path = work / DATABASE
    if not path.is_file():
        raise ValueError("该作业没有保存多工具反编译结果")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if address := query.get("address"):
            return _comparison(db, work, address)
        term = query.get("q","").lower()
        page = int(query.get("page",0))
        if not 0 <= page <= 10**7:
            raise ValueError("页码无效")
        if signature_review.indexed(db):
            rows = db.execute("""SELECT address,name,display FROM symbols WHERE instr(address,?)
                                OR instr(lower(name),?) OR instr(lower(display),?)
                                ORDER BY rowid LIMIT 41 OFFSET ?""",
                              (term, term, term, page*40)).fetchall()
        else:
            rows = []
            skip = page * 40
            cursor = db.execute("SELECT address,name FROM symbols ORDER BY rowid")
            while batch := cursor.fetchmany(256 if term else 41):
                labels = signature_review.demangle(n for _, n in batch) if term or skip < len(batch) else {}
                for a, n in batch:
                    label = labels.get(n)
                    if term and not any(term in s.lower() for s in (a, n, label or "")):
                        continue
                    if skip:
                        skip -= 1
                        continue
                    rows.append((a, n, label))
                if len(rows) >= 41:
                    break
        return dict(matches=[dict(address=a, name=label or n, symbol=n)
                             for a, n, label in rows[:40]], more=len(rows)>40)
