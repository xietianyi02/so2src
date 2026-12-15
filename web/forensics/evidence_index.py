"""Bounded, ordered evidence extraction for the workbench. Never caches model output."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from functools import cached_property, partial
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import zlib

from forensics import dwarf as debug, streaming, tables
from forensics.capacity import BatchCache, Capacity, MIB, ceiling, spare
from forensics.functions import groups
from forensics.layout_pipeline import context_keys, identity


def _sources(*files):
    root = Path(__file__).resolve().parent.parent
    return [sha256((root / name).read_bytes()).hexdigest() for name in files]


def _pack(value):
    return zlib.compress(json.dumps(value, separators=(",", ":")).encode(), 1)


def _unpack(blob):
    return json.loads(zlib.decompress(blob))


class UnitCache:
    """One transaction per completed CU. Keep graph data compressed until step 23."""
    def __init__(self, db, context):
        self.db = db
        self.prefix = identity(context)
        self.buffer = {}
        self.available = min(96 * MIB, max(0, spare() // 16))
        db.execute("""CREATE TABLE IF NOT EXISTS cu_parts(
            id TEXT, part TEXT, data BLOB, digest TEXT, PRIMARY KEY(id,part))""")

    def key(self, offset):
        return identity([self.prefix, offset])

    def part(self, key, name):
        if (key, name) in self.buffer:
            return self.buffer[key, name]
        row = self.db.execute("SELECT data,digest FROM cu_parts WHERE id=? AND part=?", (key, name)).fetchone()
        if row and isinstance(row[0], bytes) and sha256(row[0]).hexdigest() == row[1]:
            self._remember(key, name, row[0])
            return row[0]
        return None

    def _remember(self, key, name, blob):
        # Stage 21 already verified these bytes. Retain a bounded compressed
        # subset for the graph, never a second copy of the line records.
        if name == "lines":
            return
        old = self.buffer.pop((key, name), None)
        if old is not None:
            self.available += len(old)
        if len(blob) <= self.available:
            self.buffer[key, name] = blob
            self.available -= len(blob)

    def read(self, key):
        for name in ("types", "links"):
            if self.part(key, name) is None:
                return None
        lines = self.part(key, "lines")
        if lines is not None:
            return {"lines": lines}
        return None

    def save(self, key, parts):
        with self.db:
            self.db.executemany("INSERT OR REPLACE INTO cu_parts VALUES(?,?,?,?)",
                                ((key, name, data, sha256(data).hexdigest()) for name, data in parts.items()))
        for name, data in parts.items():
            self._remember(key, name, data)


def _project(dwarf, item, context):
    from function_evidence import _line_unit
    from forensics.graph_types import UnitTypes

    readers, pcs, starts, sizes = context
    offset = item["cuOffset"]
    cu = streaming.detached(dwarf.get_CU_at(offset))
    # A single reader owns the DWARF streams. Header witnesses are reusable
    # in that process, but decoded line tables must not retain previous CUs.
    if "files" not in readers:
        readers["files"] = debug.SourceFiles(dwarf, readers["profile"])
    files = readers["files"]
    files.tables.clear()
    types = UnitTypes(offset, item["source"], dwarf, files)
    counts = {}
    addresses = set(item["addresses"])

    def visit(die, origin):
        types.visit(die, origin)
        if die.tag == "DW_TAG_subprogram" and "DW_AT_low_pc" in die.attributes:
            base = die.attributes["DW_AT_low_pc"].value
            if base in addresses:
                tags = [c.tag for c in die.iter_children()]
                if "DW_TAG_unspecified_parameters" not in tags:
                    counts[base] = tags.count("DW_TAG_formal_parameter")

    lines = _line_unit(dwarf, cu, files, pcs, starts, sizes, visit)
    return dict(lines=_pack([lines, counts]), types=_pack(types.payload), links=_pack(types.links))


def _local_reader(dwarf, context):
    streaming._debug = dwarf
    streaming._scanned = 0
    streaming._pass_run = _project
    streaming._pass_context = context


class Passes(ExitStack):
    def __init__(self, path, cache, info, profile):
        super().__init__()
        self.path, self.cache, self.profile = path, cache, profile
        self.snapshot = info["sha256"]
        self.plan = {tu["cuOffset"]: tu for tu in info["translationUnits"] if tu.get("cuOffset") is not None}
        self.signatures = {}
        self.complete = False
        self.access_batches = []
        self.writes = {}

    @cached_property
    def io_pool(self):
        return self.enter_context(ThreadPoolExecutor(max_workers=1, thread_name_prefix="evidence-io"))

    def publish(self, name, data):
        # After the CU merge these two ledgers are read-only. The writer can
        # overlap the next analysis without pickling or copying the tables.
        task = self.io_pool.submit(tables.write, self.path.parent / name, data, canonical=True)
        self.writes[name] = data, task
        if ceiling() == 1:
            task.result()

    @property
    def writing(self):
        return any(not task.done() for _, task in self.writes.values())

    def finish_writes(self):
        return {name: task.result() for name, (_, task) in self.writes.items()}

    def source_digest(self, name, data):
        if name not in self.writes:
            return tables.identity(data)
        ledger, task = self.writes[name]
        if ledger is not data:
            raise ValueError("写入的证据与依赖图输入不一致")
        return task.result()["contentSha256"]

    @cached_property
    def addresses(self):
        from elftools.elf.elffile import ELFFile
        from init_evidence import Addresses
        # The coordinator owns this stream until graph assembly has finished.
        # Spawned readers still open their own streams.
        return Addresses(ELFFile(self.enter_context(self.path.open("rb"))))

    def connection(self, path):
        return self.enter_context(closing(sqlite3.connect(path, timeout=30)))

    def calls(self, index, inputs, total, run, context, progress):
        from init_evidence import _init_address_worker, _address_batch
        store = BatchCache(self.connection(self.cache / "call-batches.sqlite"), [
            "calls-v2", self.snapshot, context[1], version("iced-x86"), version("pyelftools"),
            _sources("init_evidence.py", "function_evidence.py", "obj_verify.py",
                     "forensics/graph_elf.py", "forensics/evidence_index.py")])
        run = partial(run, project_data=True)
        cost = self.path.stat().st_size + 768 * MIB
        workers = min(max(1, (total + 255) // 256), Capacity().slots(cost=cost))
        options = {}
        if workers == 1:
            def task(batch):
                return run(index, batch, context)
        else:
            task = _address_batch
            options = dict(initializer=_init_address_worker, initargs=(self.path, run, context))
        for _, (entries, accesses, issues) in streaming.cpu_tasks(
                groups(inputs, 256, 256 << 10), task, progress, "分析函数调用与异常边", total, "函数",
                workers=workers, cost=cost, cache=store, identify=lambda batch: batch,
                reusable=lambda rows: not rows[2], **options):
            # Only a compact access trace is needed by the graph. Do not duplicate
            # transfer records in the cache or retain decoded instructions.
            self.access_batches.append(_pack(accesses))
            transfers = {int(row["pc"], 16): row for fn in entries.values()
                         for kind in ("calls", "tails") for row in fn[kind]}
            yield entries, transfers, issues

    def data_accesses(self):
        for batch in self.access_batches:
            yield from _unpack(batch)
        self.access_batches.clear()

    def release_elf(self):
        # No further graph pass needs the symbol and relocation index. Drop
        # its section buffers before expanding the full type graph.
        self.signatures.clear()
        self.writes.clear()
        del self.addresses

    def scan(self, dwarf, pcs, starts, sizes, progress):
        env = context_keys(self.profile, self.snapshot, False, None, defined={}, bindings={})
        folder = self.cache if env else Path(self.enter_context(TemporaryDirectory(dir=self.path.parent)))
        plan = [(offset, tu["source"], tu["addresses"]) for offset, tu in sorted(self.plan.items())]
        self.units = UnitCache(self.connection(folder / "dwarf-evidence.sqlite"), [
            "cu-v1", self.snapshot, env, identity(plan), identity(pcs), identity(sorted(sizes.items())),
            _sources("function_evidence.py", "forensics/evidence_index.py", "forensics/locations.py",
                     "forensics/graph_types.py", "dependency_graph.py", "forensics/dwarf.py",
                     "dwarf_header_gen.py")])
        tasks = []
        for header in dwarf.iter_CUs():
            tu = self.plan.get(header.cu_offset, {})
            tasks.append(dict(cuOffset=header.cu_offset, size=header.size,
                              source=tu.get("source"), addresses=tu.get("addresses", ())))
        self.offsets = [t["cuOffset"] for t in tasks]
        if not self.plan.keys() <= set(self.offsets):
            raise ValueError("编译单元目录不完整")
        expanded = sum(v.size for k, v in vars(dwarf).items() if k.endswith("_sec") and v)
        cost = expanded + 1024 * MIB
        workers = min(max(1, len(tasks)), Capacity().slots(cost=cost))
        context = (dict(profile=self.profile), pcs, starts, sizes)
        if workers == 1:
            init, args = _local_reader, (dwarf, context)
        else:
            init, args = streaming._open_pass, (self.path, _project, context)
        try:
            for _, chunks in streaming.cpu_tasks(
                    tasks, streaming._pass_unit, progress, "解析行号、内联、签名与类型",
                    sum(t["size"] for t in tasks), "字节", workers=workers, cost=cost,
                    weight=lambda t: t["size"], cache=self.units, identify=lambda t: t["cuOffset"],
                    initializer=init, initargs=args):
                rows, counts = _unpack(chunks["lines"])
                self.signatures.update((int(k), v) for k, v in counts.items())
                yield rows
        finally:
            if workers == 1:
                streaming._debug = streaming._pass_context = None
        self.complete = True

    def parts(self, part, progress, label):
        def read(offset):
            data = self.units.part(self.units.key(offset), part)
            if data is None:
                raise RuntimeError("DWARF 分片丢失或损坏，无法关联依赖图")
            return data

        # Keep SQLite on the coordinator. Inflate at most one extra CU while
        # the coordinator installs the current unit in original offset order.
        ahead = None
        parallel = ceiling() > 1
        for i, offset in enumerate(streaming.tracked(self.offsets, progress, label, "个编译单元")):
            rows = ahead.result() if ahead else _unpack(read(offset))
            ahead = None
            if parallel and i + 1 < len(self.offsets) and spare() > 1024 * MIB:
                ahead = self.io_pool.submit(_unpack, read(self.offsets[i + 1]))
            yield offset, rows

    def ir_store(self):
        return BatchCache(self.connection(self.cache / "ir-batches.sqlite"), [
            "ir-v1", self.snapshot, _sources("forensics/ir.py", "forensics/constraints.py", "obj_verify.py"),
            [version(p) for p in ("iced-x86", "pypcode", "tree-sitter", "tree-sitter-c", "tree-sitter-cpp")]])
