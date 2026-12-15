"""Look up incomplete external C++ bases through ELF RTTI exports and provider DWARF."""

from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import ExitStack, closing
import gc
from multiprocessing import get_context
import re
import sqlite3
import shutil
import subprocess

import elftools
from elftools.elf.elffile import ELFFile
from elftools.common.exceptions import ELFError

from forensics import streaming
from forensics.capacity import BatchCache, Capacity, MIB, ordered
from dwarf_header_gen import RECORDS, attribute, scope, spelling


def qualified(die):
    parts = []
    while die and die.tag != "DW_TAG_compile_unit":
        if die.tag in RECORDS or die.tag == "DW_TAG_namespace":
            parts.append(spelling(die))
        die = die.get_parent()
    return "::".join(reversed(parts))


def type_name(die):
    if not die:
        return "void"
    if spelling(die):
        parent = die.get_parent()
        return "::".join(filter(None, [qualified(parent), spelling(die)]))
    inner = die.get_DIE_from_attribute("DW_AT_type") if "DW_AT_type" in die.attributes else None
    return type_name(inner) + {
        "DW_TAG_pointer_type": " *",
        "DW_TAG_reference_type": " &",
        "DW_TAG_const_type": " const",
        "DW_TAG_volatile_type": " volatile",
    }.get(die.tag, "")


def record(die):
    def target(d):
        return d.get_DIE_from_attribute("DW_AT_type") if "DW_AT_type" in d.attributes else None

    row = dict(name=qualified(die), size=attribute(die, "byte_size"), bases=[], fields=[], methods=[])
    for child in die.iter_children():
        if child.tag == "DW_TAG_inheritance":
            row["bases"].append(
                dict(type=type_name(target(child)), offset=attribute(child, "data_member_location"))
            )
        elif child.tag == "DW_TAG_member":
            row["fields"].append(
                dict(
                    name=spelling(child),
                    type=type_name(target(child)),
                    offset=attribute(child, "data_member_location"),
                )
            )
        elif child.tag == "DW_TAG_subprogram":
            row["methods"].append(
                dict(
                    name=spelling(child),
                    linkage=attribute(child, "linkage_name", b"").decode(errors="replace"),
                    returns=type_name(target(child)),
                    virtual=attribute(child, "virtuality", 0),
                    slotExpression=attribute(child, "vtable_elem_location"),
                    parameters=[
                        type_name(target(c))
                        for c in child.iter_children()
                        if c.tag == "DW_TAG_formal_parameter"
                    ],
                )
            )
    return row


def _inheritance(cu, undefined):
    required = {}
    for die in cu.iter_DIEs():
        if die.tag != "DW_TAG_inheritance":
            continue
        parent = die.get_DIE_from_attribute("DW_AT_type")
        if not attribute(parent, "declaration") or scope(parent) is None:
            continue
        names = [*scope(parent), spelling(parent)]
        if not all(re.fullmatch(r"[A-Za-z_]\w*", n, re.ASCII) for n in names):
            continue
        encoded = "".join(str(len(n)) + n for n in names)
        symbol = "_ZTI" + ("N" + encoded + "E" if len(names) > 1 else encoded)
        if symbol in undefined:
            required[symbol] = (names, record(die.get_parent()))
    return required


class _Reader:
    def __init__(self, debug, undefined):
        self.debug = debug
        self.undefined = undefined
        self.scanned = 0

    def __call__(self, offset):
        cu = self.debug.get_CU_at(offset)
        output = _inheritance(streaming.detached(cu), self.undefined)
        self.scanned += cu.size
        if self.scanned >= 4 << 20:
            gc.collect()
            self.scanned = 0
        return output


def _open_reader(path, undefined):
    global _reader
    with path.open("rb") as f:
        _reader = _Reader(ELFFile(f).get_dwarf_info(follow_links=False), undefined)


def _scan(offset):
    return _reader(offset)


def _exports(path, required):
    found = set()
    try:
        with path.open("rb") as f:
            elf = ELFFile(f)
            strings = elf.get_section_by_name(".dynstr")
            if not strings:
                return found
            data = strings.data()
            needles = {n for n in required if b"\0" + n.encode() + b"\0" in data}
            if needles:
                table = elf.get_section_by_name(".dynsym")
                for sym in table.iter_symbols() if table else ():
                    if sym.name in needles and sym["st_shndx"] != "SHN_UNDEF":
                        found.add(sym.name)
    except ELFError:
        return found
    return found


def _definition(symbol, required, providers, tool):
    names, derived = required[symbol]
    matches = providers.get(symbol, set())
    item = dict(rtti=symbol, derived=derived, providers=sorted(p.name for p in matches))
    if len(matches) != 1 or not tool:
        return item
    (path,) = matches
    dump = subprocess.run(
        [tool, "--name=" + names[-1], path], capture_output=True, text=True, timeout=120
    )
    if dump.returncode:
        return item
    offsets = [
        int(m[1], 16)
        for m in re.finditer(
            r"(?m)^0x([\da-fA-F]+): DW_TAG_(?:structure|class)_type\n((?:[ \t]+DW_AT_[^\n]+\n)*)",
            dump.stdout,
        )
        if "DW_AT_byte_size" in m[2]
    ]
    with path.open("rb") as f:
        dwarf = ELFFile(f).get_dwarf_info(follow_links=False)
        for offset in offsets:
            die = dwarf.get_DIE_from_refaddr(offset)
            if qualified(die) != "::".join(names):
                continue
            found, pending = {}, [die]
            while pending:
                base = pending.pop()
                if qualified(base) in found:
                    continue
                found[qualified(base)] = record(base)
                pending.extend(
                    c.get_DIE_from_attribute("DW_AT_type")
                    for c in base.iter_children()
                    if c.tag == "DW_TAG_inheritance"
                )
            item["definitions"] = list(found.values())
            break
    return item


def collect(original, roots, *, work=None, snapshot=None, progress=streaming.quiet):
    with original.open("rb") as f:
        elf = ELFFile(f)
        if not elf.has_dwarf_info(strict=True):
            return []
        symbols = elf.get_section_by_name(".dynsym")
        undefined = (
            {s.name for s in symbols.iter_symbols() if s["st_shndx"] == "SHN_UNDEF"} if symbols else set()
        )
        if not any(n.startswith("_ZTI") for n in undefined):
            return []
        debug = elf.get_dwarf_info(follow_links=False)
        offsets = [cu.cu_offset for cu in debug.iter_CUs()]
        expanded = sum(v.size for k, v in vars(debug).items() if k.endswith("_sec") and v)
    if not offsets:
        return []
    capacity = Capacity()
    workers = min(2, len(offsets), capacity.slots(cost=expanded + 512 * MIB))
    required = {}
    with ExitStack() as stack:
        if workers == 1:
            pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
            scan = _Reader(debug, undefined)
        else:
            pool = stack.enter_context(ProcessPoolExecutor(
                max_workers=workers, mp_context=get_context("spawn"),
                initializer=_open_reader, initargs=(original, undefined)))
            scan = _scan
        del debug
        gc.collect()
        cache = None
        if work and snapshot:
            db = stack.enter_context(closing(sqlite3.connect(work / "external-index.sqlite")))
            cache = BatchCache(db, ["inheritance-v1", snapshot, elftools.__version__])
        for _, rows in ordered(pool, workers, offsets, scan, progress, "扫描外部基类引用",
                               len(offsets), "个编译单元", cache=cache, identify=int):
            required.update(rows)
    del scan
    gc.collect()
    if not required:
        return []
    paths = sorted({path.resolve() for root in roots
                    for path in ((root,) if root.is_file() else root.glob("*.so*"))
                    if path.is_file() and path.resolve() != original.resolve()})
    providers = defaultdict(set)
    if paths:
        # ELF string tables are independent. Keep all symbol merges in the coordinator.
        cost = max(192 * MIB, max(path.stat().st_size for path in paths) // 2)
        workers = min(len(paths), capacity.slots(cost=cost))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for path, symbols in ordered(pool, workers, paths, lambda p: _exports(p, required),
                                         progress, "检索外部类型符号", len(paths), "个库", cost=cost):
                for symbol in symbols:
                    providers[symbol].add(path)
    tool = shutil.which("llvm-dwarfdump") or shutil.which("dwarfdump")
    largest = max((p.stat().st_size for matches in providers.values() for p in matches), default=0)
    cost = max(768 * MIB, 2 * largest + 256 * MIB)
    workers = min(len(required), capacity.slots(cost=cost))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        def resolve(symbol):
            return _definition(symbol, required, providers, tool)
        return [row for _, row in ordered(pool, workers, required, resolve, progress,
                                          "提取外部类型定义", len(required), "个类型", cost=cost)]
