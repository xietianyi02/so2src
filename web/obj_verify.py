"""Compare ET_REL function bodies to linked ELF code, proving every masked operand."""

from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import cached_property

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from iced_x86 import Decoder, FlowControl, MemorySizeExt, Mnemonic

from function_diff import decode, describe
from rebuild import project_units

PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX = 2, 4, 9, 41, 42
GOT = {GOTPCREL, GOTPCRELX, REX_GOTPCRELX}


@dataclass(frozen=True)
class Relocation:
    kind: int
    name: str
    section: object
    value: int
    addend: int


class Image:
    def __init__(self, elf, units=()):
        self.sections = list(elf.iter_sections())
        self.raw = {}
        self.spans = defaultdict(list)
        self.functions = defaultdict(list)
        self.relocations = defaultdict(dict)
        self.linked = elf["e_type"] == "ET_DYN"
        if (
            elf["e_machine"] != "EM_X86_64"
            or elf.elfclass != 64
            or not elf.little_endian
        ):
            raise ValueError("对象诊断需要小端 x86-64 ELF")
        for sec in self.sections:
            if isinstance(sec, RelocationSection):
                symbols = self.sections[sec["sh_link"]]
                for entry in sec.iter_relocations():
                    sym = symbols.get_symbol(entry["r_info_sym"])
                    offset = entry["r_offset"]
                    table = self.relocations[None if self.linked else sec["sh_info"]]
                    # Duplicate sites and implicit addends cannot justify masking.
                    table[offset] = (
                        None
                        if offset in table or not entry.is_RELA()
                        else Relocation(
                            entry["r_info_type"],
                            sym.name,
                            sym["st_shndx"],
                            sym["st_value"],
                            entry["r_addend"],
                        )
                    )
        if self.linked:
            for u in units:
                self.spans[None].append((u["address"], u["size"], u["name"]))
        else:
            if elf["e_type"] != "ET_REL":
                raise ValueError("候选必须是未链接的 ET_REL 目标文件")
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols() if table else ():
                sec, addr, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
                if (
                    isinstance(sec, int)
                    and size
                    and sym["st_info"]["type"] == "STT_FUNC"
                ):
                    self.spans[sec].append((addr, size, sym.name))
                    self.functions[sym.name].append((sec, addr, size))

    def data(self, section):
        if section not in self.raw:
            self.raw[section] = self.sections[section].data()
        return self.raw[section]

    def locate(self, va):
        for i, s in enumerate(self.sections):
            if s["sh_flags"] & 2 and s["sh_addr"] <= va < s["sh_addr"] + s["sh_size"]:
                return i, va - s["sh_addr"]
        return None, None

    def function(self, section, pos):
        matches = {
            (name, pos - start)
            for start, size, name in self.spans[section]
            if start <= pos < start + size
        }
        if len(matches) == 1:
            name, offset = matches.pop()
            return ("function", name, offset)
        return None

    @cached_property
    def plt(self):
        entries = {}
        for i, s in enumerate(self.sections):
            if s.name not in (".plt", ".plt.sec", ".plt.got", ".iplt"):
                continue
            size = s["sh_entsize"]
            landing_pad = None
            for ins in Decoder(64, self.data(i), ip=s["sh_addr"]):
                if (
                    ins.flow_control == FlowControl.INDIRECT_BRANCH
                    and ins.is_ip_rel_memory_operand
                ):
                    rel = self.relocations[None].get(ins.ip_rel_memory_address)
                    if rel and rel.kind in (6, 7) and rel.name:
                        entry = (
                            ins.ip - (ins.ip - s["sh_addr"]) % size
                            if size
                            else (landing_pad if landing_pad is not None else ins.ip)
                        )
                        entries[entry] = ("plt", rel.name, 0)
                landing_pad = ins.ip if ins.mnemonic == Mnemonic.ENDBR64 else None
        return entries

    def constant(self, section, off, width):
        if not isinstance(section, int):
            return None
        sec = self.sections[section]
        if off < 0 or off >= sec["sh_size"] or sec["sh_type"] != "SHT_PROGBITS":
            return None
        if sec["sh_flags"] & 5:
            # Pointers in .data.rel.ro have loader relocations; their file bytes
            # alone do not identify the pointed-to functions.
            if not sec.name.startswith(".data.rel.ro") or width != 8:
                return None
            slot = off + sec["sh_addr"] if self.linked else off
            rel = self.relocations[None if self.linked else section].get(slot)
            if not rel:
                return None
            target = None
            if self.linked and rel.kind == 8:
                target = self.function(None, rel.addend)
            elif not self.linked and rel.kind == 1:
                target = self.function(rel.section, rel.value + rel.addend)
            return ("pointer", target) if target else None
        raw = self.data(section)
        if sec["sh_flags"] & 32 and sec["sh_entsize"] == 1:
            end = raw.find(b"\0", off)
            if end >= off:
                return ("string", raw[off : end + 1].hex())
        if 0 < width <= len(raw) - off:
            return ("constant", raw[off : off + width].hex())
        return None

    def original_target(self, row):
        va = row.target
        if va in self.plt:
            return self.plt[va]
        rel = self.relocations[None].get(va)
        if rel and rel.kind in (6, 7) and rel.name:
            return ("got", rel.name, 0)
        fn = self.function(None, va)
        if fn:
            return fn
        section, off = self.locate(va)
        return self.constant(section, off, MemorySizeExt.size(row.insn.memory_size))

    def object_target(self, rel, bias, row):
        addend = rel.addend + bias
        if rel.kind in GOT:
            return ("got", rel.name, addend) if rel.name else None
        if rel.kind not in (PC32, PLT32):
            return None
        if rel.section == "SHN_UNDEF":
            return ("plt", rel.name, addend) if rel.kind == PLT32 and rel.name else None
        pos = rel.value + addend
        fn = self.function(rel.section, pos)
        return fn or self.constant(
            rel.section, pos, MemorySizeExt.size(row.insn.memory_size)
        )


def compare_body(original, obj, unit, span, *, assembly=True):
    sec, start, size = span
    base = unit["address"]
    text, off = original.locate(base)
    old = original.data(text)[off : off + unit["size"]]
    new = obj.data(sec)[start : start + size]
    left, right = decode(old, base), decode(new, start)
    result = dict(
        object_exact=False,
        originalBytes=len(old),
        objectBytes=len(new),
        byteLengthDelta=len(new) - len(old),
        matchedBytes=0,
        matchedInstructions=0,
        relocations=[],
    )
    if left is None or right is None or len(new) != size:
        return result
    sites = obj.relocations[sec]
    offsets = sorted(pos for pos in sites if start <= pos < start + size)
    consumed = set()
    for offset, a in left.items():
        b = right.get(offset)
        if not b:
            continue
        ip = b.insn.ip
        hits = offsets[bisect_left(offsets, ip) : bisect_left(offsets, b.insn.next_ip)]
        equal = a.raw == b.raw
        if hits:
            equal = False
            for pos in hits:
                rel = sites[pos]
                field = b.field
                proven = bool(
                    len(hits) == 1
                    and rel
                    and field == (pos - ip, 4)
                    and a.same_reference_form(b)
                )
                expected = actual = None
                if proven:
                    expected = original.original_target(a)
                    actual = obj.object_target(rel, b.insn.next_ip - pos, b)
                    equal = expected is not None and actual == expected
                result["relocations"].append(
                    dict(
                        offset=hex(pos - start),
                        type=rel.kind if rel else None,
                        symbol=rel.name if rel else "",
                        addend=rel.addend if rel else None,
                        original=expected,
                        candidate=actual,
                        equal=equal,
                    )
                )
                consumed.add(pos)
        elif equal and b.target is not None:
            if start <= b.target < start + size and base <= a.target < base + len(old):
                equal = b.target - start == a.target - base
            else:
                target = obj.function(sec, b.target)
                equal = target is not None and target == original.original_target(a)
        if equal:
            result["matchedInstructions"] += 1
            result["matchedBytes"] += len(a.raw)
    result["object_exact"] = len(old) == size == result[
        "matchedBytes"
    ] and consumed == set(offsets)
    if assembly and not result["object_exact"]:
        result["assembly"] = [
            dict(
                offset=hex(offset),
                original=describe(left.get(offset), base, len(old), left),
                candidate=describe(right.get(offset), start, size, right),
            )
            for offset in sorted(left.keys() | right.keys())
        ]
    return result


def linked_symbols(obj, linked_elf, linked_units):
    """Fit each input text section to FDE/symbol extents with a unique common base."""
    by_size = defaultdict(set)
    named = defaultdict(set)
    for u in linked_units:
        by_size[u["size"]].add(u["address"])
        if not (
            u.get("origin") == ".eh_frame" and u["name"] == f"sub_{u['address']:x}"
        ):
            named[u["name"]].add(u["address"])
    result = {}
    for section, spans in obj.spans.items():
        bases = None
        for start, size, name in spans:
            addresses = by_size[size]
            if name in named:
                addresses = addresses & named[name]
            possible = {addr - start for addr in addresses}
            bases = possible if bases is None else bases & possible
            if not bases:
                break
        if not bases:
            continue
        # Compare the linked candidate to its own object. Extents alone can fit
        # an unrelated FDE. Drop ambiguous matches, including same-sized clones.
        matches = []
        for base in bases:
            for start, size, _ in spans:
                va = base + start
                off = next(linked_elf.address_offsets(va, size), None)
                if off is None:
                    break
                linked_elf.stream.seek(off)
                raw = linked_elf.stream.read(size)
                original = obj.data(section)[start : start + size]
                if original == raw:
                    continue
                rows = decode(original, start)
                if rows is None:
                    break
                normalized = bytearray(raw)
                for row in rows.values():
                    if row.field is None:
                        continue
                    pos, width = row.field
                    site = row.insn.ip + pos
                    rel = obj.relocations[section].get(site)
                    if rel and rel.kind in {PC32, PLT32, *GOT} and width == 4:
                        offset = site - start
                        normalized[offset : offset + width] = original[
                            offset : offset + width
                        ]
                if normalized != original:
                    break
            else:
                matches.append(base)
        if len(matches) == 1:
            base = matches[0]
            for start, size, name in spans:
                if len(obj.functions[name]) == 1:
                    result[name] = (base + start, size)
    return result


def object_reports(left, obj, units, selected=None):
    reports = {}
    names = Counter(u["name"] for u in units)
    for u in units:
        name = u["name"]
        if selected is not None and name not in selected:
            continue
        spans = obj.functions[name]
        if len(spans) == 1 and names[name] == 1:
            reports[name] = compare_body(left, obj, u, spans[0], assembly=selected is None)
    return reports


def probe(original, object_path, units, selected):
    """Score just the named functions, retaining the full ELF target-identity map."""
    rows, _ = inspect_objects(original, object_path, units, selected=selected)
    return rows


def inspect_objects(original, object_path, units, *, selected=None, linked=None, linked_units=()):
    plan = project_units(object_path.parent) if object_path.name == "candidate.o" else []
    objects = [(object_path.parent / u["object"], set(u["addresses"])) for u in plan] or [(object_path, None)]
    rows, symbols = {}, {}
    counts = Counter(u["name"] for u in units)
    with original.open("rb") as a:
        left = Image(ELFFile(a), units)
        for path, addresses in objects:
            group = [u for u in units if addresses is None or u["address"] in addresses]
            with path.open("rb") as b:
                obj = Image(ELFFile(b))
                selected_names = None if selected is None else {
                    u["name"] for u in group if u.get("key", u["name"]) in selected}
                reports = object_reports(left, obj, group, selected_names)
                pairs = linked_symbols(obj, linked, linked_units) if linked else {}
                for u in group:
                    name = u["name"]
                    key = u.get("key", name)
                    if counts[name] > 1 and key == name:
                        continue
                    if name in reports:
                        rows[key] = reports[name]
                    if name in pairs:
                        symbols[key] = pairs[name]
    return rows, symbols


def verify(original, object_path, units, candidate, linked_units):
    with candidate.open("rb") as c:
        return inspect_objects(original, object_path, units, linked=ELFFile(c), linked_units=linked_units)
