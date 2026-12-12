"""Compare ET_REL function bodies to linked ELF code, proving every masked operand."""

from bisect import bisect_left
from collections import Counter, defaultdict
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from functools import cached_property
from hashlib import sha256
import json

from elftools.common.exceptions import ELFError, DWARFError
from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from iced_x86 import Decoder, FlowControl, MemorySizeExt, Mnemonic

from function_diff import decode, describe
import block_diff
import run_metrics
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
        self.elf = elf
        self.sections = list(elf.iter_sections())
        self.raw = {}
        self.spans = defaultdict(list)
        self.functions = defaultdict(list)
        self.definitions = []
        self.zero_objects = defaultdict(list)
        self.readonly_objects = defaultdict(list)
        self.relro_objects = defaultdict(list)
        self.literal_pools = {}
        self.dso_handle = None
        self.hidden_handle_import = False
        self.object_counts = Counter()
        self.project_symbols = {}
        self.boundaries = {}
        self.section_bytes = {}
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
        table = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
        symbols = list(table.iter_symbols()) if table else []
        relro = [(seg["p_vaddr"], seg["p_vaddr"] + seg["p_memsz"]) for seg in elf.iter_segments()
                 if seg["p_type"] == "PT_GNU_RELRO"]
        for sym in symbols:
            index = sym["st_shndx"]
            if sym.name == "__dso_handle" and sym["st_other"]["visibility"] == "STV_HIDDEN":
                if not self.linked and index == "SHN_UNDEF":
                    self.hidden_handle_import = True
                if self.linked and isinstance(index, int) and sym["st_info"]["type"] == "STT_OBJECT":
                    address = sym["st_value"]
                    slot = self.relocations[None].get(address)
                    if (self.sections[index].name in (".data", ".data.rel.ro") and slot
                            and slot.kind == 8 and slot.addend == address):
                        self.dso_handle = address
            if not isinstance(index, int) or sym["st_info"]["type"] != "STT_OBJECT" or not sym.name:
                continue
            self.object_counts[sym.name] += 1
            sec = self.sections[index]
            if (sec["sh_type"] == "SHT_PROGBITS" and sec["sh_flags"] & 7 == 3
                    and (sec.name == ".data.rel.ro" or sec.name.startswith(".data.rel.ro."))
                    and sym["st_size"] and (not self.linked or any(
                        a <= sym["st_value"] and sym["st_value"] + sym["st_size"] <= b for a, b in relro))):
                self.relro_objects[index].append((sym["st_value"] - sec["sh_addr"], sym["st_size"], sym.name))
            if sec["sh_type"] == "SHT_PROGBITS" and sec["sh_flags"] & 7 == 2 and sym["st_size"]:
                self.readonly_objects[index].append(
                    (sym["st_value"] - sec["sh_addr"], sym["st_size"], sym.name)
                )
                if (not self.linked and sym.name == "so2src_literals" and sym["st_value"] == 0
                        and sec["sh_size"] == sym["st_size"] and not self.relocations[index]
                        and sym["st_other"]["visibility"] == "STV_HIDDEN"):
                    self.literal_pools[index] = self.data(index)
        for index, section in enumerate(self.sections):
            # GNU linker boundary symbols exist for C-identifier section names.
            # Only prove a data range when every byte can be compared before link.
            if (not section.name.isascii() or not section.name.isidentifier()
                    or section["sh_flags"] & 6 != 2 or section["sh_type"] != "SHT_PROGBITS"):
                continue
            sites = self.relocations[None if self.linked else index]
            if section["sh_size"]:
                self.section_bytes[index] = self.section_identity(section, sites)
        for sym in symbols:
            index = sym["st_shndx"]
            if self.linked and self.section_bytes.get(index):
                sec = self.sections[index]
                for prefix, offset in (("__start_", 0), ("__stop_", sec["sh_size"])):
                    if sym.name == prefix + sec.name and sym["st_value"] == sec["sh_addr"] + offset:
                        self.boundaries[sym.name] = (sym["st_value"], ("section-boundary", sym.name, self.section_bytes[index]))
            if sym["st_info"]["type"] != "STT_OBJECT" or not isinstance(sym["st_shndx"],int) or not sym.name:
                continue
            sec = self.sections[sym["st_shndx"]]
            if sec["sh_type"] == "SHT_NOBITS" and sec["sh_flags"] & 7 == 3 and sym["st_size"]:
                start = sym["st_value"] - (sec["sh_addr"] if self.linked else 0)
                self.zero_objects[sym["st_shndx"]].append((start,sym["st_size"],sym.name))
        if self.linked:
            for u in units:
                self.spans[None].append((u["address"], u["size"], u["name"]))
        else:
            if elf["e_type"] != "ET_REL":
                raise ValueError("候选必须是未链接的 ET_REL 目标文件")
            for sym in symbols:
                sec, addr, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
                if isinstance(sec, int) and sym["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK") and sym.name:
                    self.definitions.append((sym.name, sec, addr, sym["st_info"]["bind"]))
                if (
                    isinstance(sec, int)
                    and size
                    and sym["st_info"]["type"] == "STT_FUNC"
                ):
                    self.spans[sec].append((addr, size, sym.name))
                    self.functions[sym.name].append((sec, addr, size))

    def section_identity(self, section, sites):
        return self._data_identity(section["sh_addr"], section.data(), sites)

    def _data_identity(self, base, data, sites, *, record=False):
        raw = bytearray(data)
        targets = []
        end = 0
        if record and any(base - 8 < site < base for site in sites):
            return None
        for site in sorted(s for s in sites if base <= s < base + len(raw)):
            rel, off = sites[site], site - base
            if not rel or off < end or off + 8 > len(raw):
                return None
            if record and (off % 8 or rel.name):
                return None
            if self.linked and rel.kind == 8:
                index, target = self.locate(rel.addend)
            elif not self.linked and rel.kind == 1 and isinstance(rel.section, int):
                index, target = rel.section, rel.value + rel.addend
            else:
                return None
            identity = self.data_reference(index, target)
            if not identity:
                return None
            end = off + 8
            raw[off:end] = bytes(8)
            targets.append((off, identity))
        if record and not targets:
            return None
        return sha256(sha256(raw).digest() + json.dumps(targets).encode()).hexdigest()

    def relro_record(self, section, off, width):
        """Prove a whole vector-sized read, including every embedded pointer."""
        records = [(start, size, name) for start, size, name in self.relro_objects[section]
                   if start < off + width and off < start + size]
        if len(records) != 1 or records[0][:2] != (off, width):
            return None
        name = records[0][2]
        raw = self.data(section)[off:off + width]
        if len(raw) != width or self.object_counts[name] != 1:
            return None
        base = self.sections[section]["sh_addr"] + off
        digest = self._data_identity(base, raw, self.relocations[None if self.linked else section], record=True)
        return ("relro-object", name, width, digest) if digest else None

    def data_reference(self, index, off):
        """Identify a whole named array before treating merged rodata as strings."""
        if index is None:
            return None
        if index in self.literal_pools:
            return self.pool_string(index, off)
        spans = [s for s in self.readonly_objects[index] if s[0] <= off < s[0] + s[1]]
        if spans:
            start, size, name = spans[0]
            if (len(spans) != 1 or self.object_counts[name] != 1 or start < 0
                    or start + size > self.sections[index]["sh_size"]
                    or any(a < start + size and a + n > start and (a, n, sym) != spans[0]
                           for a, n, sym in self.readonly_objects[index])):
                return None
            base = self.sections[index]["sh_addr"] + start
            if any(base - 8 < r < base + size for r in self.relocations[None if self.linked else index]):
                return None
            return ("readonly-object", name, size, off - start, sha256(self.data(index)[start:start+size]).hexdigest())
        identity = self.constant(index, off, 1)
        return identity if identity and identity[0] == "string" else None

    def pool_string(self, index, off):
        # Compiling a struct of char arrays drops SHF_STRINGS. Require a
        # whole null-delimited field, and compare every byte with the ELF.
        raw = self.literal_pools[index]
        if 0 <= off < len(raw) and (off == 0 or raw[off - 1] == 0):
            end = raw.find(b"\0", off)
            if end >= off:
                return ("string", raw[off:end + 1].hex())
        return None

    def string_table(self, section, slot):
        """An address-only reference must prove every entry in the string array."""
        sec = self.sections[section]
        start = sec["sh_addr"]
        end = start + sec["sh_size"]
        sites = self.relocations[None if self.linked else section]

        def entry(site):
            if site < start or site + 8 > end:
                return None
            r = sites.get(site)
            if not r:
                return None
            if self.linked and r.kind == 8:
                index, pos = self.locate(r.addend)
            elif not self.linked and r.kind == 1 and isinstance(r.section, int):
                index, pos = r.section, r.value + r.addend
            else:
                return None
            identity = self.data_reference(index, pos)
            return identity if identity and identity[0] == "string" else None

        if slot % 8 or entry(slot - 8):
            return None
        values = []
        while value := entry(slot + 8 * len(values)):
            values.append(value)
        if not values or any(slot <= p < slot + len(values) * 8 and p % 8 for p in sites):
            return None
        return ("string-table", len(values), sha256(json.dumps(values).encode()).hexdigest())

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
    def cleanup_offsets(self):
        """Diagnostic only. An unparseable exception table cannot authorize a CFG edit."""
        if not any(s.name.startswith(".gcc_except_table") for s in self.sections):
            return set()
        try:
            dwarf = self.elf.get_dwarf_info(follow_links=False)
            if not dwarf.has_EH_CFI():
                return None
            # In ET_REL identical offsets in different sections conservatively
            # block both functions. Never use a guessed mapping for a cleanup.
            offsets = {entry["initial_location"] for entry in dwarf.EH_CFI_entries()
                       if isinstance(entry, FDE) and entry.lsda_pointer is not None}
            return offsets or None
        except (ELFError, DWARFError, KeyError, ValueError, IndexError, TypeError, AssertionError, NotImplementedError):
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
        if sec["sh_type"] == "SHT_NOBITS":
            identities = [(name,size,off-start) for start,size,name in self.zero_objects[section]
                          if start <= off < start+size and off+width <= start+size and self.object_counts[name] == 1]
            return ("zero-object", *identities[0]) if len(identities) == 1 else None
        if off < 0 or off >= sec["sh_size"] or sec["sh_type"] != "SHT_PROGBITS":
            return None
        if sec["sh_flags"] & 5:
            # Pointers in .data.rel.ro have loader relocations; their file bytes
            # alone do not identify the pointed-to functions.
            if not sec.name.startswith(".data.rel.ro"):
                return None
            if width in (16, 32, 64):
                return self.relro_record(section, off, width)
            if width not in (0, 8):
                return None
            slot = off + sec["sh_addr"] if self.linked else off
            if width == 0:
                return self.string_table(section, slot)
            rel = self.relocations[None if self.linked else section].get(slot)
            if not rel:
                return None
            target = None
            if self.linked and rel.kind == 8:
                target = self.function(None, rel.addend)
            elif not self.linked and rel.kind == 1:
                owner, section, pos = self.resolve(rel, rel.addend)
                target = owner.function(section, pos) if owner else None
            return ("pointer", target) if target else None
        raw = self.data(section)
        if section in self.literal_pools and width in (0, 1):
            return self.pool_string(section, off)
        # LEA references the address of a whole named object, even if the
        # linker put it in the same SHF_STRINGS output as anonymous literals.
        # Compare every byte, including bytes following any embedded NUL.
        if (width == 0 and (self.linked or not sec["sh_flags"] & 32)
                and any(start <= off < start + size for start, size, _ in self.readonly_objects[section])):
            return self.data_reference(section, off)
        # LLD may merge string and vector inputs into one SHF_STRINGS .rodata.
        # A multi-byte load must account for every byte, even after a NUL.
        if width in (0, 1) and sec["sh_flags"] & 32 and (sec["sh_entsize"] == 1 or self.linked and sec["sh_entsize"] == 0 and sec.name == ".rodata"):
            end = raw.find(b"\0", off)
            if end >= off:
                return ("string", raw[off : end + 1].hex())
        if 0 < width <= len(raw) - off:
            return ("constant", raw[off : off + width].hex())
        return None

    def original_target(self, row, name=None):
        va = row.target
        if name == "__dso_handle" and self.dso_handle is not None and va == self.dso_handle:
            return ("crt", name, 0)
        boundary = self.boundaries.get(name)
        if boundary and boundary[0] == va:
            return boundary[1]
        if va in self.plt:
            return self.plt[va]
        rel = self.relocations[None].get(va)
        if boundary and rel and rel.kind == 8 and not rel.name and rel.addend == boundary[0]:
            index, offset = self.locate(va)
            if (index is not None and self.sections[index].name == ".got"
                    and offset % 8 == 0 and offset + 8 <= self.sections[index]["sh_size"]):
                return ("got-boundary", *boundary[1][1:])
        if rel and rel.kind in (6, 7) and rel.name:
            return ("got", rel.name, 0)
        if rel and rel.kind == 18 and rel.name:
            return ("tls-offset", rel.name, rel.addend)
        fn = self.function(None, va)
        if fn:
            return fn
        section, off = self.locate(va)
        return self.constant(section, off, MemorySizeExt.size(row.insn.memory_size))

    def resolve(self, rel, addend):
        if rel.section != "SHN_UNDEF":
            return self, rel.section, rel.value + addend
        definition = self.project_symbols.get(rel.name)
        if not definition:
            return None, None, None
        owner, section, value = definition
        return owner, section, value + addend

    def object_target(self, rel, bias, row, expected):
        addend = rel.addend + bias
        if rel.kind == 22 and rel.name:
            return ("tls-offset", rel.name, addend)
        if rel.kind in GOT:
            if (rel.section == "SHN_UNDEF" and not addend and rel.name in self.boundaries
                    and expected and expected[0] == "got-boundary"):
                return ("got-boundary", *self.boundaries[rel.name][1][1:])
            return ("got", rel.name, addend) if rel.name else None
        if rel.kind not in (PC32, PLT32):
            return None
        if rel.kind == PLT32 and expected and expected[0] == "plt":
            return ("plt", rel.name, addend)
        if (rel.kind == PC32 and rel.section == "SHN_UNDEF" and rel.name == "__dso_handle"
                and self.hidden_handle_import and not addend and rel.name not in self.project_symbols):
            return ("crt", rel.name, 0)
        if rel.section == "SHN_UNDEF" and not addend and rel.name in self.boundaries:
            return self.boundaries[rel.name][1]
        owner, section, pos = self.resolve(rel, addend)
        if owner:
            return owner.function(section, pos) or owner.constant(section, pos, MemorySizeExt.size(row.insn.memory_size))
        return None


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
                    expected = original.original_target(a, rel.name)
                    actual = obj.object_target(rel, b.insn.next_ip - pos, b, expected)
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
    if not result["object_exact"] and run_metrics.enabled():
        def label(key):
            if key and key[0] in ("function", "plt", "got") and key[1]:
                return key[1] + (f"{key[2]:+#x}" if key[2] else "")
            return "<unknown>"

        def old_call(row):
            return label(original.original_target(row)) if row.target is not None else "<unknown>"

        def new_call(row):
            if row.field:
                pos = row.insn.ip + row.field[0]
                if pos in sites:
                    rel = sites[pos]
                    if not rel:
                        return "<unknown>"
                    bias = row.insn.next_ip - pos
                    if rel.name and rel.kind in (PLT32, PC32) and rel.section == "SHN_UNDEF":
                        return label(("function", rel.name, rel.addend + bias))
                    return label(obj.object_target(rel, bias, row, None))
            return label(obj.function(sec, row.target)) if row.target is not None else "<unknown>"

        cleanup = any(image.cleanup_offsets is None or address in image.cleanup_offsets
                      for image, address in ((original, base), (obj, start)))
        alignment = block_diff.compare(left, right, old_call, new_call, cleanup=cleanup)
        if alignment:
            result["alignment"] = alignment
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


@contextmanager
def object_images(original, object_path, units):
    """Share ELF loading and linker symbol resolution, not comparison results."""
    plan = project_units(object_path.parent) if object_path.name == "candidate.o" else []
    objects = [(object_path.parent / u["object"], set(u["addresses"])) for u in plan] or [(object_path, None)]
    with ExitStack() as streams:
        left = Image(ELFFile(streams.enter_context(original.open("rb"))), units)
        images = [(Image(ELFFile(streams.enter_context(path.open("rb")))), addresses) for path, addresses in objects]
        definitions = defaultdict(list)
        for obj, _ in images:
            for name, section, value, binding in obj.definitions:
                definitions[name].append((binding, (obj, section, value)))
        resolved = {}
        for name, entries in definitions.items():
            choices = [value for bind, value in entries if bind == "STB_GLOBAL"] or [value for _, value in entries]
            if len(choices) == 1:
                resolved[name] = choices[0]
        contributors = defaultdict(list)
        for obj, _ in images:
            for index, section in enumerate(obj.sections):
                if section.name.isidentifier() and section["sh_flags"] & 6 == 2:
                    contributors[section.name].append(obj.section_bytes.get(index))
        boundaries = {}
        for name, values in contributors.items():
            if len(values) == 1 and values[0] is not None:
                for symbol in ("__start_" + name, "__stop_" + name):
                    if symbol not in definitions:
                        boundaries[symbol] = (None, ("section-boundary", symbol, values[0]))
        for obj, addresses in images:
            obj.project_symbols = resolved
            obj.boundaries = boundaries
        yield left, images


def inspect_objects(original, object_path, units, *, selected=None, linked=None, linked_units=()):
    rows, symbols = {}, {}
    counts = Counter(u["name"] for u in units)
    with object_images(original, object_path, units) as (left, images):
        for obj, addresses in images:
            group = [u for u in units if addresses is None or u["address"] in addresses]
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
