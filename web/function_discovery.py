"""Bound missing .text functions by following reachable x86-64 control flow."""

from bisect import bisect_right
from collections import deque

from functools import lru_cache
from pathlib import Path
import re
import shutil
import subprocess

from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, FlowControl, Mnemonic


@lru_cache(maxsize=4)
def crt_pattern(cc):
    """A stripped input can still contain the toolchain's entire crtbeginS text."""
    if not cc:
        return None
    result = subprocess.run([cc, "-print-file-name=crtbeginS.o"], capture_output=True, text=True)
    path = Path(result.stdout.strip())
    if result.returncode or not path.is_file():
        return None
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        rels = elf.get_section_by_name(".rela.text")
        tab = elf.get_section_by_name(".symtab")
        if elf["e_machine"] != "EM_X86_64" or not text or not rels or not tab:
            return None
        raw = text.data()
        cursor, pattern = 0, []
        for rel in sorted(rels.iter_relocations(), key=lambda r: r["r_offset"]):
            if rel["r_info_type"] not in (2, 4, 9, 41, 42):
                return None
            pos = rel["r_offset"]
            pattern.extend([re.escape(raw[cursor:pos]), b".{4}"])
            cursor = pos+4
        pattern.append(re.escape(raw[cursor:]))
        if not any(s.name == "__do_global_dtors_aux" for s in tab.iter_symbols()):
            return None
        return re.compile(b"".join(pattern), re.DOTALL)


def discover(elf, text, functions, unsized, crt=(), *, progress=None):
    base = text["sh_addr"]
    data = text.data()
    end = base + len(data)
    if not crt and elf.get_section_by_name(".init") and not elf.get_section_by_name(".symtab"):
        pattern = crt_pattern(shutil.which("x86_64-linux-gnu-gcc") or shutil.which("gcc"))
        match = pattern.search(data) if pattern else None
        if match:
            crt = [(base + match.start(), base + match.end())]
    entries = set(functions) | {a for a in unsized if base <= a < end}
    seeds = set()
    reloc = elf.get_section_by_name(".rela.dyn")
    relative = {r["r_offset"]: r["r_addend"] for r in reloc.iter_relocations()
                if r["r_info_type"] == 8} if reloc else {}
    for name in (".init_array", ".fini_array"):
        section = elf.get_section_by_name(name)
        if section:
            raw = section.data()
            for i in range(0, len(raw)-7, 8):
                addr = relative.get(section["sh_addr"]+i, int.from_bytes(raw[i:i+8], "little"))
                if base <= addr < end:
                    seeds.add(addr)
    known = sorted(functions)
    def inside_known(addr):
        pos = bisect_right(known, addr)
        return pos and addr < known[pos-1] + functions[known[pos-1]]["size"]

    # A relative pointer from a data section into otherwise unclaimed .text
    # can also reveal an address-taken callback with no direct call site.
    reloc = elf.get_section_by_name(".rela.dyn")
    if reloc:
        slots = [(s["sh_addr"], s["sh_addr"] + s["sh_size"]) for s in elf.iter_sections()
                 if s["sh_flags"] & 6 == 2 and s["sh_type"] == "SHT_PROGBITS"]
        for row in reloc.iter_relocations():
            target = row["r_addend"]
            if (row["r_info_type"] == 8 and base <= target < end and not inside_known(target)
                    and any(lo <= row["r_offset"] < hi for lo, hi in slots)):
                seeds.add(target)
    def runtime(addr):
        return any(lo <= addr < hi for lo, hi in crt)

    entries.update(addr for addr in seeds if not inside_known(addr) and not runtime(addr))
    pending = deque(sorted(entries))
    checked = set()
    while pending:
        start = pending.popleft()
        if start in checked:
            continue
        if progress and len(checked) % 128 == 0:
            progress("定位控制流入口", len(checked), len(entries), "个入口")
        checked.add(start)
        known_size = functions.get(start, {}).get("size")
        limit = start + known_size if known_size else end
        queue = [start]
        visited = {}
        closed = True
        while queue:
            ip = queue.pop()
            while start <= ip < limit and ip not in visited:
                if ip != start and ip in entries:
                    break
                ins = Decoder(64, data[ip-base:ip-base+15], ip=ip).decode()
                if ins.is_invalid or ins.next_ip > limit:
                    closed = False
                    break
                visited[ip] = ins.next_ip
                flow = ins.flow_control
                target = ins.near_branch_target
                tail_call = known_size and flow == FlowControl.UNCONDITIONAL_BRANCH and not start <= target < limit
                if (flow == FlowControl.CALL or tail_call) and base <= target < end and not inside_known(target) and target not in entries and not runtime(target):
                    entries.add(target)
                    pending.append(target)
                if flow in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH):
                    if start <= target < limit and target not in entries:
                        queue.append(target)
                    if flow == FlowControl.UNCONDITIONAL_BRANCH:
                        break
                if flow in (FlowControl.RETURN, FlowControl.EXCEPTION, FlowControl.INDIRECT_BRANCH, FlowControl.INTERRUPT):
                    break
                ip = ins.next_ip
                if ip == limit and not known_size:
                    closed = False
        if not known_size and visited and closed:
            stop = max(visited.values())
            cursor = start
            for lo, hi in sorted(visited.items()):
                gap = data[cursor-base:lo-base]
                if cursor > lo or any(ins.mnemonic != Mnemonic.NOP for ins in Decoder(64, gap)):
                    break
                cursor = hi
            else:
                name, hidden = unsized.get(start, (f"sub_{start:x}", True))
                functions[start] = dict(name=name, address=start, size=stop-start, hidden=hidden, origin="control-flow")
    if progress:
        progress("定位控制流入口", len(checked), len(entries), "个入口")
