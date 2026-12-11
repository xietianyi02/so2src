"""Bound missing .text functions by following reachable x86-64 control flow."""

from bisect import bisect_right
from collections import deque

from iced_x86 import Decoder, FlowControl


def discover(elf, text, functions, unsized):
    base = text["sh_addr"]
    data = text.data()
    end = base + len(data)
    entries = set(functions) | {a for a in unsized if base <= a < end}
    seeds = set()
    # CRT-owned callbacks often have zero size and are supplied by the linker.
    # Explicit .text call targets are still explored in CRT-linked libraries.
    if elf.get_section_by_name(".init") is None:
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
    if reloc and not elf.get_section_by_name(".init"):
        slots = [(s["sh_addr"], s["sh_addr"] + s["sh_size"]) for s in elf.iter_sections()
                 if s.name in (".data", ".data.rel.ro")]
        for row in reloc.iter_relocations():
            target = row["r_addend"]
            if (row["r_info_type"] == 8 and base <= target < end and not inside_known(target)
                    and any(lo <= row["r_offset"] < hi for lo, hi in slots)):
                seeds.add(target)
    entries.update(addr for addr in seeds if not inside_known(addr))
    pending = deque(sorted(entries))
    checked = set()
    while pending:
        start = pending.popleft()
        if start in checked:
            continue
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
                if (flow == FlowControl.CALL or tail_call) and base <= target < end and not inside_known(target) and target not in entries:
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
            # Discontinuous extents can include another function, a jump table or
            # padding. Leave those for stronger boundary evidence.
            if sum(stop_ - lo for lo, stop_ in visited.items()) == stop - start:
                name, hidden = unsized.get(start, (f"sub_{start:x}", True))
                functions[start] = dict(name=name, address=start, size=stop-start, hidden=hidden, origin="control-flow")
