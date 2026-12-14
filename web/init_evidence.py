"""Index relocation tables and the side effects of ELF static initializer functions."""

from bisect import bisect_right
from collections import defaultdict
from pathlib import Path

from elftools.elf.elffile import ELFFile
from iced_x86 import (
    Decoder,
    FlowControl,
    InstructionInfoFactory,
    MemorySizeExt,
    Mnemonic,
    OpAccess,
    OpKind,
    Register,
    RegisterExt,
)
from obj_verify import Image
from forensics import streaming

ARGS = [Register.RDI, Register.RSI, Register.RDX, Register.RCX, Register.R8, Register.R9]
VOLATILE = set(ARGS + [Register.RAX, Register.R10, Register.R11])
IMMEDIATES = {
    OpKind.IMMEDIATE8,
    OpKind.IMMEDIATE16,
    OpKind.IMMEDIATE32,
    OpKind.IMMEDIATE64,
    OpKind.IMMEDIATE8TO16,
    OpKind.IMMEDIATE8TO32,
    OpKind.IMMEDIATE8TO64,
    OpKind.IMMEDIATE32TO64,
}


class Addresses:
    def __init__(self, elf):
        self.image = Image(elf)
        self.symbols = defaultdict(list)
        self.sizes = {}
        for tabname in (".symtab", ".dynsym"):
            table = elf.get_section_by_name(tabname)
            for sym in table.iter_symbols() if table else ():
                if (
                    sym.name
                    and isinstance(sym["st_shndx"], int)
                    and sym["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT")
                ):
                    a = sym["st_value"]
                    if sym.name not in self.symbols[a]:
                        self.symbols[a].append(sym.name)
                    self.sizes[a] = max(self.sizes.get(a, 0), sym["st_size"])
        self.starts = sorted(self.symbols)

    def describe(self, va):
        if va in self.image.plt:
            return {"plt": self.image.plt[va][1]}
        rel = self.image.relocations[None].get(va)
        if rel and rel.kind in (6, 7):
            return {"got": rel.name}
        idx, off = self.image.locate(va)
        if idx is None:
            return {"address": va}
        sec = self.image.sections[idx]
        result = dict(section=sec.name, offset=off)
        p = bisect_right(self.starts, va)
        if p:
            start = self.starts[p - 1]
            if start == va or va < start + self.sizes[start]:
                result.update(symbol=self.symbols[start][0], displacement=va - start, size=self.sizes[start])
        if sec.name.startswith(".rodata"):
            raw = self.image.data(idx)
            end = raw.find(b"\0", off)
            if end > off and all(32 <= c < 127 or c in (9, 10, 13) for c in raw[off:end]):
                result["string"] = raw[off:end].decode("ascii")
        return result


def collect(path, units, *, progress=streaming.quiet):
    from forensics import reaching

    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        index = Addresses(elf)
        table_groups, current = [], []
        previous = None
        for va, rel in sorted(index.image.relocations[None].items()):
            if not rel or rel.kind != 8:
                continue
            sec, _ = index.image.locate(va)
            if sec is None or index.image.sections[sec]["sh_flags"] & 6 != 2:
                continue
            if previous != (sec, va - 8):
                current = []
                table_groups.append(dict(start=va, destination=index.describe(va), entries=current))
            current.append(index.describe(rel.addend))
            previous = sec, va
        functions = {}
        factory = InstructionInfoFactory()
        for u in units:
            if not u["name"].startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init")):
                continue
            start = u["address"]
            sec, off = index.image.locate(start)
            regs, rows = {}, []
            code = index.image.data(sec)[off : off + u["size"]]
            for ins in Decoder(64, code, ip=start):
                row = dict(pc=ins.ip, instruction=str(ins))
                info = factory.info(ins)

                def operand(i):
                    kind = ins.op_kind(i)
                    if kind == OpKind.REGISTER:
                        return regs.get(RegisterExt.full_register(ins.op_register(i)))
                    if kind in IMMEDIATES:
                        return ins.immediate(i)
                    if kind == OpKind.MEMORY and ins.is_ip_rel_memory_operand:
                        return index.describe(ins.ip_rel_memory_address)
                    return None

                value = operand(1) if ins.op_count >= 2 else None
                tail = (
                    ins.flow_control == FlowControl.UNCONDITIONAL_BRANCH
                    and not start <= ins.near_branch_target < start + u["size"]
                )
                if tail or ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
                    row["call"] = (
                        index.describe(ins.near_branch_target)
                        if tail or ins.flow_control == FlowControl.CALL
                        else operand(0)
                    )
                    row["args"] = [regs.get(reg) for reg in ARGS]
                    for reg in VOLATILE:
                        regs.pop(reg, None)
                if (
                    ins.op_count
                    and ins.op0_kind == OpKind.MEMORY
                    and info.op_access(0)
                    in (OpAccess.WRITE, OpAccess.READ_WRITE, OpAccess.COND_WRITE, OpAccess.READ_COND_WRITE)
                ):
                    row.update(write=operand(0), value=value, width=MemorySizeExt.size(ins.memory_size))
                    # A PIC store often uses a register just loaded through
                    # the GOT. Keep that provenance separate from direct
                    # RIP-relative destination evidence used by factory runs.
                    if row["write"] is None and ins.memory_index == Register.NONE:
                        base = regs.get(ins.memory_base)
                        loaded = base.get("load") if isinstance(base, dict) else None
                        if isinstance(loaded, dict) and loaded.get("got"):
                            row["writeTarget"] = dict(got=loaded["got"], displacement=ins.memory_displacement)
                        elif isinstance(base, dict) and base.get("symbol"):
                            row["writeTarget"] = dict(symbol=base["symbol"],
                                displacement=base.get("displacement", 0) + ins.memory_displacement)
                for used in info.used_registers():
                    if used.access in (
                        OpAccess.WRITE,
                        OpAccess.READ_WRITE,
                        OpAccess.COND_WRITE,
                        OpAccess.READ_COND_WRITE,
                    ):
                        regs.pop(RegisterExt.full_register(used.register), None)
                if (
                    ins.op0_kind == OpKind.REGISTER
                    and ins.mnemonic in (Mnemonic.LEA, Mnemonic.MOV)
                    and value is not None
                ):
                    if ins.mnemonic == Mnemonic.MOV and ins.op1_kind == OpKind.MEMORY:
                        value = {"load": value}
                    regs[RegisterExt.full_register(ins.op0_register)] = value
                if (
                    ins.mnemonic == Mnemonic.XOR
                    and ins.op0_kind == ins.op1_kind == OpKind.REGISTER
                    and ins.op0_register == ins.op1_register
                ):
                    regs[RegisterExt.full_register(ins.op0_register)] = 0
                if "call" in row:
                    for reg, label in ((Register.RAX, "rax"), (Register.RDX, "rdx")):
                        regs[reg] = dict(returnedAt=ins.ip, register=label)
                if ins.flow_control in (
                    FlowControl.CONDITIONAL_BRANCH,
                    FlowControl.UNCONDITIONAL_BRANCH,
                    FlowControl.INDIRECT_BRANCH,
                ):
                    regs.clear()
                if "call" in row or "write" in row:
                    rows.append(row)
            # The linear scan deliberately drops facts at branch boundaries.
            # Recover a surviving GOT binding only when all incoming paths
            # carry the same relocation, including callee-saved copies.
            unresolved = [row for row in rows if "call" in row and row["call"] is None]
            if unresolved and len(code) <= 1 << 20:
                instructions = {i.ip: i for i in Decoder(64, code, ip=start)}
                if all(not i.is_invalid and i.flow_control != FlowControl.INDIRECT_BRANCH
                       for i in instructions.values()):
                    bindings = reaching.call_bindings(instructions, start, index.image.relocations[None])
                    for row in unresolved:
                        if bound := bindings.get(row["pc"]):
                            row["call"] = {"load": {"got": bound[0]}}
            functions[hex(start)] = dict(name=u["name"], events=rows)
        references = {}
        for u in streaming.tracked(units, progress, "索引静态引用"):
            start = u["address"]
            if hex(start) in functions:
                continue
            section, offset = index.image.locate(start)
            if section is None:
                continue
            rows = []
            for ins in Decoder(64, index.image.data(section)[offset : offset + u["size"]], ip=start):
                if ins.is_ip_rel_memory_operand:
                    dest = index.describe(ins.ip_rel_memory_address)
                elif ins.flow_control in (FlowControl.CALL, FlowControl.UNCONDITIONAL_BRANCH):
                    if start <= ins.near_branch_target < start + u["size"]:
                        continue
                    dest = index.describe(ins.near_branch_target)
                else:
                    continue
                rows.append([ins.ip, dest])
            if rows:
                references[hex(start)] = rows
        return dict(initializers=functions, relativeTables=table_groups, references=references)


def compact(ledger, addresses):
    """Intern repeated operands; preserve every event and every table slot."""
    import json

    pool, pooled = [], {}

    def entry(value):
        key = json.dumps(value, sort_keys=True)
        if key not in pooled:
            pooled[key] = len(pool)
            pool.append(value)
        return pooled[key]

    functions = {}
    for addr in addresses:
        fn = ledger["initializers"].get(addr)
        if fn:
            functions[addr] = [
                [e["pc"], "call", entry(e["call"]), *[entry(v) for v in e["args"]]]
                if "call" in e
                else [e["pc"], "write", entry(e["write"]), entry(e["value"])]
                for e in fn["events"]
            ]
    return dict(
        operands=pool,
        functions=functions,
        relativeTables=[
            [t["start"], entry(t["destination"]), [entry(v) for v in t["entries"]]]
            for t in ledger["relativeTables"]
        ],
    )


def factory_runs(function):
    """Identify consecutive initializations of namespace-local aggregates from scalar calls.

    Every store in a match must consume an unmodified integer return register of
    that exact call. Only unambiguous Itanium functions with unsigned int arguments
    and two-word local objects are currently eligible.
    """
    import re

    rows = function["events"]
    runs, current = [], []
    i = 0
    while i + 2 < len(rows):
        call, first, second = rows[i : i + 3]
        target = call.get("call") or {}
        target = target.get("load", target)
        name = target.get("got") or target.get("plt") or ""
        signature = re.fullmatch(r"_ZN(?:[0-9]+[A-Za-z_]\w*?)+E(j+)", name)
        dest = first.get("write") or {}
        high = second.get("write") or {}
        local = re.fullmatch(r"_ZL([0-9]+)([A-Za-z_]\w*)", dest.get("symbol", ""))
        argc = len(signature[1]) if signature else 0
        args = call.get("args", [])[:argc]
        if (
            signature
            and 0 < argc <= len(ARGS)
            and len(args) == argc
            and all(type(a) is int for a in args)
            and local
            and int(local[1]) == len(local[2])
            and high.get("symbol") == local[0]
            and dest.get("displacement") == 0
            and high.get("displacement") == 8
            and first.get("value") == {"returnedAt": call["pc"], "register": "rax"}
            and second.get("value") == {"returnedAt": call["pc"], "register": "rdx"}
            and all(s.get("width") == 8 for s in (first, second))
            and dest.get("size") == 16
        ):
            if not current or current[-1]["function"] != name or current[-1]["end"] != i:
                current = []
                runs.append(current)
            current.append(dict(start=i, end=i + 3, symbol=local[2], args=args, function=name))
            i += 3
        else:
            current = []
            i += 1
    return [run for run in runs if len(run) >= 3]


def factory_headers(run):
    """Separate declarations from ordered definitions so earlier calls share the same ABI."""
    import hashlib

    name, argc = run[0]["function"], len(run[0]["args"])
    key = hashlib.sha256(name.encode()).hexdigest()[:16]
    ns = "so2src_factory_" + key
    header = ns + ".hpp"
    api = [
        "#pragma once",
        f"namespace {ns} {{",
        "struct result { unsigned long low, high; };",
        f'extern "C" result {name}(' + ", ".join(["unsigned int"] * argc) + ");",
        "}",
        "",
    ]
    definitions = ["#pragma once", f'#include "{header}"']
    definitions += [
        f"static __attribute__((used)) {ns}::result {r['symbol']} = {ns}::{name}("
        + ", ".join(str(a) + "u" for a in r["args"])
        + ");"
        for r in run
    ]
    return header, "\n".join(api), "\n".join(definitions) + "\n"


def unused_factory_results(original, candidate):
    """Identify extra stores of scalar factory return values in an initializer's common call prefix."""
    import re

    def calls(fn):
        positions = [i for i, e in enumerate(fn["events"]) if "call" in e]
        for i, end in zip(positions, [*positions[1:], len(fn["events"])]):
            event = fn["events"][i]
            ref = event["call"] if isinstance(event["call"], dict) else {}
            ref = ref.get("load", ref)
            if not isinstance(ref, dict):
                ref = {}
            yield ref.get("got") or ref.get("plt"), event, fn["events"][i + 1 : end]

    outputs = {}
    for (left, a, old_stores), (right, b, new_stores) in zip(calls(original), calls(candidate)):
        if not left or left != right:
            break
        signature = re.fullmatch(r"_ZN(?:[0-9]+[A-Za-z_]\w*?)+E(j+)", left)
        if not signature:
            continue
        argc = len(signature[1])
        args = a["args"][:argc]
        if len(args) != argc or args != b["args"][:argc] or any(type(v) is not int for v in args):
            break
        if old_stores or len(new_stores) != 2:
            continue
        low, high = new_stores
        target = low.get("write") or {}
        other = high.get("write") or {}
        if (
            isinstance(target, dict)
            and isinstance(other, dict)
            and target.get("symbol")
            and target.get("size") == 16
            and target.get("displacement") == 0
            and other.get("symbol") == target["symbol"]
            and other.get("displacement") == 8
            and low.get("width") == high.get("width") == 8
            and low.get("value") == {"register": "rax", "returnedAt": b["pc"]}
            and high.get("value") == {"register": "rdx", "returnedAt": b["pc"]}
        ):
            outputs[target["symbol"]] = left
    return outputs
