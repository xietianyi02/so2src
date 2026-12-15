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
        startup = [u for u in units if u["name"].startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init"))]
        for u in streaming.tracked(startup, progress, "分析初始化函数"):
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
                    # RIP-relative destination evidence.
                    if row["write"] is None and ins.memory_index == Register.NONE:
                        base = regs.get(ins.memory_base)
                        loaded = base.get("load") if isinstance(base, dict) else None
                        if isinstance(loaded, dict) and loaded.get("got"):
                            row["writeTarget"] = dict(got=loaded["got"], displacement=ins.memory_displacement)
                        elif isinstance(base, dict) and base.get("symbol"):
                            row["writeTarget"] = dict(symbol=base["symbol"], size=base.get("size"),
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
        inputs = (dict(address=u["address"], size=u["size"], skip=hex(u["address"]) in functions)
                  for u in units)
        for rows in address_batches(path, index, inputs, len(units), _references, None, progress, "索引静态引用"):
            references.update(rows)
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

    functions, associations = {}, {}
    for addr in addresses:
        fn = ledger["initializers"].get(addr)
        if fn:
            facts = {k: fn[k] for k in ("callTypes", "objectStores", "objectArguments", "constructorStorage") if k in fn}
            if facts:
                associations[addr] = facts
            functions[addr] = [
                [e["pc"], "call", entry(e["call"]), *[entry(v) for v in e["args"]]]
                if "call" in e
                else [e["pc"], "write", entry(e["write"] or e.get("writeTarget")), entry(e["value"]), e.get("width")]
                for e in fn["events"]
            ]
    return dict(
        operands=pool,
        functions=functions,
        associations=associations,
        relativeTables=[
            [t["start"], entry(t["destination"]), [entry(v) for v in t["entries"]]]
            for t in ledger["relativeTables"]
        ],
    )


def _references(index, batch, context):
    references = {}
    for u in batch:
        start = u["address"]
        if u["skip"]:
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
    return references


def _init_address_worker(path, run, context):
    global _address_stream, _address_run, _address_context, _addresses
    _address_stream = Path(path).open("rb")
    _addresses = Addresses(ELFFile(_address_stream))
    _address_run, _address_context = run, context


def _address_batch(batch):
    return _address_run(_addresses, batch, _address_context)


def address_batches(path, index, inputs, total, run, context, progress, label):
    from forensics.capacity import Capacity, MIB
    from forensics.functions import groups
    cost = Path(path).stat().st_size + 768 * MIB
    workers = min((total + 255) // 256, Capacity().slots(cost=cost))
    tasks = groups(inputs, 256, 256 << 10)
    if workers < 2 or progress is streaming.quiet:
        done = 0
        for batch in tasks:
            yield run(index, batch, context)
            done += len(batch)
            progress(label, done, total, "函数")
        return
    for _, rows in streaming.cpu_tasks(tasks, _address_batch, progress, label, total, "函数",
                                       workers=workers, cost=cost, initializer=_init_address_worker,
                                       initargs=(path, run, context)):
        yield rows
