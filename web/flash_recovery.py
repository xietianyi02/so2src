"""Typed C++ recovery recipe for the fingerprinted FlashModulesAddressAgent translation unit."""

from pathlib import Path
import json
import re
import shutil

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile

FINGERPRINT = "e4c00d51e6aeb6da7fd3a479df237dd322c21ff8b393d264ec74c3328dc0e94f"
TEMPLATE = Path(__file__).parent / "recovery/flash"
FILES = (
    "types.hpp",
    "flash_modules_address_agent.cpp",
    "versions.inc",
    "names.inc",
    "profile.sh",
    "plt.py",
    "build.sh",
    "data-order.txt",
    "literals.hpp",
)


def recover(path, out):
    """Translate constructor-call evidence and relocated string data into typed initializers."""
    for name in ("types.hpp", "flash_modules_address_agent.cpp", "build.sh", "plt.py"):
        shutil.copyfile(TEMPLATE / name, out / name)
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = {
            s["st_value"]: s.name
            for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s.name and isinstance(s["st_shndx"], int)
        }
        text = elf.get_section_by_name(".text")
        dis = Cs(CS_ARCH_X86, CS_MODE_64)
        dis.detail = True
        instructions = list(dis.disasm(text.data(), text["sh_addr"]))
        regs = {}
        arguments = ("edi", "esi", "edx", "ecx")
        versions = []
        for i, ins in enumerate(instructions):
            if not 0x3810 <= ins.address <= 0x6415:
                continue
            operands = ins.operands
            if ins.mnemonic in ("xor", "mov") and operands[0].type != X86_OP_MEM:
                reg = ins.reg_name(operands[0].reg)
                if reg in arguments:
                    if ins.mnemonic == "xor" and operands[0].reg == operands[1].reg:
                        regs[reg] = 0
                    elif ins.mnemonic == "mov" and operands[1].type == X86_OP_IMM:
                        regs[reg] = operands[1].imm
                    else:
                        regs.pop(reg, None)
            if ins.mnemonic != "call":
                continue
            if ins.op_str == "r13":
                args = [regs[k] for k in arguments]
                nxt = instructions[i + 1]
                dest = None
                if (
                    nxt.mnemonic == "mov"
                    and nxt.operands[0].type == X86_OP_MEM
                    and nxt.operands[0].mem.base == X86_REG_RIP
                ):
                    symbol = symbols[nxt.address + nxt.size + nxt.operands[0].mem.disp]
                    match = re.fullmatch(r"_ZL\d+(\w+)|_ZN1PL\d+(\w+)E", symbol)
                    if not match:
                        raise ValueError("未知的版本变量 " + symbol)
                    dest = next(v for v in match.groups() if v)
                versions.append((args, dest))
            regs.clear()
        if len(versions) != 335:
            raise ValueError(f"版本初始化数量异常 {len(versions)}")
        lines = [
            "namespace P {",
            'static const GUID INVALID_GUID("00000000-ffff-0000-ffff-00000000ffff");',
            'static const GUID ZERO_GUID("00000000-0000-0000-0000-000000000000");',
            'static const GUID LEADER_ENV_GUID("12345678-9abc-def1-aaaa-bbbbccccdddd");',
            'static const GUID UNKNOWN_DEFAULT_TENANT_GUID("00000000-eeee-0000-eeee-00000000eeee");',
            "}",
        ]
        for i, (args, dest) in enumerate(versions):
            expr = "P::make_version(" + ", ".join(map(str, args)) + ")"
            if dest:
                decl = f"static const P::Version {dest} __attribute__((used)) = {expr};"
                lines.append(
                    "namespace P { " + decl + " }"
                    if dest == "INVALID_VERSION"
                    else decl
                )
            else:
                if i != 0:
                    raise ValueError("未识别的无存储初始化调用")
                lines.append(
                    f"namespace std {{ static ios_base::Init __ioinit = ({expr}, ios_base::Init()); }}"
                )
        (out / "versions.inc").write_text("\n".join(lines) + "\n")
        reloc = {
            r["r_offset"]: r["r_addend"]
            for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info_type"] == 8
        }
        ro = elf.get_section_by_name(".rodata")
        names = []
        for i in range(98):
            pos = reloc[0x7710 + 8 * i] - ro["sh_addr"]
            if not 0 <= pos < ro["sh_size"]:
                raise ValueError("字符串表不在只读数据区")
            names.append(ro.data()[pos:].split(b"\0", 1)[0].decode())
        (out / "names.inc").write_text(
            "\n".join(json.dumps(n) + "," for n in names) + "\n"
        )
    return {"versionCalls": len(versions), "names": len(names)}


def profile(out, options="-O2", linker=""):
    (out / "profile.sh").write_text(
        f"CXX_OPTIONS='{options}'\nLINK_OPTIONS='{linker}'\n"
    )


def write_pool(original, out):
    with original.open("rb") as f:
        section = ELFFile(f).get_section_by_name(".rodata")
        if not section["sh_flags"] & 0x20:
            raise ValueError("只接受 ELF SHF_STRINGS 常量池")
        words = [x.decode("ascii") for x in section.data().split(b"\0") if x]
    # The ABI emits the RTTI name itself.
    words.remove("24FlashModulesAddressAgent")

    def label(word):
        slug = re.sub(r"[^A-Za-z0-9]+", "_", word).strip("_")[:42]
        return slug or "separator"

    labels = {w: f"s{i}_{label(w)}" for i, w in enumerate(words)}
    fields = ["    char " + labels[w] + "[" + str(len(w) + 1) + "];" for w in words]
    values = ["    " + json.dumps(w) + "," for w in words]
    (out / "literals.hpp").write_text(
        "#pragma once\nstruct StringConstants {\n"
        + "\n".join(fields)
        + "\n};\nstatic const StringConstants literals __attribute__((used)) = {\n"
        + "\n".join(values)
        + "\n};\n"
    )
    for name in ("versions.inc", "names.inc", "flash_modules_address_agent.cpp"):
        p = out / name
        s = p.read_text()

        def replace(m):
            value = json.loads(m[0])
            return "literals." + labels[value] if value in labels else m[0]

        s = re.sub(r'"[^"\n]*"', replace, s)
        if name.endswith("cpp"):
            s = s.replace(
                '#include "types.hpp"', '#include "types.hpp"\n#include "literals.hpp"'
            ).replace(
                "__func__", "literals." + labels["register_traceinfos_compilation_unit"]
            )
        p.write_text(s)


LIMIT = 4


def dwarf_layouts(original):
    required = {
        "FlashModulesAddressAgent",
        "FlashModulesAddressServer",
        "Event",
        "GUID",
        "ModuleAddress",
        "RootReader",
        "FixedData",
        "TraceInfoInSection",
        "TraceInfo",
        "LAddress",
    }
    with original.open("rb") as f:
        dwarf = ELFFile(f).get_dwarf_info()
        rows = []

        def value(d, key):
            attr = d.attributes.get("DW_AT_" + key)
            if not attr:
                return None
            return (
                attr.value.decode(errors="replace")
                if isinstance(attr.value, bytes)
                else attr.value
            )

        def typename(d, depth=0):
            if depth > 10 or "DW_AT_type" not in d.attributes:
                return "void"
            t = d.get_DIE_from_attribute("DW_AT_type")
            if value(t, "name"):
                return value(t, "name")
            return typename(t, depth + 1) + {
                "DW_TAG_pointer_type": "*",
                "DW_TAG_const_type": " const",
                "DW_TAG_array_type": "[]",
            }.get(t.tag, "")

        for cu in dwarf.iter_CUs():
            for d in cu.iter_DIEs():
                name = value(d, "name")
                if name not in required or d.tag not in (
                    "DW_TAG_class_type",
                    "DW_TAG_structure_type",
                    "DW_TAG_union_type",
                ):
                    continue
                fields = []
                methods = []
                for c in d.iter_children():
                    if (
                        c.tag in ("DW_TAG_member", "DW_TAG_inheritance")
                        and value(c, "data_member_location") is not None
                    ):
                        fields.append(
                            dict(
                                name=value(c, "name") or "(基类或匿名成员)",
                                type=typename(c),
                                offset=value(c, "data_member_location"),
                            )
                        )
                    elif c.tag == "DW_TAG_subprogram":
                        args = [
                            typename(a)
                            for a in c.iter_children()
                            if a.tag == "DW_TAG_formal_parameter"
                            and not value(a, "artificial")
                        ]
                        methods.append(
                            f"{typename(c)} {value(c,'name')}({', '.join(args)})"
                        )
                rows.append(
                    dict(
                        name=name,
                        die=hex(d.offset),
                        size=value(d, "byte_size"),
                        members=fields,
                        methods=methods,
                    )
                )
        return rows


def configure(out, original, previous):
    """Apply a refinement only when the previous candidate exhibited its diagnostic."""
    plan = dict(order=False, select=False, literals=False)
    if previous and (previous / "source-plan.json").exists():
        plan.update(json.loads((previous / "source-plan.json").read_text()))
    note = ["根据类型、符号及静态构造调用生成完整编译单元。"] if not previous else []
    if previous and (previous / "instructions.jsonl").is_file():
        with (previous / "instructions.jsonl").open() as f:
            pending = [r for line in f if not (r := json.loads(line))["equal"]]
        if any(
            r["instruction"].startswith("cmove ")
            and r["candidateInstruction"].startswith("cmovne ")
            for r in pending
        ):
            plan["select"] = True
            note.append("发现反向条件移动，分别命名普通和分片偏移值后按布尔条件选择。")
        if any(
            r["instruction"].startswith("lea ")
            and r["candidateInstruction"].startswith("lea ")
            for r in pending
        ):
            if not plan["order"]:
                plan["order"] = True
                note.append("调整数据节符号顺序，使虚表、RTTI 和名称表按原库地址排列。")
            else:
                plan["literals"] = True
                note.append(
                    "数据节顺序已校正，剩余 RIP 位移仍不同。按 ELF 字符串节顺序声明 C++ 字符串常量。"
                )
    if plan["select"]:
        p = out / "flash_modules_address_agent.cpp"
        old = """        if (address.use_sharded_offset()) return {(address.value & 0x1ffffffUL) | (offset << 25)};
        return {(address.value & 0x1ffUL) | (offset << 9)};"""
        new = """        const bool sharded = address.use_sharded_offset();
        const u64 plain = (address.value & 0x1ffUL) | (offset << 9);
        const u64 shard = (address.value & 0x1ffffffUL) | (offset << 25);
        return {sharded ? shard : plain};"""
        s = p.read_text()
        if old not in s:
            raise ValueError("偏移构造函数与规则不符")
        p.write_text(s.replace(old, new))
    link = "--icf=all"
    if plan["order"]:
        order = [
            "__dso_handle",
            "_ZTV24FlashModulesAddressAgent",
            "_ZTI24FlashModulesAddressAgent",
            "_ZN6LayoutL5namesE",
        ]
        if plan["literals"]:
            write_pool(original, out)
            order.extend(("_ZL8literals", "_ZTS24FlashModulesAddressAgent"))
        (out / "data-order.txt").write_text("\n".join(order) + "\n")
        link += " --symbol-ordering-file=data-order.txt"
    profile(out, "-O2 -mconstructor-aliases -ffunction-sections -fdata-sections", link)
    (out / "source-plan.json").write_text(json.dumps(plan))
    return " ".join(note) or "复核上一轮构建诊断。"
