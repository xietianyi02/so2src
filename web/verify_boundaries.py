"""Replay a bounded source delivery against an external original in a fresh offline build."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

import elf_verify
from function_diff import decode
from independent_verify import data_ranges
from obj_verify import object_images
import rebuild


def key(unit):
    return unit.get("key", unit["name"])


def _field(ins):
    if any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in ins.operands):
        # Capstone 5.0.7 reports disp_size=2 for 66 C7 05 disp32 imm16.
        # RIP-relative ModRM 00/101 has disp32. Check both field boundaries.
        end = ins.imm_offset or ins.size
        if ins.modrm & 0xC7 == 5 and ins.disp_offset == ins.modrm_offset + 1:
            return ins.disp_offset, end - ins.disp_offset
    if ins.operands and ins.operands[0].type == X86_OP_IMM:
        return ins.imm_offset, ins.imm_size
    return None


def _identity(identity, counts):
    if not identity:
        return False
    if identity[0] == "pointer":
        return _identity(identity[1], counts)
    return identity[0] != "function" or counts[identity[1]] == 1


def _check(md, original, obj, unit, span, counts):
    """Capstone independently delimits every byte allowed to differ.

    No scores, masks, symbols or equal flags from a prior report are trusted.
    Reuse the ELF reference resolver for GOT, PLT, literals and inter-TU references.
    """
    section, start, size = span
    base = unit["address"]
    source, off = original.locate(base)
    if size != unit["size"] or not size or source is None or not obj.sections[section]["sh_flags"] & 4:
        return None
    old = original.data(source)[off : off + size]
    new = obj.data(section)[start : start + size]
    if len(old) != size or len(new) != size:
        return None
    left, right = decode(old, base), decode(new, start)
    if not left or not right or left.keys() != right.keys():
        return None
    sites = obj.relocations[section]
    pending = {p for p in sites if start <= p < start + size}
    proof = []
    cursor = 0
    for a, b in zip(md.disasm(old, base), md.disasm(new, start)):
        x, y = left.get(cursor), right.get(cursor)
        if (
            not x
            or not y
            or a.address != base + cursor
            or b.address != start + cursor
            or a.size != b.size
            or a.size != len(x.raw)
            or b.size != len(y.raw)
        ):
            return None
        hits = [p for p in range(b.address, b.address + b.size) if p in pending]
        if hits:
            pos = hits[0]
            rel = sites[pos]
            diff = pos - b.address
            field = (diff, 4)
            if (
                len(hits) != 1
                or not rel
                or not a.id
                or a.id != b.id
                or _field(a) != field
                or _field(b) != field
                or x.field != field
                or y.field != field
                or a.bytes[:diff] != b.bytes[:diff]
                or a.bytes[diff + 4 :] != b.bytes[diff + 4 :]
            ):
                return None
            target = original.original_target(x, rel.name)
            actual = obj.object_target(rel, b.size - diff, y, target)
            if not _identity(target, counts) or target != actual:
                return None
            proof.append([pos - start, rel.kind, rel.name, rel.addend, target])
            pending.remove(pos)
        elif a.bytes != b.bytes:
            return None
        elif y.target is not None:
            if start <= y.target < start + size:
                if y.target - start != x.target - base:
                    return None
            else:
                target = original.original_target(x)
                if not _identity(target, counts) or target != obj.function(section, y.target):
                    return None
        cursor += b.size
    if cursor != size or pending:
        return None
    return dict(
        bytes=size,
        instructions=len(left),
        relocations=len(proof),
        bodySha256=sha256(new).hexdigest(),
        referencesSha256=sha256(json.dumps(proof).encode()).hexdigest(),
    )


def _trap(obj, span):
    section, start, size = span
    code = obj.data(section)[start : start + size]
    # An unclaimed function may be a trap with CET and/or a frame pointer.
    # Reject calls, jumps, relocations and extra out-of-line helpers.
    code = code.removeprefix(bytes.fromhex("f3 0f 1e fa"))
    code = code.removeprefix(bytes.fromhex("55 48 89 e5"))
    return code == b"\x0f\x0b" and not any(start <= p < start + size for p in obj.relocations[section])


def audit(original, folder, units, selected, *, partial=False):
    plan = rebuild.project_units(folder)
    paths = [tu["object"] for tu in plan] or ["candidate.o"]
    if len(set(paths)) != len(paths) or any(
        not re.fullmatch(r"(?:candidate|unit_[0-9]+)\.o", name)
        or (folder / name).resolve() != folder.resolve() / name
        for name in paths
    ):
        raise ValueError("复验对象路径无效")
    addresses = [addr for tu in plan for addr in tu["addresses"]]
    if len(set(addresses)) != len(addresses):
        raise ValueError("翻译单元地址重复")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    counts = Counter(u["name"] for u in units)
    data = data_ranges(original)
    result = {}
    with object_images(original, folder / "candidate.o", units) as (left, images):
        for name, (obj, owners) in zip(paths, images, strict=True):
            group = [u for u in units if owners is None or u["address"] in owners]
            names = Counter(u["name"] for u in group)
            if partial:
                allowed = {u["name"] for u in group if key(u) in selected}
                for symbol, spans in obj.functions.items():
                    if symbol not in allowed and not all(_trap(obj, span) for span in spans):
                        raise ValueError("未隔离的对象定义 " + symbol)
            for u in group:
                k, addr = key(u), u["address"]
                if k not in selected or names[u["name"]] != 1:
                    continue
                spans = obj.functions[u["name"]]
                if len(spans) != 1 or any(lo < addr + u["size"] and addr < hi for lo, hi in data):
                    continue
                evidence = _check(md, left, obj, u, spans[0], counts)
                if evidence:
                    result[k] = dict(evidence, object=name)
    return result


def replay(source, folder, env):
    # Run the repository's builder in an isolated interpreter. Never execute a
    # Python verifier from the export or take object files from its directory.
    proc = subprocess.run(
        [sys.executable, "-I", Path(rebuild.__file__), "--source", source, "--out", folder],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=240,
        env=env,
    )
    if proc.returncode:
        raise ValueError("禁网复建失败 " + proc.stderr[-1200:])
    receipt = json.loads(proc.stdout)
    if receipt.get("network") is not False:
        raise ValueError("缺少禁网复建凭据")
    return receipt


def verify(original, source, env):
    ledger = json.loads((source / "boundaries.json").read_text())
    if ledger["schema"] != 1 or rebuild.digest(original) != ledger["originalSha256"]:
        raise ValueError("原库摘要或定界格式不匹配")
    if rebuild.digest(source / "build-manifest.json") != ledger["manifestSha256"]:
        raise ValueError("交付清单摘要不匹配")
    units = elf_verify.inspect(original)["units"]
    declared = ledger["functions"]
    whole = ledger["wholeLibrary"]
    states = {"EXACT_OBJECT", "EXACT_LIBRARY" if whole else "UNRECOVERED"}
    if (
        ledger["total"] != len(units)
        or [(r["key"], r["name"], r["address"], r["size"]) for r in declared]
        != [(key(u), u["name"], hex(u["address"]), u["size"]) for u in units]
        or any(r["status"] not in states for r in declared)
    ):
        raise ValueError("函数范围或状态与原库不符")
    claims = {r["key"]: r["proof"] for r in declared if r["status"] == "EXACT_OBJECT"}
    if not claims or len(claims) != ledger["exact"]:
        raise ValueError("没有可复验的对象声明或声明数量不符")
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        receipt = replay(source, folder, env)
        if whole:
            from independent_verify import verify as verify_library

            if not verify_library(original, folder / "candidate.so", folder / "library.jsonl")["exact"]:
                raise ValueError("整库声明与独立复验不符")
            rebuilt = folder / "candidate.so"
            if elf_verify.dynamic_contract(original) != elf_verify.dynamic_contract(rebuilt):
                raise ValueError("交付物动态接口与原库不符")
            if not elf_verify.load_data_checks(original, rebuilt)["compatible"]:
                raise ValueError("交付物装载数据或重定位与原库不符")
        proofs = audit(original, folder, units, claims, partial=not whole)
        if proofs != claims:
            raise ValueError(
                "对象字节或重定位复验失败 " + ", ".join(k for k in claims if proofs.get(k) != claims[k])
            )
    return dict(exactObjects=len(proofs), total=len(units), **receipt)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("source", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.original, args.source, os.environ)))
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
