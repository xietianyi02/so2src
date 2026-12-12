"""ELF observations for choosing trusted installed compiler packages and linker defaults."""

import json
from pathlib import Path
import re


def observe(elf):
    sections = {sec.name for sec in elf.iter_sections()}
    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    notes = elf.get_section_by_name(".note.gnu.gold-version")
    result = dict(
        sections=sorted(sections),
        relro=any(s["p_type"] == "PT_GNU_RELRO" for s in elf.iter_segments()),
        loadAlignments=[s["p_align"] for s in loads],
        separateCode=bool(loads and not loads[0]["p_flags"] & 1),
    )
    if notes:
        result["linker"] = "gold"
        for n in notes.iter_notes():
            match = re.search(rb"gold ([0-9.]+)", n["n_descdata"])
            if match:
                result["goldVersion"] = match[1].decode()
    build = elf.get_section_by_name(".note.gnu.build-id")
    if build:
        for n in build.iter_notes():
            if n["n_type"] == "NT_GNU_BUILD_ID":
                result["buildIdBytes"] = len(n["n_descdata"])
    return result


def identify(info):
    observed = dict(info.get("elfFingerprint", {}))
    # CRT objects can contribute assembler-only DWARF even to stripped C code.
    lines = [s for s in info["producers"] if re.search(r"clang version |GNU (?:C\+\+|C)\w* \d", s)]
    if not lines:
        lines = info["comments"]
    for name, pattern in (
        ("clang", r"clang version (\d+\.\d+(?:\.\d+)?)"),
        ("gcc", r"(?:GCC: (?:\([^)]*\) )?|GNU (?:C\+\+|C)\w* )(\d+\.\d+(?:\.\d+)?)"),
    ):
        versions = {m[1] for line in lines if (m := re.search(pattern, line))}
        if versions:
            if len(versions) == 1:
                observed.update(family=name, version=versions.pop())
            break
    for line in info["comments"]:
        if m := re.search(r"Linker: LLD (\d+(?:\.\d+)+)", line):
            observed.update(linker="lld", linkerVersion=m[1])
    return observed


def matches(facts, wanted):
    if not isinstance(wanted, dict) or not wanted.get("family") or not wanted.get("version"):
        raise ValueError("工具链指纹需要 family 和完整 version")
    for key, value in wanted.items():
        if key == "sections":
            if not isinstance(value, list) or not set(value).issubset(facts.get(key, ())):
                return False
        elif facts.get(key) != value:
            return False
    return True


def packages(folder):
    for path in sorted(Path(folder).glob("*.json")):
        profile = json.loads(path.read_text())
        if not profile.get("fingerprint") or profile.get("kind") not in {"sysroot", "oci"}:
            raise ValueError("无效的工具链包说明 " + path.name)
        if profile["kind"] == "oci" and not re.fullmatch(r"sha256:[0-9a-f]{64}", profile.get("imageId", "")):
            raise ValueError("自动发现的 OCI 工具链需要固定 imageId")
        yield path.stem, profile


def gnu_options(facts, info, driver, linker):
    """Only emit known constants. ELF strings must never supply a compiler argument."""
    if "sections" not in facts:
        return []
    sections = facts["sections"]
    args = []
    gnu, sysv = ".gnu.hash" in sections, ".hash" in sections
    if gnu or sysv:
        args.append("--hash-style=" + ("both" if gnu and sysv else "gnu" if gnu else "sysv"))
    if ".symtab" not in sections and not any(s.startswith((".debug_", ".zdebug_")) for s in sections):
        args.append("-s")
    if ".eh_frame_hdr" in sections:
        args.append("--eh-frame-hdr")
    if facts.get("buildIdBytes") == 20:
        args.append("--build-id=sha1")
    elif ".note.gnu.build-id" not in sections and driver:
        args.append("--build-id=none")
    args.extend(["-z", "relro" if facts["relro"] else "norelro"])
    if "now" in info.get("observedLinkOptions", []):
        args.extend(["-z", "now"])
    if linker == "bfd":
        args.extend(["-z", "separate-code" if facts["separateCode"] else "noseparate-code"])
    return ["-Wl," + flag for flag in args] if driver else args


def verify_gnu_linker(actual, flavor, facts, package):
    if not actual.startswith("GNU gold" if flavor == "gold" else "GNU ld"):
        raise ValueError("链接器类型与目标不符 " + actual)
    if facts.get("linker", flavor) != flavor:
        raise ValueError("GNU 链接器不符合 ELF 指纹")
    for required in (facts.get("goldVersion"), package.get("binutilsVersion")):
        if required and not re.search(r"(?<![0-9.])" + re.escape(required) + r"(?![0-9.])", actual):
            raise ValueError("链接器版本与目标不符 " + actual)
