"""Cross-check decompiler gaps and pointer hypotheses against Ghidra SLEIGH."""

from pathlib import Path

from elftools.common.exceptions import DWARFError, ELFError
from elftools.elf.elffile import ELFFile
import pypcode

from forensics import streaming
from forensics.constraints import analyze, MAX_INSNS
from obj_verify import Image
from source_batches import LANGUAGES, Parser, descendants


def arity(code, language):
    if not code:
        return None
    root = Parser(LANGUAGES[language]).parse(code.encode()).root_node
    fn = next(descendants(root, "function_definition"), None)
    if not fn:
        return None
    params = next(descendants(fn, "parameter_list"), None)
    if not params or params.has_error or b"..." in params.text:
        return None
    return sum(c.type == "parameter_declaration" and c.text != b"void" for c in params.named_children)


def _parameters(dwarf, tu):
    if tu.get("cuOffset") is None:
        return {}
    addresses = set(tu["addresses"])
    found = {}
    for die in streaming.detached(dwarf.get_CU_at(tu["cuOffset"])).iter_DIEs():
        if die.tag != "DW_TAG_subprogram" or "DW_AT_low_pc" not in die.attributes:
            continue
        base = die.attributes["DW_AT_low_pc"].value
        if base not in addresses:
            continue
        children = [c.tag for c in die.iter_children()]
        if "DW_TAG_unspecified_parameters" not in children:
            found[base] = children.count("DW_TAG_formal_parameter")
    return found


def cross_check(ctx, raw, base, facts, insns):
    boundaries, widths, indirect, rows = {}, {}, set(), []
    pc, omitted = None, False
    for op in ctx.translate(raw, base_address=base, max_instructions=MAX_INSNS).ops:
        kind = op.opcode.name
        if kind == "IMARK":
            pc = op.inputs[0].offset
            boundaries[pc] = op.inputs[0].size
            continue
        if kind in {"LOAD", "STORE"}:
            widths.setdefault(hex(pc), set()).add(op.output.size if kind == "LOAD" else op.inputs[-1].size)
        elif kind in {"CALLIND", "BRANCHIND"}:
            indirect.add(hex(pc))
        if len(rows) < 128:
            rows.append([hex(pc), str(op)])
        else:
            omitted = True
    different = [
        hex(p)
        for p in sorted(set(boundaries) | set(insns))
        if p not in insns or boundaries.get(p) != insns[p].len
    ]
    uses = [u for layout in facts["layouts"] for field in layout["fields"] for u in field["uses"]]
    mismatches = [u["pc"] for u in uses if u["width"] not in widths.get(u["pc"], ())]
    return dict(
        backend="Ghidra SLEIGH x86:LE:64:default",
        decoded=len(boundaries),
        complete=not facts["truncated"] and not different,
        boundaryDifferences=different[:32],
        indirect=sorted(indirect),
        indirectDifferences=sorted(indirect.symmetric_difference(facts["indirect"])),
        fieldChecks=len(uses),
        unconfirmedWidths=mismatches,
        pcode=rows,
        excerptTruncated=omitted,
    )


def collect(path, info, recovered, *, progress=streaming.quiet):
    result, notes, ctx = {}, [], None
    by_address = {int(u["address"], 16): u for u in recovered}
    owners = {a: t for t in info["translationUnits"] for a in t["addresses"]}
    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        image = Image(elf)
        dwarf = elf.get_dwarf_info(follow_links=False) if elf.has_dwarf_info(strict=True) else None
        signatures = {}
        if dwarf:
            for tu in info["translationUnits"]:
                try:
                    signatures.update(_parameters(dwarf, tu))
                except (DWARFError, ELFError, ValueError, KeyError, IndexError, TypeError) as exc:
                    notes.append("DWARF signatures: " + str(exc)[:160])
        for u in streaming.tracked(info["units"], progress, "分析函数中间表示"):
            base = u["address"]
            if base not in by_address:
                continue
            sec, off = image.locate(base)
            if sec is None:
                continue
            raw = image.data(sec)[off : off + u["size"]]
            tu, code = owners[base], by_address[base]["code"]
            stripped = tu.get("cuOffset") is None
            facts, insns = analyze(raw, base)
            reasons = []
            if not code.strip():
                reasons.append("missingKuna")
            if facts["indirect"]:
                reasons.append("indirectFlow")
            count = arity(code, tu["language"])
            if count is not None and (
                (base in signatures and signatures[base] != count)
                or (stripped and any(row["argument"] >= count for row in facts["layouts"]))
            ):
                reasons.append("signatureConflict")
                facts.update(kunaParameters=count, dwarfParameters=signatures.get(base))
            if not reasons and not (stripped and facts["layouts"]):
                continue
            facts.update(hypothesis=True, withoutDebugTypes=stripped, triggers=reasons)
            if reasons:
                try:
                    if ctx is None:
                        ctx = pypcode.Context("x86:LE:64:default")
                    facts["independentIR"] = cross_check(ctx, raw, base, facts, insns)
                except (
                    pypcode.BadDataError,
                    pypcode.DecoderError,
                    pypcode.LowlevelError,
                    pypcode.UnimplError,
                    RuntimeError,
                    ValueError,
                ) as exc:
                    notes.append(f"SLEIGH {base:#x}: {str(exc)[:160]}")
            result[hex(base)] = facts
    return dict(functions=result, notes=notes)
