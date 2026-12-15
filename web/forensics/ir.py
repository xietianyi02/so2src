"""Cross-check decompiler gaps and pointer hypotheses against Ghidra SLEIGH."""

from hashlib import sha256
from pathlib import Path
from threading import local

from elftools.common.exceptions import DWARFError, ELFError
from elftools.elf.elffile import ELFFile
import pypcode

from forensics import streaming
from forensics.constraints import analyze, MAX_INSNS
from obj_verify import Image
from source_batches import LANGUAGES, Parser, descendants

_contexts = local()


def arity(code, language):
    if not code:
        return None
    if not hasattr(_contexts, "parsers"):
        _contexts.parsers = {}
    if language not in _contexts.parsers:
        _contexts.parsers[language] = Parser(LANGUAGES[language])
    root = _contexts.parsers[language].parse(code.encode()).root_node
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


def _signature(debug, item, context):
    try:
        return _parameters(debug, item), None
    except (DWARFError, ELFError, ValueError, KeyError, IndexError, TypeError) as exc:
        return {}, "DWARF signatures: " + str(exc)[:160]


def _analyze_batch(batch):
    result, notes = {}, []
    ctx = getattr(_contexts, "sleigh", None)
    for base, raw, code, language, stripped, signature in batch:
        facts, insns = analyze(raw, base)
        reasons = []
        if not code.strip():
            reasons.append("missingKuna")
        if facts["indirect"]:
            reasons.append("indirectFlow")
        # Arity is only used for a comparison against observed parameters.
        count = arity(code, language) if signature is not None or (stripped and facts["layouts"]) else None
        if count is not None and (
            (signature is not None and signature != count)
            or (stripped and any(row["argument"] >= count for row in facts["layouts"]))
        ):
            reasons.append("signatureConflict")
            facts.update(kunaParameters=count, dwarfParameters=signature)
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
    _contexts.sleigh = ctx
    return result, notes


def _batch_key(item):
    return [(base, len(raw), sha256(code.encode()).hexdigest(), language, stripped, count)
            for base, raw, code, language, stripped, count in item[1]]


def collect(path, info, recovered, *, progress=streaming.quiet, passes=None):
    from forensics.capacity import Capacity, MIB
    from forensics.functions import groups
    result, notes = {}, []
    by_address = {int(u["address"], 16): u for u in recovered}
    owners = {a: t for t in info["translationUnits"] for a in t["addresses"]}
    with Path(path).open("rb") as stream:
        elf = ELFFile(stream)
        signatures = {}
        if passes is not None and passes.complete:
            signatures = passes.signatures
        elif elf.has_dwarf_info(strict=True):
            dwarf = elf.get_dwarf_info(follow_links=False)
            tasks = [dict(cuOffset=t["cuOffset"], addresses=t["addresses"])
                     for t in info["translationUnits"] if t.get("cuOffset") is not None]
            for rows, note in streaming.dwarf_tasks(path, dwarf, tasks, _signature, None, progress, "读取函数签名"):
                signatures.update(rows)
                if note:
                    notes.append(note)
            del dwarf
        image = passes.addresses.image if passes is not None else Image(elf)

        def inputs():
            for batch in groups(info["units"], 128, 128 << 10):
                rows = []
                for u in batch:
                    base = u["address"]
                    if base not in by_address:
                        continue
                    sec, off = image.locate(base)
                    if sec is None:
                        continue
                    raw = image.data(sec)[off : off + u["size"]]
                    tu = owners[base]
                    rows.append((base, raw, by_address[base]["code"], tu["language"],
                                 tu.get("cuOffset") is None, signatures.get(base)))
                yield len(batch), rows

        cost = 512 * MIB
        capacity = Capacity()
        writing = passes is not None and passes.writing
        workers = min(max(1, (len(info["units"]) + 127) // 128), capacity.slots(cost=cost),
                      max(1, capacity.maximum - int(writing)))
        if progress is streaming.quiet:
            workers = 1
        for _, (entries, issues) in streaming.cpu_tasks(
                inputs(), _ir_task, progress, "分析函数中间表示", len(info["units"]), "函数",
                workers=workers, cost=cost, weight=lambda item: item[0],
                cache=passes.ir_store() if passes is not None else None,
                identify=_batch_key, reusable=lambda row: not row[1]):
            result.update(entries)
            notes.extend(issues)
    return dict(functions=result, notes=notes)


def _ir_task(item):
    return _analyze_batch(item[1])
