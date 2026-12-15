"""ELF definitions, binding choices and initialization edges for dependency_graph."""
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256

import dependency_graph as graph
import source_batches
from forensics import itanium, streaming
from forensics.capacity import MIB, ceiling, spare
from iced_x86 import (
    Decoder,
    FlowControl,
    InstructionInfoFactory,
    Mnemonic,
    OpAccess,
    OpKind,
    RegisterExt,
)
from init_evidence import Addresses


def _symbols(elf):
    funcs, objects, exported = defaultdict(set), defaultdict(set), defaultdict(set)
    weak = set()
    for name in (".dynsym", ".symtab"):
        table = elf.get_section_by_name(name)
        for sym in table.iter_symbols() if table else ():
            if not isinstance(sym["st_shndx"], int):
                continue
            address = sym["st_value"]
            if name == ".dynsym" and sym["st_info"]["bind"] == "STB_WEAK":
                weak.add((sym.name, address))
            if not sym.name:
                continue
            typ = sym["st_info"]["type"]
            if typ == "STT_FUNC":
                funcs[address].add(sym.name)
                if (name == ".dynsym" and sym["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK")
                        and sym["st_other"]["visibility"] == "STV_DEFAULT"):
                    exported[address].add(sym.name)
            elif typ in ("STT_OBJECT", "STT_TLS") and sym["st_size"]:
                objects[address, sym["st_shndx"]].add((sym.name, sym["st_size"]))
    return funcs, objects, exported, weak


def _original(facts, elf, index, progress=streaming.quiet):
    funcs, objects, exported, weak = _symbols(elf)
    storage = defaultdict(list)
    for va, section in objects:
        storage[section].append(va)
    functions, globals_ = defaultdict(set), defaultdict(set)
    for u in streaming.tracked(facts.units, progress, "构建函数节点"):
        a = u["address"]
        ref = graph.source_ref("index.json", address=hex(a))
        owner = facts.owners.get(a, {})
        aliases = sorted(funcs[a] - {u["name"]})
        fid = facts.node(facts.by_address[a], "FuncNode", ref, key=u.get("key", u["name"]),
                         name=u["name"], address=a, size=u["size"], tu=owner.get("source"),
                         cu=owner.get("cuOffset"), local=u.get("local", False), hidden=u.get("hidden", False),
                         aliases=aliases, preemptible=bool(exported[a]), preemptibleNames=sorted(exported[a]),
                         external=False, weak=(u["name"], a) in weak, estimatedCost=u["size"], cie=u.get("cie"))
        if u.get("miniSymbol"):
            facts.nodes[fid]["miniSymbol"] = u["miniSymbol"]
        for symbol in [u["name"], *aliases]:
            functions[symbol].add(fid)
    for (va, section), rows in sorted(objects.items()):
        names = sorted({symbol for symbol, _ in rows})
        obj = facts.node(f"global:{section}:{va:x}", "GlobalInitNode",
                         graph.source_ref("original.so", section=section, address=hex(va)), role="object",
                         symbols=names, address=va, size=max(size for _, size in rows),
                         section=index.image.sections[section].name)
        for symbol in names:
            globals_[symbol].add(obj)
    for i, section in enumerate(index.image.sections):
        if not section["sh_flags"] & 2 or section["sh_type"] == "SHT_NOBITS":
            continue
        sec = facts.node(f"section:{i}", "BuildInputNode", graph.source_ref("original.so", section=i),
                         role="section", section=section.name, address=section["sh_addr"], size=section["sh_size"],
                         flags=section["sh_flags"], alignment=section["sh_addralign"],
                         mergedConstants=bool(section["sh_flags"] & 0x10),
                         sha256=sha256(index.image.data(i)).hexdigest())
        for va in storage[i]:
            facts.relate(sec, f"global:{i}:{va:x}", "storage-section", "build-input",
                         graph.source_ref("original.so", section=i, address=hex(va)))
    return functions, globals_


def _slots(facts, image):
    """A relocation into a vtable suggests a target. It never proves a dispatch."""
    slots = defaultdict(list)
    for section, objects in image.relro_objects.items():
        base = image.sections[section]["sh_addr"]
        for offset, size, name in objects:
            if not name.startswith("_ZTV") or size < 24:
                continue
            # Preserve addressed definitions and unresolved imports as a
            # table, including when this DSO contains no indirect calls.
            address = base + offset
            obj = facts.nodes.get(f"global:{section}:{address:x}")
            entries = []
            # Itanium primary address point, after offset-to-top and RTTI.
            for slot, va in enumerate(range(base + offset + 16, base + offset + size - 7, 8)):
                rel = image.relocations[None].get(va)
                if not rel or rel.kind not in (1, 8):
                    continue
                addr = rel.addend if rel.kind == 8 else rel.value + rel.addend
                target = facts.by_address.get(addr) if rel.kind == 8 or rel.value else None
                entries.append(dict(slot=slot, relocation=hex(va), target=target,
                                    symbol=rel.name or (facts.nodes[target]["name"] if target else None)))
                if target:
                    slots[slot].append(dict(table=name, slot=slot, relocation=hex(va),
                                            addressPoint=hex(base + offset + 16), target=target))
            if obj is not None and entries:
                obj["vtable"] = dict(table=name, addressPoint=hex(address + 16), entries=entries)
    return slots


def _call(facts, functions, consumer, site, reference, candidates):
    name = site.get("target")
    encoding = site["encoding"]
    tail = site["kind"] == "tail"
    if encoding == "indirect":
        facts.unresolved(consumer, "indirect-jump" if tail else "indirect-call", reference,
                         candidates=candidates, operand=site.get("operand"))
        for candidate in candidates:
            facts.relate(candidate["target"], consumer, "vtable-candidate", "diagnostic",
                         dict(reference, **candidate), confidence="inferred")
        return
    if encoding == "direct":
        target = facts.by_address.get(int(site["targetPc"], 16))
        if target is None:
            facts.unresolved(consumer, "unresolved-direct", reference, target=site["targetPc"])
            return
        certainty = "confirmed"
    else:
        choices = functions.get(name, ())
        dynamic = [n for n in sorted(choices) if name in facts.nodes[n]["preemptibleNames"]]
        if len(dynamic) == 1:
            target, = dynamic
            certainty = "preemptible"
            facts.unresolved(consumer, "preemptible-definition", reference, target=target)
        elif choices:
            facts.unresolved(consumer, "ambiguous-dynamic-target", reference, candidates=sorted(choices))
            return
        else:
            target = "import:" + name
            if target not in facts.nodes:
                facts.node(target, "FuncNode", reference, name=name, external=True, preemptible=True)
            certainty = "binding-only"
    facts.relate(target, consumer, "tail-jump" if tail else "call", "signature",
                 dict(reference, encoding=encoding, symbol=name), confidence=certainty)


def data_accesses(code, factory):
    """Track potential pointers within a basic block. Resolve providers only in the graph."""
    starts = {ins.near_branch_target for ins in code if ins.flow_control in
              (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)}
    modes = {OpAccess.WRITE: "write", OpAccess.READ_WRITE: "read-write",
             OpAccess.READ_COND_WRITE: "read-write", OpAccess.COND_WRITE: "write", OpAccess.READ: "read"}
    pointers = {}
    for ins in code:
        if ins.ip in starts:
            pointers.clear()
        if not pointers and not ins.is_ip_rel_memory_operand:
            continue
        info = factory.info(ins)
        memory = next(iter(info.used_memory()), None)
        mode = modes.get(memory.access, "address") if memory else "address"
        target = None
        if ins.is_ip_rel_memory_operand:
            yield ins.ip, ins.ip_rel_memory_address, mode, ins.mnemonic == Mnemonic.LEA, None, None
            if (ins.mnemonic in (Mnemonic.LEA, Mnemonic.MOV) and ins.op0_kind == OpKind.REGISTER
                    and RegisterExt.is_gpr64(ins.op0_register)):
                target = ins.ip
        elif memory and not ins.memory_index and ins.memory_base in pointers:
            yield ins.ip, None, mode, False, pointers[ins.memory_base], ins.memory_displacement
        if pointers:
            for used in info.used_registers():
                if "write" in modes.get(used.access, ""):
                    pointers.pop(RegisterExt.full_register(used.register), None)
        if ins.flow_control != FlowControl.NEXT:
            pointers.clear()
        elif target is not None:
            pointers[ins.op0_register] = target


def _data_references(facts, unit, index, objects, factory, trace, references):
    base = unit["address"]
    consumer = facts.by_address[base]
    if trace is None:
        section, offset = index.image.locate(base)
        if section is None:
            return
        code = list(Decoder(64, index.image.data(section)[offset:offset+unit["size"]], ip=base))
        trace = data_accesses(code, factory)
    origins = {}
    for pc, address, mode, lea, source, displacement in trace:
        if address is not None:
            key = hex(pc)
            ref = references.get(key)
            if ref is None or ref["target"] != hex(address):
                ref = index.describe(address)
            name = ref.get("symbol") or ref.get("got")
            evidence = graph.source_ref("original.so", pc=key, target=hex(address))
            if lea and address in facts.by_address:
                # Passing a callback requires its declaration and a resolvable
                # definition at link time, even if it is never called here.
                facts.relate(facts.by_address[address], consumer, "function-address", "signature", evidence)
            elif name in objects:
                choices = objects[name]
                if "got" not in ref:
                    choices = [k for k in choices if facts.nodes[k]["address"] == address - ref["displacement"]]
                if len(choices) != 1:
                    facts.unresolved(consumer, "ambiguous-storage", evidence, candidates=sorted(choices))
                else:
                    provider, = choices
                    if lea or "got" in ref:
                        mode = "address"
                        origins[pc] = provider, evidence
                    facts.relate(provider, consumer, "global-" + mode, "storage", evidence)
            elif ref.get("section", "").startswith(".rodata"):
                idx, off = index.image.locate(address)
                if idx is not None:
                    facts.relate(f"section:{idx}", consumer, "constant-pool", "build-input",
                                 dict(evidence, offset=off))
        elif source in origins:
            provider, origin = origins[source]
            facts.relate(provider, consumer, "global-" + mode, "storage",
                         dict(origin, loadedAt=origin["pc"], pc=hex(pc), displacement=displacement),
                         confidence="inferred")


def _initializers(facts, image, init, objects, functions):
    by_pc = {}
    for address, item in init.get("initializers", {}).items():
        base = int(address, 16)
        if base not in facts.by_address:
            continue
        fid = facts.by_address[base]
        ref = graph.source_ref("init-evidence.json", address=address)
        startup = by_pc[base] = facts.node("init:" + address, "GlobalInitNode", ref, role="initializer",
                                            function=fid, tu=facts.nodes[fid]["tu"], events=len(item["events"]))
        facts.relate(startup, fid, "initializer-body", "initializer-observation", ref)
        if base in facts.owners:
            facts.nodes[startup]["header"] = facts.owners[base]["header"]
        for i, event in enumerate(item["events"]):
            evidence = dict(ref, pc=hex(event["pc"]), event=i)
            written = event.get("write") or event.get("writeTarget") or {}
            target = (written.get("symbol") or written.get("got")) if isinstance(written, dict) else None
            if target and len(objects[target]) == 1:
                obj, = objects[target]
                facts.relate(obj, startup, "initialization-write", "storage", evidence)
            elif "write" in event:
                facts.unresolved(startup, "unattributed-write", evidence)
            if "call" not in event:
                continue
            call = event["call"] or {}
            mode = next((k for k in ("plt", "got", "symbol") if isinstance(call, dict) and call.get(k)), None)
            name = call.get(mode) if mode else None
            if mode == "symbol" and len(functions.get(name, ())) == 1:
                provider, = functions[name]
                facts.relate(provider, startup, "initialization-call", "signature", evidence)
            elif mode in ("plt", "got"):
                _call(facts, functions, startup, dict(encoding=mode, kind="call", target=name), evidence, [])
            else:
                facts.unresolved(startup, "unattributed-initializer-call", evidence)
            cleanup = name in ("__cxa_atexit", "atexit")
            for n, arg in enumerate(event.get("args", ())):
                if not isinstance(arg, dict):
                    continue
                raw = arg.get("load", arg)
                symbol = (raw.get("got") or raw.get("symbol")) if isinstance(raw, dict) else None
                if cleanup and n == 0 and len(functions.get(symbol, ())) == 1:
                    fn, = functions[symbol]
                    facts.relate(fn, startup, "destructor-registration", "signature", evidence)
                if len(objects.get(symbol, ())) == 1:
                    obj, = objects[symbol]
                    facts.relate(obj, startup, "destructor-object" if cleanup and n == 1 else "initializer-argument",
                                 "storage", dict(evidence, argument=n))
    for i, sec in enumerate(image.sections):
        if sec["sh_type"] != "SHT_INIT_ARRAY":
            continue
        previous = None
        for offset in range(0, sec["sh_size"] - 7, 8):
            va = sec["sh_addr"] + offset
            rel = image.relocations[None].get(va)
            addr = (rel.addend if rel and rel.kind == 8 else rel.value + rel.addend if rel and rel.kind == 1
                    else int.from_bytes(image.data(i)[offset:offset+8], "little"))
            node = by_pc.get(addr)
            # Explicit constructor functions can precede the compiler's
            # synthesized entry. Record their real order independently of
            # the name and of any dynamic initialization found inside.
            owner = facts.by_address.get(addr)
            if owner is not None:
                facts.nodes[owner].setdefault("registrations", []).append(
                    dict(section=i, index=offset // 8, relocation=hex(va)))
            if node:
                facts.nodes[node]["initArrayIndex"] = offset // 8
                if previous:
                    facts.relate(previous, node, "init-order", "link-order",
                                 graph.source_ref("original.so", section=i, relocation=hex(va)))
            elif owner is None:
                facts.unresolved(None, "unattributed-init-array", graph.source_ref("original.so", section=i,
                                                                               relocation=hex(va)))
            previous = node


def _initialization_effect(facts, definition, instance, startup, effects, functions):
    """Attribute an inlined initializer only to a registered, measured startup.

    An authored helper called by an initializer still needs its own body.
    Keep ambiguous ranges, nested calls and separately emitted symbols on
    the ordinary inline path. No edge in this pass certifies object equality.
    """
    if (not startup or "initArrayIndex" not in startup or not effects
            or not definition.get("abstractLocalProcedure") or definition.get("external")
            or definition.get("linkage") or definition.get("templateArguments")
            or not source_batches.compiler_init(definition.get("name") or "")
            or definition["name"] in functions or len(instance["callers"]) != 1
            or len(instance["originChain"]) < 2):
        return None
    caller = facts.nodes[startup["function"]]
    if not source_batches.compiler_init(caller["name"]) or caller["cu"] != definition["declaration"]["cu"]:
        return None
    root = instance["callChain"]
    owner = instance.get("directOwner", {})
    if (root != [owner.get("id")] or owner.get("entry") != caller["address"]
            or owner.get("symbol") != caller["name"]):
        return None
    spans = instance["ranges"]
    if not spans or any(lo < caller["address"] or hi > caller["address"] + caller["size"]
                        or lo >= hi for lo, hi in spans):
        return None
    matches = {i for lo, hi in spans for i in range(bisect_left(effects, lo), bisect_left(effects, hi))}
    if matches:
        return {"initializer": startup["id"], "eventPcs": [hex(effects[i]) for i in sorted(matches)]}


def _inlines(facts, evidence, initialization, functions):
    startups = {n["function"]: n for n in facts.nodes.values() if n.get("role") == "initializer"}
    effects = {address: sorted(e["pc"] for e in record["events"] if "call" in e or "write" in e)
               for address, record in initialization.get("initializers", {}).items()}
    for key, definition in evidence.get("inlineDefinitions", {}).items():
        ref = graph.source_ref("function-evidence.json", definition=key, **definition["declaration"])
        node = facts.node("inline:" + key, "InlineNode", ref, instances=[], **definition)
        if definition["origin"] == "unknown":
            facts.unresolved(node, "unknown-inline-origin", ref)
    for key, instance in evidence.get("inlineInstances", {}).items():
        provider = "inline:" + instance["definition"]
        definition = facts.nodes[provider]
        definition["instances"].append(key)
        for addr, site in instance["callers"].items():
            consumer = facts.by_address[int(addr, 16)]
            reference = graph.source_ref("function-evidence.json", instance=key, caller=addr,
                ranges=[list(r) for r in site["ranges"]], lsda=site["lsda"], landingPads=site["landingPads"],
                scopeTree=dict(groups=site["scopeGroups"], nodes=site["scopeNodes"]), callChain=instance["callChain"])
            for field in ("constantArguments", "registerArguments"):
                if not (values := instance.get(field)):
                    continue
                reference[field] = [
                    dict(arg, ranges=clipped) for arg in values
                    if (clipped := [[max(a, lo), min(b, hi)] for a, b in arg["ranges"]
                                    for lo, hi in site["ranges"] if lo < b and a < hi])
                ]
            effect = _initialization_effect(facts, definition, instance, startups.get(consumer),
                                            effects.get(addr), functions)
            if effect:
                facts.relate(provider, consumer, "initializer-effect", "initializer-observation",
                             dict(reference, **effect))
                continue
            cleanup = definition["role"] == "destructor"
            requirement = ("cleanup-definition" if cleanup else "template-definition"
                           if definition["templateArguments"] else "inline-definition")
            certain = definition["origin"] != "unknown" and len(instance["originChain"]) > 1
            facts.relate(provider, consumer, "cleanup" if cleanup else "inline", requirement,
                         reference, confidence="confirmed" if certain else "unresolved")
    for issue in evidence.get("unresolved", ()):
        facts.unresolved(None, issue["reason"], graph.source_ref("function-evidence.json", **issue))
    for note in evidence.get("notes", ()):
        facts.unresolved(None, "incomplete-evidence", graph.source_ref("function-evidence.json"), detail=note)


def collect(facts, elf, evidence, initialization, analysis, *, progress=streaming.quiet, passes=None):
    index = passes.addresses if passes is not None else Addresses(elf)
    functions, objects = _original(facts, elf, index, progress)
    slots = _slots(facts, index.image)
    factory = InstructionInfoFactory()
    traces = passes.data_accesses() if passes is not None else ((u["address"], None) for u in facts.units)
    for u, (base, trace) in zip(streaming.tracked(facts.units, progress, "构建函数依赖边"), traces, strict=True):
        if base != u["address"]:
            raise ValueError("数据访问分片地址与函数索引不符")
        addr = hex(u["address"])
        unit = facts.by_address[u["address"]]
        if frame := evidence.get("frames", {}).get(addr):
            facts.nodes[unit]["fde"] = frame
        row = evidence["functions"].get(addr, {})
        references = {r["pc"]: r for r in row.get("references", ())} if trace else {}
        _data_references(facts, u, index, objects, factory, trace, references)
        candidates = {v["pc"]: slots[v["slot"]] for v in
                      analysis.get("functions", {}).get(addr, {}).get("possibleVtableSlots", ())}
        for site in (*row.get("calls", ()), *row.get("tails", ())):
            ref = graph.source_ref("function-evidence.json", address=addr, pc=site["pc"],
                                   relocation=site.get("relocation"))
            _call(facts, functions, unit, site, ref, candidates.get(site["pc"], ()))
    progress("关联初始化与内联依赖")
    _initializers(facts, index.image, initialization, objects, functions)
    cpp = any(t["language"] == "c++" for t in facts.plan)
    parsing = None
    if cpp:
        names = {r["name"] for r in facts.nodes.values() if r["kind"] == "FuncNode"}
        names.update(r.name for r in index.image.relocations[None].values() if r and r.name)
        inline_names = {r["linkage"] for r in evidence.get("inlineDefinitions", {}).values() if r.get("linkage")}
        if passes is not None and ceiling() > 1 and spare() > 1024 * MIB:
            # The external demangler only needs symbol strings, not the mutable graph.
            parsing = passes.io_pool.submit(itanium.parse, names | inline_names)
    _inlines(facts, evidence, initialization, functions)
    if cpp:
        progress("关联 C++ 符号")
        parsed, failure = parsing.result() if parsing else itanium.parse(names | inline_names)
        if failure:
            facts.unresolved(None, "itanium-decoding", graph.source_ref("original.so"), error=failure)
        for row in facts.nodes.values():
            if row["kind"] == "FuncNode" and row["name"] in parsed:
                row["itanium"] = parsed[row["name"]]
            if row["kind"] == "InlineNode" and row.get("linkage") in parsed:
                row["itanium"] = parsed[row["linkage"]]
        # Non-function imports also matter for GOT-based address formation.
        if extra := {k: parsed[k] for k in sorted(names & parsed.keys())
                     if "import:" + k not in facts.nodes and k not in functions}:
            facts.node("abi:relocations", "BuildInputNode", graph.source_ref("original.so"),
                       role="relocation-names", symbols=extra)
