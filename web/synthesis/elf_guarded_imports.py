"""Recover a short-circuit predicate from disjoint C++ inline regions.

An imported array can have zero st_size and no definition in the CU.
Do not invent its extent. Use the type of the inlined local, the
subscript supplied by the caller and a uniquely bound external call.
"""
from iced_x86 import FlowControl as F, MemorySizeExt, Mnemonic as M, OpKind as K, Register as R, RegisterExt

from dwarf_header_gen import wrapped
from forensics import dwarf, graph_types, itanium
from forensics.constraints import ARGS, VOLATILE
from init_evidence import IMMEDIATES
from synthesis.elf_types import Unsupported, canonical, require, scoped


def candidates(state):
    groups = {}
    types = state.fn.types
    if not types.cpp or state.exits:
        return groups
    for identifier, ref in types.instances.get(state.fn.node["id"], ()):
        node = types.nodes[identifier]
        ranges = ref.get("ranges", ())
        constants = {v["value"] for v in ref.get("constantArguments", ())
                     if v.get("position") == 0 and v.get("count") == 1 and type(v.get("value")) is int}
        if (ranges and len(constants) == 1 and node.get("role") == "function"
                and node.get("origin") == "project" and node.get("external")
                and node.get("declaration") and node.get("linkage") not in state.data.defined
                and not node.get("templateArguments") and not ref.get("landingPads")):
            pc = min(a for a, _ in ranges)
            groups.setdefault(pc, []).append((node, ref, next(iter(constants))))
    return groups


def _boolean_edges(code, pc, normal):
    """Require the original consumer to take the bypass on false."""
    tested = False
    while pc in code:
        ins = code[pc]
        if ins.mnemonic in (M.JE, M.JNE):
            zero = ins.near_branch_target if ins.mnemonic == M.JE else ins.next_ip
            return tested and zero == normal
        if (ins.mnemonic == M.TEST and ins.op0_register == ins.op1_register == R.AL
                or ins.mnemonic == M.CMP and ins.op0_register == R.AL
                and ins.op1_kind in IMMEDIATES and ins.immediate(1) == 0):
            tested = True
        elif ins.mnemonic != M.NOP:
            break
        pc = ins.next_ip
    return False


def _read(state, pc, domain):
    """Follow copies of a GOT address and constant argument registers."""
    from synthesis.elf_expressions import displacement, gpr

    code = state.instructions
    values, covered = {}, set()
    comparison = predicate = bypass = None
    while pc in domain and pc not in covered:
        ins = code[pc]
        covered.add(pc)
        if ins.flow_control in (F.CALL, F.INDIRECT_CALL):
            site = state.sites.get(pc)
            require(site and site.get("encoding") in ("got", "plt") and predicate is not None
                    and site["target"] not in state.data.defined and covered == domain
                    and _boolean_edges(code, ins.next_ip, bypass), "unknown-predicate-consumer")
            return predicate, site["target"], values.get(ARGS[0]), ins.next_ip
        if ins.flow_control == F.UNCONDITIONAL_BRANCH:
            pc = ins.near_branch_target
            continue
        if ins.mnemonic in (M.JE, M.JNE):
            require(comparison and not predicate, "unknown-guard-condition")
            when, other = ins.near_branch_target, ins.next_ip
            require((when in domain) != (other in domain), "ambiguous-guard-successor")
            hint = int(when not in domain) if pc in state.cold_edges else None
            predicate = (*comparison, (ins.mnemonic == M.JE) == (when in domain), hint)
            pc, bypass = (when, other) if when in domain else (other, when)
            continue
        if ins.mnemonic == M.CMP and ins.op0_kind == K.MEMORY and ins.op1_kind in IMMEDIATES:
            symbol = values.get(ins.memory_base)
            require(not comparison and isinstance(symbol, str) and not ins.memory_index
                    and not ins.segment_prefix, "unresolved-imported-array")
            comparison = (symbol, displacement(ins), MemorySizeExt.size(ins.memory_size), ins.immediate(1))
        elif ins.mnemonic == M.MOV and ins.op0_kind == K.REGISTER:
            reg = gpr(ins.op0_register)
            width = RegisterExt.size(ins.op0_register)
            require(reg in VOLATILE and width >= 4, "partial-import-address")
            if ins.op1_kind == K.MEMORY and ins.is_ip_rel_memory_operand:
                addr = ins.ip_rel_memory_address
                section, _ = state.data.image.locate(addr)
                ref = state.data.reloc.get(addr)
                require(section is not None and state.data.image.sections[section].name == ".got"
                        and width == 8 and ref and ref.kind == 6 and ref.name and not ref.addend
                        and ref.name not in state.data.by_symbol, "unknown-imported-data")
                values[reg] = ref.name
            elif ins.op1_kind in IMMEDIATES:
                values[reg] = ins.immediate(1) % (1 << (8 * width))
            else:
                require(ins.op1_kind == K.REGISTER and width == 8 and ins.op1_register in values,
                        "unresolved-predicate-copy")
                values[reg] = values[ins.op1_register]
        elif ins.mnemonic != M.NOP:
            raise Unsupported("unresolved-predicate-effect")
        pc = ins.next_ip
    raise Unsupported("incomplete-predicate")


def _lift(state, pc, node, ref, index):
    from synthesis import elf_calls
    from synthesis.elf_expressions import Value
    from synthesis.elf_regions import original_arguments

    types = state.fn.types
    args, result = original_arguments(state.data, node)
    require(len(args) == 1 and not canonical(args[0]) and not canonical(result)
            and result.get("encoding") == 2 and args[0].get("record") in types.names, "predicate-declaration")
    key = args[0]["record"]
    param = types.nodes[key]
    require(param["tag"] == "DW_TAG_enumeration_type" and param["size"] in (1, 2, 4)
            and (param.get("underlying") or {}).get("encoding") in (7, 8)
            and 0 <= index < 1 << (8 * param["size"]),
            "unknown-subscript-domain")
    domain = set()
    for start, stop in ref["ranges"]:
        cursor = start
        while cursor < stop and cursor in state.instructions:
            domain.add(cursor)
            cursor = state.instructions[cursor].next_ip
        require(cursor == stop, "invalid-predicate-interval")
    require(len(domain) <= 128 and not (domain - {pc}) & state.exits
            and not any(i.flow_control in (F.CONDITIONAL_BRANCH, F.UNCONDITIONAL_BRANCH)
                        and i.ip not in domain and i.near_branch_target in domain - {pc}
                        for i in state.instructions.values()), "multiple-predicate-entries")
    (symbol, disp, width, value, equal, hint), callee, actual, end = _read(state, pc, domain)
    path = itanium.qualified(types.abi_tree(symbol))
    abi = itanium.function(node.get("itanium"))
    target = types.import_abi(callee)
    require(scoped(path) and abi and target and scoped(abi["name"]) and scoped(target["name"])
            and path[:-1] == target["name"][:-1] == abi["name"][:-1] == tuple(node["namespace"])
            and "::".join(abi["name"]) == node["qualified"]
            and abi["parameters"] == target["parameters"] and len(abi["parameters"]) == 1
            and itanium.qualified(abi["parameters"][0]) == tuple(param["qualified"].split("::"))
            and all(not a["ref"] and not a["cv"] and not a["result"] for a in (target, abi))
            and actual == index and width in (1, 2, 4, 8) and disp == width * index,
            "unconfirmed-guard-forwarding")
    origin = state.data.debug_unit().get_DIE_from_refaddr(node["declaration"]["die"])
    locals_ = set()
    for local in origin.iter_children():
        if local.tag != "DW_TAG_variable":
            continue
        spec = graph_types.describe(dwarf.target(local))
        item = types.nodes.get(spec.get("record"), {})
        if (not canonical(spec) and spec.get("record") in types.names
                and item.get("tag") == "DW_TAG_enumeration_type" and item["size"] == width
                and (item.get("underlying") or {}).get("encoding") in (7, 8)):
            locals_.add(spec["record"])
    require(len(locals_) == 1, "unconfirmed-imported-element")
    element = "::" + types.names[next(iter(locals_))]
    argument = "::" + types.names[key]
    op = "==" if equal else "!="
    bound = value % (1 << (8 * width))
    guard = f"element {op} static_cast<{element}>({bound}ULL)"
    if hint is not None:
        # Preserve the weight of the short-circuit edge inside the
        # inlined range, before the externally visible call.
        guard = f"__builtin_expect({guard}, {hint})"
    props = state.fn.props
    props.forwards.append(wrapped(path[:-1], f"extern {element} {path[-1]}[];"))
    props.forwards.append(wrapped(path[:-1], f'bool {target["name"][-1]}({argument});'))
    text = (f'inline bool {abi["name"][-1]}({argument} index) {{\n'
            f'    auto element = {path[-1]}[static_cast<unsigned long>(index)];\n'
            f'    return {guard} && {target["name"][-1]}(index);\n'
            '}')
    body = wrapped(path[:-1], text)
    require(props.inlines.setdefault(node["id"], body) == body, "conflicting-import-predicate")
    name = state.fresh("predicate")
    state.body.append(f'bool {name} = ::{node["qualified"]}(static_cast<{argument}>({index}U));')
    elf_calls.clobber(state)
    state.fp.clear()
    state.zero_vectors = frozenset()
    state.regs[R.RAX] = Value(name, 1, spec=result)
    return end, domain


def lift(state, pc):
    entries = state.import_predicates[pc]
    if len(entries) != 1 or state.loop:
        return
    try:
        return _lift(state, pc, *entries[0])
    except Unsupported as exc:
        state.position.setdefault("predicateProposals", {})[entries[0][0]["id"]] = str(exc)
