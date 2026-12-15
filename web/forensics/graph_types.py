"""Concrete DWARF type constraints and distinctly labelled access hypotheses."""

from collections import defaultdict

import dependency_graph as graph
from dwarf_header_gen import RECORDS, QUALIFIERS, attribute, member_bit_start, spelling
from forensics import streaming
from forensics import dwarf as debug
from project_layout import ranges

INDIRECT = {"DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"}


def type_id(die):
    return "type:" + debug.uid(die)


def reference(die):
    return graph.source_ref("original.so", **debug.ref(die))


def describe(die):
    """Peel qualifiers, arrays and aliases without confusing pointees with values."""
    path, seen = [], set()
    while die and die.tag in QUALIFIERS | INDIRECT | {"DW_TAG_array_type", "DW_TAG_atomic_type"}:
        uid = debug.uid(die)
        if uid in seen:
            raise ValueError("cyclic DWARF type " + uid)
        seen.add(uid)
        path.append(die.tag.removeprefix("DW_TAG_"))
        die = debug.target(die)
    via = any("DW_TAG_" + t in INDIRECT for t in path)
    if not die:
        return dict(name="void", indirect=via, modifiers=path)
    base = dict(name=debug.qualified(die), indirect=via, modifiers=path, typeRef=debug.ref(die))
    if die.tag in RECORDS | {"DW_TAG_enumeration_type"}:
        base["record"] = type_id(die)
    elif die.tag == "DW_TAG_base_type":
        base.update(encoding=attribute(die, "encoding"), size=attribute(die, "byte_size"))
    return base


def _offset(die):
    value = attribute(die, "data_member_location")
    return value if type(value) is int else None


def _method(die):
    return dict(name=spelling(die), role=debug.role(die), linkage=debug.linkage(die),
                transferKind=debug.transfer_kind(die),
                virtuality=attribute(die, "virtuality"), artificial=bool(attribute(die, "artificial")),
                defaulted=attribute(die, "defaulted"), deleted=bool(attribute(die, "deleted")),
                parameters=[describe(debug.target(p)) for p in die.iter_children()
                            if p.tag == "DW_TAG_formal_parameter" and not attribute(p, "artificial")],
                **debug.ref(die))


def array_layout(die):
    """Constant DWARF extents, without mistaking a pointer to an array for an array."""
    shape = []
    seen = set()
    while die and die.tag in QUALIFIERS | {"DW_TAG_array_type"}:
        if debug.uid(die) in seen:
            return
        seen.add(debug.uid(die))
        if die.tag == "DW_TAG_array_type":
            bounds = [b for b in die.iter_children() if b.tag == "DW_TAG_subrange_type"]
            if not bounds or attribute(die, "byte_stride") is not None or attribute(die, "bit_stride") is not None:
                return
            for bound in bounds:
                if attribute(bound, "lower_bound", 0) != 0:
                    return
                count = attribute(bound, "count")
                upper = attribute(bound, "upper_bound")
                if count is None and type(upper) is int:
                    count = upper + 1
                if type(count) is not int or count <= 0 or count > 1 << 30:
                    return
                shape.append(count)
        die = debug.target(die)
    if not shape or not die:
        return
    stride = attribute(die, "byte_size", die.cu["address_size"] if die.tag in INDIRECT else None)
    if type(stride) is not int or stride <= 0:
        return
    size = stride
    for length in shape:
        size *= length
        if size > 1 << 40:
            return
    return dict(shape=shape, stride=stride, extent=size)


def _field(die, union, record_size):
    typ = debug.target(die)
    spec = describe(typ)  # Reject cyclic qualifier references before following them.
    base = typ
    while base and base.tag in QUALIFIERS:
        base = debug.target(base)
    offset = 0 if union else _offset(die)
    bits = attribute(die, "bit_size")
    width = attribute(base, "byte_size") if base else None
    if bits and base and base.tag == "DW_TAG_enumeration_type":
        # Preserve the enum's own identity. A scoped enum cannot be treated
        # as a scalar even if its ABI is known to match an integer exactly.
        underlying = describe(debug.target(base))
        if (not underlying["indirect"] and "record" not in underlying
                and underlying.get("size") == width and width
                and "array_type" not in underlying["modifiers"]):
            spec["enumUnderlying"] = underlying
    if base and base.tag in INDIRECT:
        width = width or die.cu["address_size"]
    shape = array_layout(typ) if base and base.tag == "DW_TAG_array_type" else None
    if shape and width in (None, shape["extent"]):
        width = shape["extent"]
        spec["array"] = shape
    start = member_bit_start(die, offset, bits, width, record_size)
    return dict(name=spelling(die), byteOffset=offset, bitOffset=start, bits=bits, size=width,
                type=spec, artificial=bool(attribute(die, "artificial")), **debug.ref(die))


def _use(facts, spec, user, kind, source):
    if "record" not in spec:
        return
    if spec["indirect"]:
        requires = "forward-declaration"
    elif kind in ("parameter", "return"):
        requires = "by-value-abi"
    else:
        requires = "complete-layout"
    facts.relate(spec["record"], user, kind, requires, source)


def _record(facts, die, files):
    size = attribute(die, "byte_size")
    identifier = type_id(die)
    concrete = type(size) is int and size > 0 and not attribute(die, "declaration")
    node = dict(**debug.ref(die), tu=facts.by_cu.get(die.cu.cu_offset), name=spelling(die),
                qualified=debug.qualified(die), tag=die.tag, size=size if concrete else None,
                layout="dwarf-exact" if concrete else "unknown", alignment=attribute(die, "alignment"),
                callingConvention=attribute(die, "calling_convention"), members=[], bases=[],
                specialMembers=[], virtualMethods=[], templateArguments=debug.template_arguments(die),
                **files.declaration(die))
    if die.get_parent().tag in RECORDS:
        node["enclosingRecord"] = type_id(die.get_parent())
    if die.tag == "DW_TAG_enumeration_type" and debug.target(die):
        node["underlying"] = describe(debug.target(die))
        node["scoped"] = bool(attribute(die, "enum_class"))
    facts.node(identifier, "TypeNode", reference(die), **node)
    for child in die.iter_children():
        if child.tag == "DW_TAG_inheritance":
            typ = describe(debug.target(child))
            node["bases"].append(dict(type=typ, offset=_offset(child),
                                      virtual=bool(attribute(child, "virtuality")), **debug.ref(child)))
        elif child.tag == "DW_TAG_member" and not attribute(child, "declaration"):
            field = _field(child, die.tag == "DW_TAG_union_type", size)
            node["members"].append(field)
            start, bits, width = field["bitOffset"], field["bits"], field["size"]
            end = (start + (bits if bits is not None else 8 * width)
                   if type(start) is int and (type(bits) is int or type(width) is int) else None)
            if concrete and end is not None and (start < 0 or end > 8 * size):
                facts.nodes[identifier]["layout"] = "conflict"
                facts.conflict(identifier, "member-exceeds-size", [reference(die), reference(child)],
                               size=size, endBit=end)
        elif child.tag == "DW_TAG_subprogram":
            if debug.role(child) in ("constructor", "destructor"):
                node["specialMembers"].append(_method(child))
            if attribute(child, "virtuality"):
                node["virtualMethods"].append(_method(child))


def _signature_data(die, dwarf, files):
    pc_ranges = [(a, b) for a, b in ranges(die, dwarf) if a < b]
    if not pc_ranges:
        return
    history = list(debug.chain(die))
    decl = history[-1]
    params, variadic = [], False
    for parent in history:
        for param in parent.iter_children():
            if param.tag == "DW_TAG_formal_parameter":
                params.append(dict(describe(debug.target(param)), nameInSource=debug.text(debug.inherited(param, "name")),
                                   artificial=bool(debug.inherited(param, "artificial")), **debug.ref(param)))
            elif param.tag == "DW_TAG_unspecified_parameters":
                variadic = True
        if params or variadic:
            break
    result = describe(debug.target(die))
    sig = dict(result=result, parameters=params, variadic=variadic, qualified=debug.qualified(decl),
               external=bool(debug.inherited(die, "external")),
               linkage=debug.linkage(die), role=debug.role(decl), **files.declaration(die))
    if sig["role"] == "destructor" and debug.inherited(die, "virtuality"):
        sig["virtual"] = True
    owner_die = debug.method_owner(decl)
    if owner_die and decl.get_parent() != owner_die:
        sig["qualified"] = debug.qualified(owner_die) + "::" + spelling(decl)
    return [a for a, _ in pc_ranges], sig, reference(die), type_id(owner_die) if owner_die else None, reference(decl)


def _bind_signature(facts, addresses, sig, ref, owner, decl_ref):
    for address in addresses:
        dest = facts.by_address.get(address)
        if not dest:
            continue
        fn = facts.nodes[dest]
        other = fn.get("signature")
        if other and other != sig:
            facts.conflict(dest, "ambiguous-signature", [fn["signatureRef"], ref])
            continue
        fn.update(signature=sig, signatureRef=ref)
        for n, arg in enumerate(sig["parameters"]):
            _use(facts, arg, dest, "parameter", dict(ref, argument=n, parameterDie=arg["die"]))
        _use(facts, sig["result"], dest, "return", ref)
        if owner:
            fn["memberOf"] = owner
            facts.relate(owner, dest, "method", "member-declaration", decl_ref)


class UnitTypes:
    """Capture only plain values. References to other CUs are bound after all nodes exist."""

    def __init__(self, offset, source, dwarf, files):
        self.dwarf = dwarf
        self.files = files
        self.source = source
        self.links = []
        self.payload = dict(entities={}, conflicts=[])
        plan = [] if source is None else [dict(cuOffset=offset, source=source, addresses=[])]
        self.facts = graph.Facts(self.payload, dict(units=[], translationUnits=plan))

    def visit(self, die, origin):
        if die.tag in RECORDS or die.tag == "DW_TAG_enumeration_type":
            _record(self.facts, die, self.files)
        elif self.source is None:
            return
        elif die.tag == "DW_TAG_subprogram":
            if info := _signature_data(die, self.dwarf, self.files):
                self.links.append(["function", *info])
        elif die.tag == "DW_TAG_variable" and "DW_AT_location" in die.attributes:
            if not any(p.tag == "DW_TAG_subprogram" for p in debug.scopes(die)):
                self.links.append(["global", debug.linkage(die) or spelling(die),
                                   self.files.declaration(die), describe(debug.target(die)), reference(die)])
        elif die.tag == "DW_TAG_inlined_subroutine":
            parent = origin.get_parent()
            if parent and parent.tag in RECORDS:
                self.links.append(["inline", type_id(parent), "inline:" + debug.uid(origin), reference(die)])


def _install(facts, payload, by_name):
    for key, node in payload["entities"].items():
        if key in facts.nodes:
            raise ValueError("重复的类型节点 " + key)
        facts.nodes[key] = node
        if node["name"] and node["size"]:
            by_name[node["qualified"]].append(node)
    facts.value["conflicts"].extend(payload["conflicts"])


def collect(facts, dwarf, profile, *, progress=streaming.quiet, index=None):
    by_name = defaultdict(list)
    if index is None:
        files = debug.SourceFiles(dwarf, profile)
        for cu in streaming.compilation_units(dwarf, progress, "收集依赖图类型"):
            for die in cu.iter_DIEs():
                if die.tag in RECORDS or die.tag == "DW_TAG_enumeration_type":
                    _record(facts, die, files)
                    node = facts.nodes[type_id(die)]
                    if node["name"] and node["size"]:
                        by_name[node["qualified"]].append(node)
    else:
        for _, payload in index.parts("types", progress, "收集依赖图类型"):
            _install(facts, payload, by_name)
    for name, choices in by_name.items():
        def layout(t):
            fields = tuple((m["name"], m["bitOffset"], m["bits"], m["size"]) for m in t["members"])
            return t["size"], t["alignment"], fields

        if len({layout(t) for t in choices}) > 1:
            # The individual measurements remain valid for their own CUs.
            facts.conflict(None, "same-name-different-layout", [t["evidenceRef"] for t in choices],
                           qualified=name, candidates=[t["id"] for t in choices])
    for node in facts.nodes.values():
        if node["kind"] != "TypeNode":
            continue
        for kind, uses in (("field", node["members"]), ("base", node["bases"])):
            for item in uses:
                _use(facts, item["type"], node["id"], kind,
                     graph.source_ref("original.so", cu=item["cu"], die=item["die"]))
        for arg in node["templateArguments"]:
            if "typeRef" in arg:
                key = "type:{cu:x}:{die:x}".format(**arg["typeRef"])
                if key in facts.nodes:
                    # A template argument alone does not prove a by-value use.
                    facts.relate(key, node["id"], "template-argument", "declaration", node["evidenceRef"])
    globals_ = defaultdict(list)
    for node in facts.nodes.values():
        if node["kind"] == "GlobalInitNode" and node["role"] == "object":
            for symbol in node["symbols"]:
                globals_[symbol].append(node)
    headers = {tu["source"]: tu["header"] for tu in facts.plan}
    if index is not None:
        for offset, links in index.parts("links", progress, "关联类型与函数"):
            for kind, *data in links:
                if kind == "function":
                    _bind_signature(facts, *data)
                elif kind == "global":
                    symbol, declaration, spec, ref = data
                    choices = globals_.get(symbol, ())
                    if len(choices) == 1:
                        obj, = choices
                        owner = facts.by_cu[offset]
                        obj.update(tu=owner, header=headers[owner], sourceDeclaration=declaration)
                        _use(facts, spec, obj["id"], "global-value", ref)
                elif kind == "inline":
                    owner, inline, ref = data
                    if inline in facts.nodes:
                        facts.relate(owner, inline, "inline-owner", "complete-layout", ref)
        return
    for cu in streaming.compilation_units(dwarf, progress, "关联类型与函数"):
        if cu.cu_offset not in facts.by_cu:
            continue
        for die in cu.iter_DIEs():
            if die.tag == "DW_TAG_subprogram":
                if data := _signature_data(die, dwarf, files):
                    _bind_signature(facts, *data)
            elif die.tag == "DW_TAG_variable" and "DW_AT_location" in die.attributes:
                choices = globals_.get(debug.linkage(die) or spelling(die), ())
                if len(choices) == 1 and not any(p.tag == "DW_TAG_subprogram" for p in debug.scopes(die)):
                    obj, = choices
                    owner = facts.by_cu[cu.cu_offset]
                    obj.update(tu=owner, header=headers[owner], sourceDeclaration=files.declaration(die))
                    _use(facts, describe(debug.target(die)), obj["id"], "global-value", reference(die))
            elif die.tag == "DW_TAG_inlined_subroutine":
                declaration = list(debug.chain(die))[-1]
                parent = declaration.get_parent()
                if parent and parent.tag in RECORDS and "inline:" + debug.uid(declaration) in facts.nodes:
                    facts.relate(type_id(parent), "inline:" + debug.uid(declaration), "inline-owner",
                                 "complete-layout", reference(die))


def observations(facts, analysis):
    """Do not merge a register-based lower bound into a DWARF record by name."""
    for address, record in analysis.get("functions", {}).items():
        owner = facts.by_address.get(int(address, 16))
        if not owner:
            continue
        if record.get("truncated"):
            facts.unresolved(owner, "truncated-analysis", graph.source_ref("analysis-evidence.json", address=address))
        for layout in record.get("layouts", ()):
            n, end = layout["argument"], 0
            ref = graph.source_ref("analysis-evidence.json", address=address, argument=n)
            observed, gaps = [], []
            for f in layout["fields"]:
                if f["offset"] > end:
                    gaps.append([end, f["offset"]])
                end = max(end, f["end"])
                observed.append(dict(span=[f["offset"], f["end"]], ambiguous=f["ambiguous"],
                                     pcs=[u["pc"] for u in f["uses"]]))
            gaps.append([end, None])
            candidate = facts.node(f"access:{address}:{n}", "TypeNode", ref, confidence="inferred",
                                   layout="access-lower-bound", size=None, minBytes=layout["minBytes"],
                                   unknownIntervals=gaps, observed=observed, tu=facts.nodes[owner]["tu"])
            facts.relate(candidate, owner, "access", "diagnostic", ref, confidence="inferred")
        if "signatureConflict" in record.get("triggers", ()):
            facts.conflict(owner, "signature-arity", [facts.nodes[owner].get("signatureRef"),
                           graph.source_ref("analysis-evidence.json", address=address)],
                           dwarf=record.get("dwarfParameters"), hypothesis=record.get("kunaParameters"))
