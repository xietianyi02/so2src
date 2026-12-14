"""Candidate primary virtual interfaces constrained by original ELF relocations.

A primary table may reuse an ancestor's base destructor in its complete
destructor slot. Recreate normal language-level ownership and let the
compiler choose the emitted entries. No ABI alias is introduced here.
"""
from forensics import itanium


def interfaces(types):
    """Find a single nonvirtual, primary base chain, or decline the table."""
    candidates = {}
    for global_object in types.nodes.values():
        table = global_object.get("vtable")
        if not table:
            continue
        entries = table["entries"]
        if [r["slot"] for r in entries] != list(range(len(entries))):
            continue
        targets, methods = {}, []
        for entry in entries:
            fn = types.nodes.get(entry["target"])
            if fn and fn.get("tu") != types.tu["source"]:
                break
            if fn and (life := itanium.lifetime(fn.get("itanium"))):
                if (life["role"] != "destructor" or not fn.get("signature", {}).get("virtual")
                        or not fn.get("memberOf") or life["variant"] in targets):
                    break
                targets[life["variant"]] = (entry["slot"], fn)
            else:
                methods.append((entry, fn))
        else:
            if len(targets) != 2 or 0 not in targets or not ({1, 2} & targets.keys()):
                continue
            dslot, deleting = targets[0]
            bslot, base = targets.get(1) or targets[2]
            if dslot != bslot + 1:
                continue
            owner, root = deleting["memberOf"], base["memberOf"]
            derived, ancestor = types.nodes[owner], types.nodes[root]
            if (len(derived["bases"]) != 1 or root == owner or ancestor["bases"] or ancestor["members"]
                    or root in types.visible or owner in types.visible or not derived["size"]
                    or not any(m["role"] == "destructor" and not m["deleted"]
                               for m in derived["virtualMethods"])):
                continue
            edge, = derived["bases"]
            parent = edge["type"].get("record")
            if (edge["offset"] != 0 or edge["virtual"] or parent not in types.nodes or parent == root
                    or types.nodes[parent]["size"] or parent in types.visible):
                continue
            if bslot or any(fn and fn.get("memberOf") == parent for _, fn in methods):
                ordered = _ordered(types, methods, bslot, root, parent, owner, table)
                if ordered:
                    for key in (owner, root, parent):
                        if candidates.setdefault(key, ordered) != ordered:
                            candidates[key] = None
                continue
            inherited = []
            actual = []
            for entry, fn in methods:
                if fn and fn.get("memberOf") == owner:
                    actual.append(fn["name"])
                    continue
                abi = types.import_abi(entry["symbol"])
                if (fn or actual or not abi or not abi["name"] or abi["result"]
                        or "::".join(abi["name"][:-1]) != types.nodes[parent]["qualified"]):
                    break
                inherited.append(abi)
            else:
                expected = [m["linkage"] for m in derived["virtualMethods"] if m["role"] == "method"]
                if actual and actual == expected:
                    schema = dict(ancestor=root, parent=parent, derived=owner,
                                  inherited=inherited, methods=actual, table=table["table"])
                    for key in (owner, root):
                        if key not in candidates:
                            candidates[key] = schema
                        elif candidates[key] != schema:
                            candidates[key] = None
    return {k: v for k, v in candidates.items() if v}


def inherited_methods(types, schema):
    # Only the no-return-type part of an imported virtual is present in the
    # Itanium name. A void prototype is a slot hypothesis for uncalled
    # imports. Never use it to type a call or to certify the receiver.
    for abi in schema["inherited"]:
        parameters = ", ".join(types.imported_type(p) for p in abi["parameters"])
        suffix = (" const" if abi["cv"] & 1 else "") + (" volatile" if abi["cv"] & 2 else "")
        suffix += {0: "", 1: " &", 2: " &&"}[abi["ref"]]
        yield f'virtual void {abi["name"][-1]}({parameters}){suffix};'


def _ordered(types, methods, bslot, root, parent, owner, table):
    """Resolve overrides interspersed among inherited slots.

    This is a candidate for a single primary address point. Pre-destructor
    slots must be represented in the earliest class. The intermediate
    class declares the rest, including pure slots overridden in the leaf.
    """
    ancestor = types.nodes[root]
    mid = types.nodes[parent]
    leaf = types.nodes[owner]
    if (not methods or any(n["bases"] or n["members"] or n["size"] for n in (ancestor, mid))
            or leaf["members"] or leaf["size"] < 8 or leaf["size"] % 8
            or not all(v["role"] == "destructor" for v in ancestor["virtualMethods"])):
        return
    rows, known = {}, set()
    for entry, fn in methods:
        name, idx = entry["symbol"], entry["slot"]
        abi = types.import_abi(name)
        if not abi or not abi["name"] or abi["result"] or name in known:
            return
        scope = fn.get("memberOf") if fn else parent
        if (scope not in (owner, parent) or scope == owner and idx < bslot
                or "::".join(abi["name"][:-1]) != types.nodes[scope]["qualified"]):
            return
        if fn:
            sig = fn.get("signature") or {}
            if (sig.get("role") != "method" or sig.get("variadic") or not sig.get("parameters")
                    or not sig["parameters"][0]["artificial"]
                    or not any(m["linkage"] == name for m in types.nodes[scope]["virtualMethods"])):
                return
        rows[idx] = (entry, scope, abi)
        known.add(name)
    if not all(m["linkage"] in known for n in (mid, leaf) for m in n["virtualMethods"]
               if m["role"] == "method"):
        return
    return dict(ancestor=root, parent=parent, derived=owner, ordered=rows,
                methods=known, destructor=bslot, table=table["table"])


def _suffix(abi):
    cv = (" const" if abi["cv"] & 1 else "") + (" volatile" if abi["cv"] & 2 else "")
    return cv + {0: "", 1: " &", 2: " &&"}[abi["ref"]]


def _slot_type(types, props, tree, dependent, local):
    """Forward-declare incomplete types used only in a method declaration."""
    from dwarf_header_gen import wrapped
    from synthesis.elf_types import Unsupported, require, scoped

    try:
        return types.imported_type(tree)
    except Unsupported:
        pass
    if tree[0] == "PointerType":
        return _slot_type(types, props, tree[1], dependent, local) + " *"
    if tree[0] == "QualType":
        base = _slot_type(types, props, tree[1], dependent, local)
        return base + "".join(s for bit, s in ((1, " const"), (2, " volatile")) if tree[2] & bit)
    if tree[0] == "NameWithTemplateArgs":
        path = itanium.qualified(tree[1])
        require(path and tree[2][0] == "TemplateArgs" and not tree[2][2], "virtual-template-argument")
        args = [_slot_type(types, props, t, dependent, local) for t in tree[2][1]]
        name = "::".join(path) + "<" + ", ".join(args) + ">"
        require(name in types.names.values(), "unresolved-virtual-template")
        return "::" + name
    path = itanium.qualified(tree)
    require(scoped(path) and path[0] != "std" and len(types.paths.get(path, ())) <= 1,
            "unknown-virtual-type")
    tag = "struct " + path[-1] + ";"
    if path in types.paths:
        key, = types.paths[path]
        node = types.nodes[key]
        if node["tag"] == "DW_TAG_enumeration_type":
            spec = node.get("underlying")
            require(spec and spec.get("encoding") in (5, 6, 7, 8) and spec["size"] == node["size"],
                    "incomplete-virtual-enum")
            decl = "enum class" if node["scoped"] else "enum"
            tag = f'{decl} {path[-1]} : {types.spell(spec, props)};'
        else:
            require(node["tag"] in ("DW_TAG_structure_type", "DW_TAG_class_type"), "unusual-virtual-tag")
        if enclosing := node.get("enclosingRecord"):
            require(enclosing not in types.visible and types.paths.get(path[:-1]) == [enclosing]
                    and path[:-2] in types.namespaces, "unknown-virtual-enclosing")
            props.declare(path[:-1], tag)
            if path[:-1] != local:
                dependent.add(path[:-1])
            return "::" + "::".join(path)
    require(path[:-1] in types.namespaces, "ambiguous-virtual-namespace")
    props.forwards.append(wrapped(path[:-1], tag))
    return "::" + "::".join(path)


def callback(types, props, tree, dependent, local):
    """A complete pointer-to-function spelling from the ABI declarator."""
    from synthesis.elf_types import require
    require(tree[0] == "PointerType" and tree[1][0] == "FunctionType"
            and not any(tree[1][3:]), "unsupported-callback-qualifiers")
    ret = _slot_type(types, props, tree[1][1], dependent, local)
    args = [_slot_type(types, props, p, dependent, local) for p in tree[1][2]]
    return f'{ret} (*)({", ".join(args) or "void"})'


def primary(fn, schema):
    """Assemble declarations once in ELF slot order, even for a partial TU."""
    from synthesis.elf_layout import path_of
    from synthesis.elf_types import require

    types, props = fn.types, fn.props
    root, parent, owner = [schema[k] for k in ("ancestor", "parent", "derived")]
    first, mid = [path_of(types.nodes[k], external=True) for k in (root, parent)]
    dependencies, initial, early, ordered = set(), set(), [], []
    for idx, (entry, scope, abi) in schema["ordered"].items():
        if entry["target"]:
            sig = types.nodes[entry["target"]]["signature"]
            result = types.spell(sig["result"], props)
            parameters = [types.spell(p, props) for p in sig["parameters"] if not p["artificial"]]
        else:
            result = "void"
            if tree := schema.get("results", {}).get(idx):
                if tree[0] == "PointerType":
                    early_slot = idx < schema["destructor"]
                    host = first if early_slot else mid
                    spelling = callback(types, props, tree, initial if early_slot else dependencies, host)
                    result = f"so2src_result_{idx}"
                    props.declare(host, f"using {result} = {spelling};")
                else:
                    result = types.imported_type(tree)
            parameters = [_slot_type(types, props, t, dependencies, mid) for t in abi["parameters"]]
        require(len(parameters) == len(abi["parameters"]), "virtual-parameter-count")
        line = f'virtual {result} {abi["name"][-1]}({", ".join(parameters) or "void"}){_suffix(abi)}'
        if idx < schema["destructor"]:
            early.append(line + " = 0;")
        if scope == owner:
            # A declaration must survive even when its definition has not
            # been recovered. Deleting it makes a concrete leaf abstract,
            # changing the compiler-generated deleting destructor.
            props.declare(path_of(types.nodes[owner]), line + ";")
        ordered.append(line + (" = 0;" if scope == owner else ";"))
    early.append(f"virtual inline ~{first[-1]}();")
    width = types.nodes[owner]["size"]
    for path, base, slots, deps, size in [(first, None, early, initial, 8), (mid, first, ordered, dependencies, width)]:
        fields = [f"{path[-1]}() = delete;", f"{path[-1]}(const {path[-1]}&) = delete;"]
        if size > 8:
            fields.append(f"unsigned char so2src_base_region[{size - 8}];")
        props.layouts[path] = dict(
            parent=base, inheritance=" : public ::" + "::".join(base) if base else "",
            fields=fields, checks=[], slots=slots, dependencies=deps,
            notes=["// Primary address point inferred from the relocation order.",
                   "// Base extent and return types of unconsumed imports remain hypotheses."])
        if size > 8:
            props.layouts[path].update(region=(8, size), prefix=fields[:-1])
    return mid, width


def load(state, base, offset):
    """Keep the receiver identity on both vptr and slot loads."""
    from synthesis.elf_expressions import Value

    if base.kind == "pointer" and not offset and base.text == "this" and base.spec:
        key = base.spec.get("record")
        schema = state.fn.types.virtuals.get(key)
        if schema and schema.get("ordered") and key == schema["parent"] == state.fn.owner:
            return Value(base.text, 8, "vptr", spec=dict(receiver=base, key=key))
    if base.kind == "vptr" and offset >= 0 and not offset % 8:
        schema = state.fn.types.virtuals[base.spec["key"]]
        if offset // 8 in schema["ordered"]:
            return Value(base.text, 8, "virtual-slot", spec=dict(base.spec, index=offset // 8))


def _matches(tree, spec):
    """Compare Itanium nodes with canonical DWARF modifiers, not C++ spellings."""
    from synthesis.elf_types import canonical

    mods = canonical(spec)
    while tree[0] in ("PointerType", "QualType"):
        if tree[0] == "PointerType":
            if not mods or mods.pop(0) != "pointer_type":
                return False
        else:
            cv = set()
            while mods and mods[0] in ("const_type", "volatile_type"):
                cv.add(mods.pop(0))
            if (int("const_type" in cv) | (2 * int("volatile_type" in cv))) != tree[2]:
                return False
        tree = tree[1]
    return not mods and not spec.get("record") and tree == ["NameType", spec["name"]]


def dispatch(state, ins, tail):
    """Recover an indirect call only with the slot's original implicit object."""
    from forensics.constraints import ARGS
    from iced_x86 import FlowControl, OpKind
    from synthesis.elf_expressions import displacement
    from synthesis.elf_types import is_void, require

    if not tail or ins.flow_control != FlowControl.INDIRECT_BRANCH:
        return False
    reg = ins.op0_register if ins.op0_kind == OpKind.REGISTER else ins.memory_base
    operand = state.regs.get(reg)
    if not operand:
        return False
    if ins.op0_kind == OpKind.MEMORY:
        if operand.kind != "vptr" or ins.memory_index or ins.segment_prefix:
            return False
        operand = load(state, operand, displacement(ins))
    if not operand or operand.kind != "virtual-slot":
        return False
    fn = state.fn
    receiver = operand.spec["receiver"]
    schema = fn.types.virtuals[operand.spec["key"]]
    entry, owner, abi = schema["ordered"][operand.spec["index"]]
    require(owner == fn.owner and not entry["target"] and state.get(ARGS[0]) == receiver and is_void(fn.result)
            and not abi["ref"] and len(abi["parameters"]) < len(ARGS), "unknown-virtual-call")
    primary(fn, schema)
    args = []
    for reg, arg in zip(ARGS[1:], abi["parameters"]):
        val = state.get(reg)
        require(arg[0] in ("NameType", "PointerType") and val.spec and val.kind in ("number", "pointer"),
                "unknown-virtual-argument")
        require(_matches(arg, val.spec), "virtual-argument-type")
        args.append(val.text)
    state.body.append(f'({receiver.text})->{abi["name"][-1]}({", ".join(args)});')
    state.finished = True
    return True
