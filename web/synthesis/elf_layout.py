"""Typed member paths for accesses observed in an original ELF.

The offsets used here are always relative to a known object, not to a
particular binary layout. Unknown slots can hold space for a later member,
but cannot be read, passed by value or used to construct an object.
"""

from forensics import itanium
from synthesis import elf_virtuals
from synthesis.elf_types import Unsupported, canonical, ident, require, scoped


RECORDS = {"DW_TAG_class_type", "DW_TAG_structure_type"}


def members(node):
    result = []
    for field in node.get("members", ()):
        offset = field["byteOffset"]
        require(type(offset) is int and offset >= 0 and field.get("bits") is None
                and not field.get("artificial"), "nonordinary-member")
        result.append(field)
    return sorted(result, key=lambda field: field["byteOffset"])


def path_of(node, *, external=False):
    path = tuple(node["qualified"].split("::"))
    require(scoped(path) and path[:-1] == tuple(node["namespace"]) and path[0] != "std"
            and (node["origin"] == "project" or external and node["origin"] == "unknown")
            and node["tag"] in RECORDS, "unavailable-record-name")
    return path


def parent_view(fn, record, start):
    """A derived field gives an upper bound on the nonvirtual base subobject.

    A real base definition takes precedence. Where only the single dynamic
    base is known, keep inheritance and the implicit virtual pointer. This
    is a speculative layout for compilation only. It neither certifies the
    base size nor permits reads from that region.
    """
    bases = record["bases"]
    if not bases:
        require(not record["virtualMethods"], "unknown-virtual-layout")
        return None, 0
    require(len(bases) == 1, "multiple-bases")
    base, = bases
    require(base["offset"] == 0 and not base["virtual"], "unsupported-base")
    key = base["type"]["record"]
    root = fn.types.nodes[key]
    path = path_of(root, external=True)
    if key in fn.types.names:
        width = require(root.get("size"), "unknown-base-size")
        require(width <= start, "base-tail-reused")
        return path, width
    relocations = fn.types.nodes.get("abi:relocations", {}).get("symbols", {})
    has_rtti = any(tree[0] == "SpecialName" and name.startswith("_ZTI")
                   and itanium.qualified(tree[2]) == path for name, tree in relocations.items())
    require(has_rtti and not root["size"] and 8 <= start <= 65536 and not start % 8
            and fn.types.paths.get(path) == [key] and not root["members"] and not root["bases"]
            and any(v["role"] == "destructor" and not v["deleted"] for v in record["virtualMethods"]),
            "unsupported-base-layout")
    leaf = path[-1]
    fields = [f"{leaf}() = delete;", f"{leaf}(const {leaf}&) = delete;"]
    grandparent, inheritance = None, ""
    if schema := fn.types.virtuals.get(fn.owner):
        require(key == schema["parent"], "ambiguous-virtual-owner")
        if schema.get("ordered"):
            return elf_virtuals.primary(fn, schema)
        grandparent = path_of(fn.types.nodes[schema["ancestor"]], external=True)
        inheritance = " : public ::" + "::".join(grandparent)
        fn.props.declare(grandparent, f"virtual inline ~{grandparent[-1]}();")
        fields.append("// Virtual slots from ELF. Return types of uncalled imports remain unknown.")
        fields.extend(elf_virtuals.inherited_methods(fn.types, schema))
    else:
        fields.append(f"virtual ~{leaf}();")
    if start > 8:
        fields.append(f"unsigned char so2src_base_region[{start - 8}];")
    fn.props.layouts[path] = dict(
        parent=grandparent, inheritance=inheritance, fields=fields, checks=[],
        notes=["// Candidate base extent constrained by the derived record.",
               "// The base layout and its tail padding are unproved."],
    )
    return path, start


def field_spelling(fn, item):
    spec = item.get("type")
    if (not spec or not ident(item.get("name")) or not item.get("size")
            or "reference_type" in canonical(spec) or "rvalue_reference_type" in canonical(spec)):
        return None
    width = item["size"]
    if "array_type" in canonical(spec):
        geometry = spec.get("array")
        if not geometry or len(geometry["shape"]) != 1 or geometry["extent"] != width:
            return None
        spec = array_element(spec)
        width = geometry["stride"]
        if "array_type" in canonical(spec) or width * geometry["shape"][0] != item["size"]:
            return None
    if not spec["indirect"] and spec.get("record") and spec["record"] not in fn.types.names:
        return None
    if width != fn.types.width(spec):
        return None
    try:
        return fn.types.spell(spec, fn.props)
    except Unsupported:
        return None


def ensure_record(fn, key):
    types = fn.types
    record = types.nodes[key]
    if key in types.names:
        return
    # A pointer chase may lead to another record in the same CU. Require
    # its own extent and every accessed field, even for a non-receiver.
    require(key not in types.visible and key not in types.surfaces
            and record.get("cu") == types.tu.get("cuOffset")
            and (key == fn.owner and fn.surface or key != fn.owner and not record.get("bases")
                 and not record.get("virtualMethods")), "unavailable-layout")
    path = path_of(record)
    if path in fn.props.layouts:
        return
    total = record.get("size")
    require(record["layout"] == "dwarf-exact" and type(total) is int and 0 < total <= 1 << 20,
            "incomplete-receiver-layout")
    entries = members(record)
    require(entries or record["bases"], "no-instance-fields")
    parent, cursor = parent_view(fn, record, entries[0]["byteOffset"] if entries else total)
    inheritance = " : public ::" + "::".join(parent) if parent else ""
    name = path[-1]
    checks = [f'static_assert(sizeof({name}) == {total}, "class extent");']
    fields = [f"{name}() = delete;", f"{name}(const {name}&) = delete;",
              f"{name}& operator=(const {name}&) = delete;"]
    used = set()

    def reserve(start, stop):
        if stop > start:
            slot = f"so2src_reserved_{start:x}"
            fields.append(f"unsigned char {slot}[{stop-start}]; /* Opaque Span */")
            checks.append(f'static_assert(__builtin_offsetof({name}, {slot}) == {start}, "reserved start");')
            checks.append(f'static_assert(sizeof({name}::{slot}) == {stop-start}, "reserved span");')

    for i, member in enumerate(entries):
        start = member["byteOffset"]
        end = entries[i+1]["byteOffset"] if i+1 < len(entries) else total
        require(cursor <= start < end <= total, "overlapping-fields")
        reserve(cursor, start)
        typename = field_spelling(fn, member)
        if typename:
            field = member["name"]
            require(field not in used and start + member["size"] <= end, "ambiguous-member")
            used.add(field)
            geometry = member["type"].get("array")
            suffix = f'[{geometry["shape"][0]}]' if geometry else ""
            fields.append(f"{typename} {field}{suffix};")
            checks.append(f'static_assert(__builtin_offsetof({name}, {field}) == {start}, "member offset");')
            checks.append(f'static_assert(sizeof({name}::{field}) == {member["size"]}, "member extent");')
            cursor = start + member["size"]
        else:
            reserve(start, end)
            cursor = end
    reserve(cursor, total)
    fn.props.layouts[path] = dict(parent=parent, inheritance=inheritance, fields=fields,
                                  checks=checks, notes=["// DWARF member offsets. Reserved contents are opaque."])


def receiver_address(fn, base, offset):
    """Take the address of an existing, incomplete member, never form its value.

    A concrete enclosing record, a named subobject DIE and the next field
    bound this address. The reserved width is not the incomplete type's
    sizeof. Its only allowed consumer is a matching imported method.
    """
    from synthesis.elf_expressions import Value

    spec = base.spec or {}
    key = spec.get("record")
    node = fn.types.nodes.get(key, {})
    if (not key or key in fn.types.visible or key in fn.types.surfaces or not offset
            or canonical(spec) != ["pointer_type"] or node.get("layout") != "dwarf-exact"
            or node["tag"] not in RECORDS or node["bases"] or node["virtualMethods"]):
        return
    fields = members(node)
    options = [(a, b) for a, b in zip(fields, fields[1:]) if a["byteOffset"] == offset and not a["size"]]
    if len(options) != 1:
        return
    field, next_field = options[0]
    target = field["type"]
    record = target.get("record")
    sub = fn.types.nodes.get(record)
    if (not sub or sub["tag"] not in RECORDS or sub["layout"] != "unknown" or target["indirect"]
            or canonical(target) or not ident(field["name"]) or not offset < next_field["byteOffset"]
            or record in fn.types.visible or record in fn.types.surfaces):
        return
    path = path_of(sub, external=True)
    if (fn.types.paths.get(path) != [record] or path[:-1] not in fn.types.namespaces
            or sub["cu"] != node["cu"]):
        return
    ensure_record(fn, key)
    pointee = dict(target, indirect=True, modifiers=["pointer_type", *target["modifiers"]])
    typ = fn.types.spell(pointee, fn.props)
    slot = f"({base.text})->so2src_reserved_{offset:x}"
    return Value(f"static_cast<{typ}>(static_cast<void *>({slot}))", 8, "receiver-address", spec=pointee)


def integer_object(types, spec, seen=()):
    """Only a fully classified single INTEGER eightbyte in the SysV ABI."""
    key = spec.get("record")
    if "array_type" in canonical(spec):
        return False
    if types.simple(spec):
        return True
    if not key or key in seen or key not in types.nodes or not seen and key not in types.names:
        return False
    node = types.nodes[key]
    if (node["tag"] not in RECORDS | {"DW_TAG_union_type"} or node["size"] not in (1, 2, 4, 8)
            or node["callingConvention"] == 4 or node["virtualMethods"]
            or node["layout"] != "dwarf-exact"):
        return False
    if not node["bases"] and not node["members"]:
        # Empty bases need no register class. An entire empty argument,
        # however, does not occupy the normal integer slot.
        return bool(seen) and node["size"] == 1
    for base in node["bases"]:
        width = types.width(base["type"])
        offset = base["offset"]
        if (base["virtual"] or type(offset) is not int or offset < 0 or not width
                or offset + width > node["size"] or offset % width
                or not integer_object(types, base["type"], (*seen, key))):
            return False
    for f in node["members"]:
        item = f.get("type")
        if not item or not f.get("size") or not integer_object(types, item, (*seen, key)):
            return False
        if f["bits"] is not None:
            if (not types.simple(item) or item["indirect"] or type(f["bitOffset"]) is not int
                    or not 0 < f["bits"] <= 8 * f["size"] or f["bitOffset"] < 0
                    or f["bitOffset"] + f["bits"] > 8 * node["size"]):
                return False
        elif (type(f["byteOffset"]) is not int or f["byteOffset"] < 0 or f["byteOffset"] % f["size"]
              or f["byteOffset"] + f["size"] > node["size"]):
            return False
    return True


def integral_representation(types, spec, seen=()):
    """Reject pointer or opaque subobjects before constructing a value from bits."""
    if spec.get("indirect") or canonical(spec):
        return False
    if not (key := spec.get("record")):
        return spec.get("encoding") in (5, 6, 7, 8)
    if key in seen or not (record := types.nodes.get(key)):
        return False
    if record["tag"] == "DW_TAG_enumeration_type":
        return (record.get("underlying") or {}).get("encoding") in (5, 6, 7, 8)
    return (record["layout"] == "dwarf-exact" and not record["virtualMethods"]
            and all(integral_representation(types, sub["type"], (*seen, key))
                    for sub in (*record["members"], *record["bases"])))


def array_element(spec):
    geometry = spec.get("array")
    require(geometry and len(geometry["shape"]) == 1 and canonical(spec)[0] == "array_type",
            "unresolved-array-element")
    modifiers = spec["modifiers"]
    result = dict(spec, modifiers=modifiers[modifiers.index("array_type")+1:])
    result.pop("array")
    return result


def empty_base(types, node, seen=()):
    """Empty base optimization is transitive through stateless policy bases."""
    if (not node or node["id"] in seen or node["layout"] != "dwarf-exact" or node.get("size") != 1
            or node["members"] or node["virtualMethods"]):
        return False
    return all(not base["virtual"] and empty_base(types, types.nodes.get(base["type"].get("record")),
                                                  (*seen, node["id"])) for base in node["bases"])


def subobject(node, types, offset):
    """Resolve one non-overlapping member or nonvirtual base, excluding empty bases."""
    options = [(f, None) for f in members(node) if f["size"]
               and f["byteOffset"] <= offset < f["byteOffset"] + f["size"]]
    for base in node["bases"]:
        if base["virtual"] or type(base["offset"]) is not int:
            raise Unsupported("dynamic-base")
        parent = types.nodes.get(base["type"].get("record"))
        if parent and parent.get("size") and not empty_base(types, parent):
            if base["offset"] <= offset < base["offset"] + parent["size"]:
                options.append((None, base))
    if len(options) != 1:
        raise Unsupported(f'ambiguous-subobject:{node["id"]}+{offset}')
    return options[0]


def member_path(fn, pointer, offset, width, address, *, index=None, scale=1):
    spec = require(pointer.spec, "unknown-object-type")
    expr = f"(*({pointer.text}))"
    require(spec["indirect"] and canonical(spec)[0] == "pointer_type", "unsupported-indirection")
    path = canonical(spec)[1:]
    element = dict(spec, modifiers=path, indirect="pointer_type" in path)
    if fn.types.simple(element):
        # Consume exactly one pointer layer. An indexed slot of T** holds
        # a T*, even when T itself has no available layout.
        stride = fn.types.width(element)
        require(all(k in {"const_type", "volatile_type", "restrict_type", "pointer_type"} for k in path)
                and stride and not offset % stride and (address or width == stride), "partial-scalar-slot")
        position = offset // stride
        if index:
            require(index.kind == "number" and scale == stride
                    and (index.width == 8 or index.zero_upper), "untyped-pointer-index")
            subscript = f"static_cast<long>({index.text})"
            if position:
                subscript += f" + ({position})"
            expr = f"({pointer.text})[{subscript}]"
        elif position:
            expr = f"({pointer.text})[{position}]"
        return expr, element, None
    key = require(spec.get("record"), "untyped-object-pointer")
    bases = []
    for _ in range(32):
        node = fn.types.nodes[key]
        require(node["tag"] in RECORDS and node.get("size") and 0 <= offset < node["size"],
                "unbounded-member-access")
        ensure_record(fn, key)
        if (not index and not bases and not offset and not address and width == node["size"]
                and integer_object(fn.types, dict(spec, indirect=False))):
            value = dict(name=node["qualified"], record=key, indirect=False, modifiers=[])
            return expr, value, None
        field, base = subobject(node, fn.types, offset)
        if base:
            key = base["type"]["record"]
            offset -= base["offset"]
            require(key in fn.types.names, "unrendered-base")
            bases.append(key)
            continue
        spec = field["type"]
        offset -= field["byteOffset"]
        owner = expr
        expr = f'({expr}).{field["name"]}'
        position = None
        if "array" in spec:
            require(field_spelling(fn, field), "missing-array-layout")
            geometry = spec["array"]
            spec = array_element(spec)
            position, offset = divmod(offset, geometry["stride"])
            require(position < geometry["shape"][0] and geometry["stride"] == fn.types.width(spec),
                    "out-of-array")
            if index:
                require(not position and index.kind == "number" and scale == geometry["stride"]
                        and (index.width == 8 or index.zero_upper), "untyped-array-index")
                position = index.text
                index = None
            expr += f"[{position}]"
        else:
            require(field_spelling(fn, field), "untyped-field")
        if index is None and offset == 0 and (address or width == fn.types.width(spec)):
            member = (key, owner, field["name"], tuple(bases), position)
            return expr, spec, member
        require(not spec["indirect"] and spec.get("record"), "partial-scalar-access")
        key = spec["record"]
        bases = [key]
    raise Unsupported("nested-field-limit")
