"""Source-level recovery of complete namespace object stores.

Only data-flow values are used here. Object bytes are never read as an
initializer. A write must belong to the same CU, cover one object exactly,
and agree with its ELF binding and DWARF location, type and extent.
"""
from iced_x86 import Decoder, MemorySizeExt, Mnemonic as M, OpKind

from dwarf_header_gen import wrapped
from synthesis.elf_expressions import literal, scalar
from synthesis.elf_types import canonical, require


def integer_storage(types, key, seen=()):
    """Require a representation made up of integer fields, including bit-fields."""
    node = types.nodes.get(key, {})
    require(node.get("layout") == "dwarf-exact" and node.get("size") in (1, 2, 4, 8)
            and key not in seen and not node["bases"] and not node["virtualMethods"]
            and not node["specialMembers"] and node["members"], "non-integer-storage")
    for m in node["members"]:
        spec = m["type"]
        require(not spec["indirect"] and not canonical(spec) and not m.get("artificial")
                and m["size"] in (1, 2, 4, 8), "unknown-field-storage")
        if child := spec.get("record"):
            integer_storage(types, child, (*seen, key))
        else:
            require(spec.get("encoding") in (5, 6, 7, 8), "unknown-field-encoding")


def object_at(builder, addr, width):
    require(addr and not addr.get("displacement") and width == addr.get("size"), "partial-store")
    symbol = addr.get("symbol")
    var = require(builder.fn.get("objectStores", {}).get(symbol), "unknown-object-store")
    key = var["type"]
    require(var["width"] == width and width in (1, 2, 4, 8), "object-store-extent")
    if key:
        require(builder.types.names.get(key) == var["name"] and builder.types.visible[key]["size"] == width,
                "object-store-layout")
    else:
        require(var.get("encoding") in (5, 6, 7, 8) and var["name"].isascii()
                and all(word.isidentifier() for word in var["name"].split(" ")), "unknown-scalar-store")
    return symbol, var


def check_store(builder, row):
    width = row.get("width")
    sec, off = builder.image.locate(row["pc"])
    ins = Decoder(64, builder.image.data(sec)[off:off + 15], ip=row["pc"]).decode()
    require(ins.mnemonic == M.MOV and ins.op0_kind == OpKind.MEMORY
            and ins.is_ip_rel_memory_operand and MemorySizeExt.size(ins.memory_size) == width
            and not ins.has_lock_prefix, "not-a-full-assignment")
    dest, offset = builder.image.locate(ins.ip_rel_memory_address)
    addr = row["write"]
    require(dest is not None and builder.image.sections[dest].name == addr.get("section")
            and addr.get("offset") == offset, "conflicting-store-address")


def destination(builder, row):
    symbol, var = object_at(builder, row.get("write"), row.get("width"))
    require(symbol not in builder.declared, "repeated-object-store")
    check_store(builder, row)
    return symbol, var


def spelling(var):
    return ("::" if var["type"] else "") + var["name"]


def define(builder, symbol, var, expression):
    qualifier = "const " if var["const"] else ""
    name = var["path"][-1]
    code = (f'__attribute__((used)) static {qualifier}{spelling(var)} '
            f'{name} = {expression};')
    builder.output.append(wrapped(var["path"][:-1], code))
    builder.declared.add(symbol)


def embeds(types, target, source, width, seen=()):
    """True for a complete, same-size subobject at offset zero."""
    n = types.nodes.get(target, {})
    if (target in seen or target not in types.names or n.get("size") != width
            or n.get("layout") != "dwarf-exact"):
        return False
    if target == source:
        return True
    return any(m["bitOffset"] == 0 and not m["bits"] and m["size"] == width
               and not m["type"]["indirect"] and (key := m["type"].get("record"))
               and embeds(types, key, source, width, (*seen, target))
               for m in n.get("members", ()))


def embedded_copy(target, source, expression):
    """Materialize a full-width trivial subobject as its enclosing value."""
    return ("[] {\n"
            f"    using result_type = {target};\n"
            f"    using source_type = {source};\n"
            '    static_assert(__is_trivially_copyable(source_type), "copy source");\n'
            f"    const source_type &value = {expression};\n"
            '    static_assert(__is_trivially_copyable(result_type), "copy target");\n'
            "    result_type result;\n"
            '    static_assert(sizeof(result) == sizeof(value), "object width");\n'
            "    __builtin_memcpy(&result, &value, sizeof(result));\n"
            "    return result;\n"
            "}()")


def assignment(builder, row):
    """One full store, fed by an integer constant or an earlier typed load."""
    require(builder.effects[row["pc"]] == [{row["pc"]}], "grouped-object-store")
    symbol, var = destination(builder, row)
    width = var["width"]
    value = row["value"]
    init = []
    if type(value) is int:
        if var["type"]:
            integer_storage(builder.types, var["type"])
        init.append(f"const {scalar(width)} value = {literal(value, width).text};")
    elif isinstance(value, dict) and value.get("load"):
        source, old = object_at(builder, value["load"], width)
        require(source in builder.declared and old["const"] and old["type"] and var["type"],
                "unavailable-object-load")
        # A whole-object bitwise copy is well-defined for the source
        # type itself or for a union containing that type at offset zero.
        require(embeds(builder.types, var["type"], old["type"], width), "unrelated-object-load")
        expression = embedded_copy(spelling(var), spelling(old), '::' + '::'.join(old["path"]))
        return define(builder, symbol, var, expression)
    else:
        require(False, "unknown-stored-value")
    init.extend([f'using result_type = {spelling(var)};',
                 'static_assert(__is_trivially_copyable(result_type), "copy target");',
                 'result_type result;',
                 'static_assert(sizeof(result) == sizeof(value), "object width");',
                 '__builtin_memcpy(&result, &value, sizeof(result));',
                 'return result;'])
    define(builder, symbol, var, '[] {\n    ' + '\n    '.join(init) + '\n}()')
