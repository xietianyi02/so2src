"""Try typed C++ initializers for scalar writes hidden by whole-record bit casts."""

from collections import Counter, defaultdict, deque
import re

from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, MemorySizeExt, Mnemonic, OpKind, Register

from init_evidence import IMMEDIATES, collect
from initializer_alignment import _variables
from clang_frontend import extent
from source_batches import parse
from source_safety import walk

UNSIGNED = {1: "unsigned char", 2: "unsigned short", 4: "unsigned int", 8: "unsigned long long"}


INTEGER_WIDTHS = {k: i for i, types in (
    (1, ("char", "signed char", "unsigned char")),
    (2, ("short", "unsigned short")),
    (4, ("int", "unsigned int")),
    (8, ("long", "unsigned long", "long long", "unsigned long long")),
) for k in types}


def _stack_pair(window, rodata):
    """Match an aligned 16-byte copy or two 64-bit stores to the same stack slot."""
    if len(window) != 2:
        return
    a, b = window
    if b.op0_kind != OpKind.MEMORY or b.memory_base != Register.RBP or b.memory_index != Register.NONE:
        return
    if (a.mnemonic == b.mnemonic == Mnemonic.MOV and a.op0_kind == OpKind.MEMORY
            and a.memory_base == Register.RBP and a.memory_index == Register.NONE
            and a.memory_displacement + 8 == b.memory_displacement
            and all(x.op1_kind in IMMEDIATES and MemorySizeExt.size(x.memory_size) == 8 for x in window)):
        return 8, (a.immediate(1), b.immediate(1))
    if (rodata and a.mnemonic == b.mnemonic and a.mnemonic in (Mnemonic.MOVAPS, Mnemonic.MOVDQA)
            and a.is_ip_rel_memory_operand and a.op0_kind == b.op1_kind == OpKind.REGISTER
            and a.op0_register == b.op1_register and MemorySizeExt.size(a.memory_size) == 16):
        start = a.ip_rel_memory_address - rodata[0]
        if 0 <= start <= len(rodata[1]) - 16:
            return 16, tuple(int.from_bytes(rodata[1][k:k+8], "little") for k in (start, start + 8))


def evidence(path):
    functions, records, stack = [], {}, {}
    globals_, stack_pairs, params = {}, {}, {}
    with path.open("rb") as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name(".symtab")
        if not table or elf["e_machine"] != "EM_X86_64":
            return {}, {}, {}, {}
        section = elf.get_section_by_name(".rodata")
        rodata = (section["sh_addr"], section.data()) if section else None
        names = Counter(s.name for s in table.iter_symbols())
        for s in table.iter_symbols():
            idx, name, size = s["st_shndx"], s.name, s["st_size"]
            if not isinstance(idx, int) or idx >= elf.num_sections() or not size or names[name] != 1:
                continue
            addr = s["st_value"]
            if (s["st_info"]["type"] == "STT_OBJECT" and s["st_info"]["bind"] == "STB_GLOBAL"
                    and size in UNSIGNED and elf.get_section(idx).name in (".data", ".bss")):
                section = elf.get_section(idx)
                if section["sh_addr"] <= addr <= section["sh_addr"] + section["sh_size"] - size:
                    globals_[name] = section.name, size
            if (s["st_info"]["type"] == "STT_OBJECT" and s["st_info"]["bind"] == "STB_LOCAL"
                    and size <= 64 and elf.get_section(idx).name == ".bss"):
                records[name] = addr, size
            if not (s["st_info"]["type"] == "STT_FUNC" and name.startswith("_GLOBAL__sub_I_")):
                continue
            functions.append(dict(name=name, address=addr, size=size))
            section = elf.get_section(idx)
            off = addr - section["sh_addr"]
            stores = defaultdict(list)
            window = deque(maxlen=2)
            for x in Decoder(64, section.data()[off:off + size], ip=addr):
                window.append(x)
                if x.op0_kind == OpKind.MEMORY and (pair := _stack_pair(window, rodata)):
                    stack_pairs[x.ip] = pair
                if (x.mnemonic == Mnemonic.MOV and x.op0_kind == OpKind.MEMORY
                        and x.memory_base == Register.RBP and x.memory_index == Register.NONE
                        and x.op1_kind in IMMEDIATES and x.immediate(1) == 0):
                    stores[x.memory_displacement].append(MemorySizeExt.size(x.memory_size))
            stack[name] = {k: v[0] for k, v in stores.items() if len(v) == 1}
    result = {}
    for fn in collect(path, functions)["initializers"].values() if functions else ():
        writes = defaultdict(list)
        events = fn["events"]
        for i, event in enumerate(events):
            if i and isinstance(target := event.get("call"), dict) and (args := event.get("args")):
                callee = target.get("got") or target.get("plt")
                owner = args[0] if isinstance(args[0], dict) else {}
                key = owner.get("symbol")
                pair = stack_pairs.get(events[i-1]["pc"])
                if key and pair and callee and owner.get("displacement") == 0 and len(args) >= 3:
                    params[key] = (callee, args[2], *pair) if key not in params else None
            dest = event.get("write") or {}
            symbol = dest.get("symbol")
            globals_.pop(symbol, None)
            if dest.get("section") == ".bss" and symbol in records:
                writes[symbol].append((dest["displacement"], event["width"], event["value"]))
        for name, items in writes.items():
            result[name] = (*records[name], items) if name not in result else None
    return result, stack, globals_, params


def _number(s):
    if s in ("false", "{}"):
        return 0
    if m := re.fullmatch(r"UINT(8|16|32|64)_MAX", s):
        return (1 << int(m[1])) - 1
    if m := re.fullmatch(r"(0x[0-9a-f]+|0|[1-9][0-9]*)[ul]*", s, re.I):
        return int(m[1], 0)


def _layout(address, size, writes, members):
    # A merged 64-bit store to a 4-aligned record need not denote a 64-bit field.
    limit = min(8, (size | address) & -(size | address))
    fields, assignments, end = [], {}, 0
    for j, (off, width, _) in enumerate(sorted(writes)):
        if width not in UNSIGNED or off < end or off + width > size:
            return
        unit = min(width, (address + off) & -(address + off))
        if unit < width // 2:
            return
        assignments[off] = []
        for k in range(0, width, unit):
            here = off + k
            align = next((a for a in (1, 2, 4, 8) if a <= limit and (end + a - 1) // a * a == here), None)
            if not align:
                return
            name = "field_" + str(here)
            if len(fields) < len(members):
                hint = members[len(fields)]
                if hint and not re.fullmatch(r"(?:opaque_.*|arg\d+|field_\d+)", hint):
                    name = hint
            prefix = f"alignas({align}) " if align > 1 else ""
            fields.append(f"    {prefix}{UNSIGNED[unit]} {name};")
            assignments[off].append(f"        {name} = arg{j}" + (f" >> {8*k}" if k else "") + ";")
            end = here + unit
    if (end + limit - 1) // limit * limit != size:
        return
    return limit, fields, [line for off, _, _ in writes for line in assignments[off]]


def _record(var, decl, old, new, records, tags):
    """Constants must be present in the draft, in field order. Never import a memory image."""
    address, size, writes = old
    placed, count, actual = new
    if (size != count or len(writes) > 8 or not writes or any(type(v) != int for _, _, v in writes)
            or len(set(a for a, _, _ in writes)) != len(writes)
            or not ([w[:2] for w in writes] != [w[:2] for w in actual]
                    or placed != address and address % max(w for _, w, _ in writes))):
        return
    if (var.get("isReferenced") or var.get("constexpr") or not var["type"]["qualType"].startswith("const ")
            or not re.fullmatch(rb"__attribute__\s*\(\(used\)\)\s*static\s+const\s+[\w:]+\s+", decl.parent.text[
                :decl.start_byte - decl.parent.start_byte]) or len(decl.parent.children_by_field_name("declarator")) != 1):
        return
    value = decl.child_by_field_name("value")
    if not value or value.type != "call_expression":
        return
    # Only a side-effect-free aggregate bit cast expanded by the frontend.
    stack, kinds = [var], set()
    while stack:
        n = stack.pop()
        if n.get("kind") == "CallExpr":
            callee = n.get("inner", [{}])[0]
            while callee.get("kind") == "ImplicitCastExpr":
                callee = callee["inner"][0]
            if callee.get("referencedDecl", {}).get("name") != "__builtin_memcpy":
                return
        if n.get("kind") in ("CXXMemberCallExpr", "CXXThrowExpr", "BinaryOperator", "CXXNewExpr",
                              "CXXDeleteExpr", "CompoundAssignOperator", "AtomicExpr"):
            return
        kinds.add(n.get("kind"))
        stack.extend(n.get("inner", ()))
    if "BuiltinBitCastExpr" not in kinds or "LambdaExpr" not in kinds:
        return
    args = value.child_by_field_name("arguments")
    if not args:
        return
    inputs = [n.text.decode() for n in args.named_children][2:]
    values = [_number(t) for t in inputs]
    ordered = sorted(writes)
    if (values[:len(writes)] != [v for _, _, v in ordered] or any(v != 0 for v in values[len(writes):])
            or any(v < 0 or v >= 1 << (w * 8) for _, w, v in ordered)):
        return
    typ = var["type"]["qualType"].split("::")[-1].removeprefix("const ")
    if not re.fullmatch(r"[a-zA-Z_]\w*", typ, re.ASCII):
        return
    record = records.get(typ) or {}
    members = [f.get("name") for f in record.get("inner", ()) if f.get("kind") == "FieldDecl"]
    shape = _layout(address, size, writes, members)
    if not shape:
        return
    align, fields, stores = shape
    definition = (decl.parent.parent.start_byte, typ, size, align, tuple(fields), tuple(stores))
    tag = tags.get(definition, "so2src_fields_" + typ + "_" + str(len(tags)))
    parameters = ", ".join(f"{UNSIGNED[w]} arg{i}" for i, (_, w, _) in enumerate(ordered))
    args = ", ".join(inputs[:len(ordered)])
    declaration = f'__attribute__((used)) static const {tag} {var["name"]}({args});'
    if definition in tags:
        return declaration.encode()
    tags[definition] = tag
    return "\n".join([
        "namespace {",
        f"struct __attribute__((packed, aligned({align}))) {tag} {{", *fields,
        f"    explicit {tag}({parameters}) {{", *stores, "    }", "};",
        f'static_assert(sizeof({tag}) == {size}, "record size");',
        "}", declaration,
    ]).encode()


def _arguments(node, records, widths):
    """Restore member-wise initialization only for proven opaque tail padding."""
    if node.type != "compound_literal_expression" or node.parent.type != "argument_list":
        return
    if len(node.named_children) != 2 or node.named_children[0].type != "type_identifier":
        return
    typ, args = node.named_children
    record = records.get(typ.text.decode()) or {}
    if not record.get("definitionData", {}).get("isPOD") or record.get("bases"):
        return
    fields = [f for f in record.get("inner", ()) if f.get("kind") == "FieldDecl"]
    values = args.named_children
    if (len(fields) != len(values) or len(fields) < 2 or values[-1].text != b"{}"
            or not re.fullmatch(r"opaque_[0-9a-f]+", fields[-1].get("name", ""))
            or fields[-2]["type"]["qualType"] != "bool" or values[-2].text != b"false"
            or any(v.type not in ("identifier", "false", "true", "number_literal") for v in values[:-1])
            or any(not f.get("name") or f.get("isBitfield") for f in fields)):
        return
    tail = re.fullmatch(r"unsigned char\[(\d+)\]", fields[-1]["type"]["qualType"])
    if not tail or (1, 1 + int(tail[1])) not in widths:
        return
    lines = [b"[] {", b"        " + typ.text + b" item;"]
    for f, v in zip(fields[:-1], values[:-1]):
        if v.text == b"item":
            return
        lines.append(b"        item." + f["name"].encode() + b" = " + v.text + b";")
    return b"\n".join([*lines, b"        return item;", b"    }()"])


def _zero_literal(raw, var, size):
    """A mutable ELF scalar in .bss starts at zero. Edit only a literal definition."""
    typ = var["type"]
    if (INTEGER_WIDTHS.get(typ.get("desugaredQualType", typ["qualType"])) != size or var.get("tls")
            or var.get("constexpr") or len(var.get("inner", ())) != 1):
        return
    value = var["inner"][0]
    span = extent(value, var["sourceShift"], len(raw))
    while value.get("kind") == "ImplicitCastExpr" and len(value.get("inner", ())) == 1:
        value = value["inner"][0]
    if value.get("kind") == "UnaryOperator" and value.get("opcode") == "-":
        value = value["inner"][0]
    if (span and value.get("kind") == "IntegerLiteral" and value.get("value") != "0"
            and re.fullmatch(rb"-?\s*(?:0x[\da-f]+|[0-9]+)[ul]*", raw[slice(*span)], re.I)):
        return *span, b"0"


def _aligned_temporary(node, var, records, target):
    """Keep a POD initializer spelled in the draft when the constructor took
    an aligned local pair in the input and a split temporary in the rebuild.
    """
    if var.get("init") != "call" or not var["type"]["qualType"].startswith("const "):
        return
    cls = var["type"]["qualType"][6:]
    if not re.fullmatch(r"[\w:]+", cls) or len(node.named_children) != 2:
        return
    first, second = node.named_children
    match = re.fullmatch(rb"&\s*static_cast\s*<\s*const\s+([\w:]+)\s*&\s*>\s*"
                         rb"\(\s*\1\s*(\{\s*([\w]+)\s*,\s*([\w]+)\s*\})\s*\)", first.text)
    if not match or _number(second.text.decode()) != target[1] or type(target[1]) is not int:
        return
    typ = match[1].decode()
    record = records.get(typ.rsplit("::", 1)[-1]) or {}
    fields = [f for f in record.get("inner", ()) if f.get("kind") == "FieldDecl"]
    if (not record.get("definitionData", {}).get("isPOD") or record.get("bases")
            or record.get("tagUsed") == "union" or len(fields) != 2
            or any(f.get("isBitfield") or f["type"]["qualType"] not in
                   ("unsigned long", "unsigned long long") for f in fields)
            or tuple(_number(match[i].decode()) for i in (3, 4)) != target[3]):
        return
    return (b" = [] {\n    alignas(16) const " + match[1] + b" entry" + match[2] +
            b';\n    static_assert(sizeof(entry) == 16, "pair size");\n    return ' +
            cls.encode() + b"(&entry, " + second.text + b");\n}()")


def trial(folder, project, parts, profile, original, candidate):
    if profile["kind"] not in ("host", "blink") or not any(tu["language"] == "c++" for tu in project):
        return
    before, lhs, old_globals, old_params = evidence(original)
    after, rhs, new_globals, new_params = evidence(candidate)
    zero = {n: size for n, (section, size) in old_globals.items()
            if section == ".bss" and new_globals.get(n) == (".data", size)}
    paired = {n: a for n, a in old_params.items() if a and (b := new_params.get(n))
              and a[:2] == b[:2] and a[2] == 16 and b[2] == 8 and a[3] == b[3]}
    names = {n for n in before.keys() & after.keys() if before[n] and after[n] and before[n] != after[n]}
    widths = [(lhs[name][off], rhs[name][off]) for name in lhs.keys() & rhs.keys()
              for off in lhs[name].keys() & rhs[name].keys() if lhs[name][off] < rhs[name][off]]
    result = list(parts)
    for i, (tu, body) in enumerate(zip(project, parts, strict=True)):
        if tu["language"] != "c++" or not (names or widths or zero or paired):
            continue
        raw = body.encode()
        records, tags = {}, {}
        globals_ = {}
        variables = _variables(folder, tu, raw, profile, records=records, globals_=globals_)
        edits, tails = [], []
        for var in globals_.values():
            size = zero.get(var["mangledName"])
            if size and (edit := _zero_literal(raw, var, size)):
                edits.append(edit)
        for node in walk(parse(body, "c++")):
            if (node.type != "init_declarator" or node.parent.type != "declaration"
                    or node.parent.parent.type not in ("translation_unit", "declaration_list")):
                continue
            var = variables.get(node.start_byte)
            if not var:
                continue
            value = node.child_by_field_name("value")
            if value and value.type == "argument_list" and var["mangledName"] in paired:
                aligned = _aligned_temporary(value, var, records, paired[var["mangledName"]])
                if aligned:
                    edits.append((value.start_byte, value.end_byte, aligned))
                    continue
            if widths and value and value.type == "argument_list":
                for arg in value.named_children:
                    if edit := _arguments(arg, records, widths):
                        tails.append((arg.start_byte, arg.end_byte, edit))
            if var["mangledName"] not in names:
                continue
            name = var["mangledName"]
            replacement = _record(var, node, before[name], after[name], records, tags)
            if replacement:
                edits.append((node.parent.start_byte, node.parent.end_byte, replacement))
        if len(project) == 1 and len(tails) == len(widths):
            edits.extend(tails)
        for start, end, text in sorted(edits, reverse=True):
            raw = raw[:start] + text + raw[end:]
        result[i] = raw.decode()
    if result != parts:
        return result
