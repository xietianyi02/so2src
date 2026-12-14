"""Generate disposable target TU probes. Their .o files never enter object comparison."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
import pypcode
import z3

import obj_verify
import project_layout
from rebuild import digest
import run_metrics
from synthesis.abi_machine import BudgetExceeded, Processor


def special_members(record):
    """Keep overloads separate. The target selects one transfer, verified by relocation."""
    result = {}
    for member in record["specialMembers"]:
        if operation := member["transferKind"]:
            result.setdefault(operation, []).append(member["linkage"])
    return result


def _transfer(prefix, typ, record, members, operation):
    consume = prefix + "_consume"
    produce = prefix + "_produce"
    caller = prefix + "_caller"
    callee = prefix + "_callee"
    result = prefix + "_return"
    arg = f"static_cast<{typ}&&>(*p)" if operation == "move" else "*p"
    direct = record["callingConvention"] == 5
    text = [
        f"void {consume}({typ});",
        f"{typ} {produce}(void);",
        f"unsigned char {callee}({typ} x) {{ return *(const unsigned char *)&x; }}",
        f"void {caller}({typ} *p) {{ {consume}({arg}); }}",
        (f"unsigned char {result}(void) {{ {typ} v = {produce}(); return *(const unsigned char *)&v; }}"
         if direct else f"{typ} {result}(void) {{ return {produce}(); }}"),
    ]
    return text, {"size": record["size"], "direct": direct, "consume": consume, "produce": produce, "caller": caller,
                  "callee": callee, "return": result, "operation": operation, "construction": operation in members,
                  "destruction": "destructor" in members, "members": members}


def _type(spec, records, cpp):
    """Render only types whose complete syntax follows from concrete DIEs."""
    if "record" in spec:
        text = records.get(spec["record"])
        if not text:
            return None
    elif "encoding" in spec:
        text = spec["name"]
        if not text or not text.isascii() or not all(s.isidentifier() for s in text.split(" ")):
            return None
    elif spec["name"] == "void" and "typeRef" not in spec:
        text = "void"
    else:
        return None
    suffix = {"pointer_type": " *", "const_type": " const", "volatile_type": " volatile",
              "restrict_type": " __restrict__", "typedef": ""}
    if cpp:
        suffix.update(reference_type=" &", rvalue_reference_type=" &&")
    for modifier in reversed(spec["modifiers"]):
        if modifier not in suffix:
            return None
        text += suffix[modifier]
    return text


def signatures(graph, functions, records, cpp):
    """C does not encode signatures. Ordinary C++ names also omit return types."""
    names = {"type:{cu:x}:{die:x}".format(**item): item["name"] for item in records}
    unique = {}
    for key in functions:
        signature = graph["entities"]["func:" + key].get("signature")
        if signature:
            name = signature["qualified"]
            unique[name] = unique.get(name, 0) + 1
    for key in functions:
        fn = graph["entities"]["func:" + key]
        signature = fn.get("signature")
        if not signature or signature["role"] != "function" or signature["origin"] != "project":
            continue
        name = signature["qualified"]
        parts = name.split("::")
        if not name.isascii() or not all(s.isidentifier() for s in parts):
            continue
        if fn["name"] != parts[-1] and not (cpp and signature.get("linkage") == fn["name"]
                and signature["namespace"] == parts[:-1] and unique[name] == 1):
            continue
        result = _type(signature["result"], names, cpp)
        params = [_type(p, names, cpp) for p in signature["parameters"]]
        if not result or not all(params) or any(p["artificial"] for p in signature["parameters"]):
            continue
        if signature["variadic"]:
            params.append("...")
        yield key, name, result, ", ".join(params) or "void"


def generate(tu, records, graph, version, functions=(), *, constraints=(), member_declarations=(),
             method_abis=None):
    """Measurements are constants in the target object, not host AST estimates."""
    cpp = tu["language"] == "c++"
    prefix = "so2src_abi_" + version[:16]
    constants, expected, fields, transfers = [], [], [], []
    lines = []
    by_value = {e["from"] for e in graph["edges"] if e["requires"] == "by-value-abi"}
    helpers = []
    # When the type DIE is unavailable the field declaration, width and
    # displacement can still be unique. A minimum never asserts an exact size.
    for i, fact in enumerate(constraints):
        name = fact["qualified"]
        if not all(s.isascii() and s.isidentifier() for s in name.split("::")):
            raise ValueError("unrenderable record identity")
        keyword = {"STRUCT_DECL": "struct", "CLASS_DECL": "class", "UNION_DECL": "union"}[fact["kind"]]
        typ = f"{prefix}_access_{i}"
        lines.append(f"typedef {keyword} {name} {typ};")
        def access(kind, expression, value, member=None, **extra):
            constants.append(expression)
            expected.append(dict(type=fact["record"], name=name, member=member, kind=kind,
                                 expected=value, **extra))
        access("sizeof", f"sizeof({typ})", fact.get("size"), minimum=fact.get("minimum", 1))
        access("alignof", f"__alignof__({typ})", fact.get("alignment"))
        for field, value in sorted(fact["offsets"].items()):
            if not field.isascii() or not field.isidentifier() or type(value) is not int or value < 0:
                raise ValueError("unrenderable field identity")
            access("offsetof", f"__builtin_offsetof({typ}, {field})", value, field)
        for field, width in sorted(fact.get("widths", {}).items()):
            if field not in fact["offsets"]:
                raise ValueError("missing field identity")
            access("field-size", f"sizeof((({typ} *)0)->{field})", width, field)
    for i, item in enumerate(records):
        identifier = "type:{cu:x}:{die:x}".format(**item)
        node = graph["entities"].get(identifier)
        if not node or node["layout"] != "dwarf-exact":
            raise ValueError("missing concrete layout " + identifier)
        typ = f"{prefix}_type_{i}"
        name = item["name"]
        lines.append(f"typedef {name} {typ};")

        def check(kind, expression, value, member=None):
            constants.append(expression)
            expected.append(dict(type=identifier, name=name, member=member, kind=kind, expected=value))

        check("sizeof", f"sizeof({typ})", node["size"])
        check("alignof", f"__alignof__({typ})", node["alignment"] or item.get("alignmentHint"))
        if item["system"]:
            continue
        for j, member in enumerate(node["members"]):
            slot = item.get("opaqueSlot")
            if slot and member["die"] == slot["die"]:
                field = slot["field"]
                check("offsetof", f"__builtin_offsetof({typ}, {field})", member["byteOffset"], field)
                check("opaque-span", f"sizeof({typ}::{field})", slot["width"], field)
                continue
            field = member["name"]
            if member["artificial"] or not field or not field.isascii() or not field.isidentifier():
                continue
            if member["bits"] is None:
                if (not node["virtualMethods"] and not node["bases"] and member["byteOffset"] is not None
                        and not any("reference" in x for x in member["type"]["modifiers"])):
                    check("offsetof", f"__builtin_offsetof({typ}, {field})", member["byteOffset"], field)
                continue
            bits = member["bits"]
            spec = member["type"]
            underlying = spec.get("enumUnderlying") if cpp else None
            encoding = (underlying or spec).get("encoding")
            if (member["bitOffset"] is None or encoding not in (2, 5, 6, 7, 8)
                    or not 0 < bits <= 64):
                raise ValueError("unresolved bitfield " + name + "::" + field)
            load, store = f"p->{field}", "x"
            if underlying:
                enum = f"decltype((({typ} *)0)->{field})"
                integer = f"{prefix}_underlying_{i}_{j}"
                lines.append(f"using {integer} = __underlying_type({enum});")
                check("enum-width", f"sizeof({integer})", underlying["size"], field)
                check("enum-sign", f"({integer}(-1) < {integer}(0))", int(encoding in (5, 6)), field)
                load = f"static_cast<{integer}>({load})"
                store = f"static_cast<{enum}>(x)"
            read = f"{prefix}_read_{i}_{j}"
            write = f"{prefix}_write_{i}_{j}"
            helpers.extend((read, write))
            fields.append(dict(type=identifier, name=name, field=field, read=read, write=write,
                               bits=bits, size=node["size"], signed=encoding in (5, 6),
                               boolean=encoding == 2,
                               offset=member["bitOffset"]))
            lines.extend([f"unsigned long long {read}(const {typ} *p) {{return {load};}}",
                          f"void {write}({typ} *p, unsigned long long x) {{p->{field} = {store};}}"])
        members = special_members(node)
        if not cpp or node["size"] > 16 or identifier not in by_value:
            continue
        if node["callingConvention"] == 4 or members:
            for op in [k for k in ("copy", "move") if k in members] or ["implicit-copy"]:
                text, transfer = _transfer(f"{prefix}_pass_{i}_{len(transfers)}", typ, node, members, op)
                lines.extend(text)
                helpers.extend(transfer[k] for k in ("callee", "caller", "return", "consume", "produce"))
                transfers.append(dict(transfer, type=identifier, name=name))
    for i, (key, name, result, params) in enumerate(signatures(graph, functions, records, cpp)):
        alias = f"{prefix}_signature_{i}"
        lines.append(f"typedef {result} (*{alias})({params});")
        constants.append(f"__is_same(decltype(&::{name}), {alias})" if cpp else
                         f"__builtin_types_compatible_p(__typeof__(&{name}), {alias})")
        expected.append(dict(kind="function-abi", key=key, name=name, expected=1,
                             signature=f"{result} ({params})", evidenceRef=graph["entities"]["func:"+key]["signatureRef"]))
    if cpp and (member_declarations or method_abis):
        owners = {(r["cu"], r["die"]): r["name"] for r in records}
        methods = {(r["cu"], r["die"]): r for r in member_declarations
                   if r["status"] == "proposed" and r["role"] == "method" and not r["deleted"]}
        for i, key in enumerate(functions):
            fn = graph["entities"]["func:" + key]
            sig = fn.get("signature", {})
            decl = sig.get("declaration")
            if not fn.get("memberOf"):
                continue
            method = decl and methods.get((decl["cu"], decl["die"]))
            owner = method and owners.get((method["cu"], method["owner"]))
            if not owner and method_abis and key in method_abis:
                # A declaration-only receiver has no sizeof/alignment evidence.
                # Check the member pointer independently of the record layout.
                method = method_abis[key]
                owner = method["owner"]
            if not owner:
                continue
            # Selecting the exact overload also checks result, cv/ref qualifiers and
            # static vs implicit-object ABI, none of which an ELF name alone proves.
            alias = f"{prefix}_method_{i}"
            pointer = "*" if method["static"] else owner + "::*"
            lines.append(f'typedef {method["result"]} ({pointer}{alias})({method["parameters"]}){method["qualifiers"]};')
            expr = f'static_cast<{alias}>(&{owner}::{method["selector"]})'
            constants.append(f"__is_same(decltype({expr}), {alias})")
            expected.append(dict(kind="member-abi", key=key, type=fn["memberOf"], name=owner,
                                 expected=1, evidenceRef=fn["signatureRef"]))
    data = prefix + "_layout"
    if constants:
        lines.append(f"unsigned long long {data}[] = {{" + ",\n".join(constants) + "};")
        helpers.append(data)
    if cpp:
        lines = ['extern "C" {', *lines, '}']
    return "\n".join(lines) + "\n", dict(data=data, expected=expected, bitfields=fields,
                                        transfers=transfers, helpers=helpers)


def inspect_object(path, spec):
    observations, errors = [], []
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name(".symtab")
        symbols = table.get_symbol_by_name(spec["data"]) if table else []
        if not symbols or len(symbols) != 1:
            raise ValueError("missing layout probe")
        symbol, = symbols
        offset, length = symbol["st_value"], symbol["st_size"]
        raw = elf.get_section(symbol["st_shndx"]).data()[offset:offset + length]
        if len(raw) != length or length != 8 * len(spec["expected"]):
            raise ValueError("truncated layout probe")
        for i, entry in enumerate(spec["expected"]):
            actual = int.from_bytes(raw[i*8:i*8+8], "little")
            expected = entry["expected"]
            valid = expected == actual if expected is not None else actual > 0 and (actual & (actual - 1)) == 0
            if "minimum" in entry:
                valid = actual >= entry["minimum"] and (expected is None or expected == actual)
            row = dict(entry, actual=actual, ok=valid)
            observations.append(row)
            if not valid:
                errors.append(row)
        if spec["bitfields"] or spec["transfers"]:
            machine = Processor(obj_verify.Image(elf))
            for kind, items, measure in (("bitfield", spec["bitfields"], machine.bitfield),
                                         ("by-value-abi", spec["transfers"], machine.transfer)):
                for item in items:
                    row = dict(item, kind=kind)
                    try:
                        row.update(ok=True, **measure(item))
                    except BudgetExceeded as exc:
                        row.update(ok=False, status="budget-exceeded", budget=exc.evidence, error=str(exc))
                        errors.append(row)
                    except (ValueError, z3.Z3Exception, pypcode.BadDataError, pypcode.DecoderError,
                            pypcode.LowlevelError, pypcode.UnimplError) as exc:
                        row.update(ok=False, error=str(exc))
                        errors.append(row)
                    observations.append(row)
    return observations, errors


def measure(runner, work, source, tu, plan, profile, flags, graph, records, *, functions=(), constraints=(),
            frame_pointer=False, member_declarations=(), method_abis=None):
    """Compile only this TU with the exact target arguments and temporary helpers."""
    file = tu["source"]
    version = run_metrics.identity(dict(sources=project_layout.versions(source), tu=file, flags=flags,
                                        facts=graph["factsSha256"], profile=profile, constraints=constraints,
                                        framePointer=frame_pointer, functions=sorted(functions),
                                        members=member_declarations, methodAbis=method_abis))
    row = dict(file=file, version=version, phase="interface", placeholders=[], helpers=[],
               checks=[], errors=[], ok=False, sourceSha256=project_layout.fingerprint(source))
    try:
        suffix, spec = generate(tu, records, graph, version, functions, constraints=constraints,
                                member_declarations=member_declarations, method_abis=method_abis)
        if not spec["expected"]:
            row.update(ok=True, noConcreteRecords=True, noSignatureProbe=True)
            return row
        row.update(helpers=spec["helpers"], probeSha256=sha256(suffix.encode()).hexdigest())
        trial = dict(source)
        trial[file] = trial[file] + b"\n" + suffix.encode()
        with TemporaryDirectory(dir=work, prefix="abi-") as tmp:
            directory = Path(tmp)
            project_layout.materialize(directory, trial, plan)
            logs = runner.build_files(directory, "", "-O2", tu["language"], frame_pointer=frame_pointer,
                                      profile=profile, flags=flags,
                                      stage="object", project=plan, target_object=tu["object"],
                                      measurement_phase="interface", metrics_dir=work)
            if logs[-1]["code"]:
                row["errors"].append(dict(kind="compile-probe", diagnostic=logs[-1]["stderr"][-2500:]))
            else:
                obj = directory / tu["object"]
                row["probeObjectSha256"] = digest(obj)
                row["checks"], row["errors"] = inspect_object(obj, spec)
                row["ok"] = not row["errors"]
    except ValueError as exc:
        row["errors"].append(dict(kind="unsupported-abi", error=str(exc)))
    finally:
        run_metrics.append(work / "abi-probes.jsonl", row)
    return row
