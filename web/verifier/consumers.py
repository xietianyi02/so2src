"""Independently reconstruct declaration identities and layout uses for partial delivery.

Run libclang in a fresh process. Only project locations in the locked build
inputs may supply edit ranges. USRs for records are scoped by translation unit.
"""
from collections import defaultdict, deque
from functools import lru_cache
from hashlib import sha256
from importlib.metadata import version
import ctypes
import json
from pathlib import Path
import struct
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clang import cindex
from clang.cindex import (Cursor, CursorKind as C, Diagnostic, Index, LinkageKind, StorageClass,
                          Type, TypeKind as T, conf)

import clang_frontend
import rebuild

RECORDS = {C.STRUCT_DECL, C.CLASS_DECL, C.UNION_DECL, C.CLASS_TEMPLATE, C.CLASS_TEMPLATE_PARTIAL_SPECIALIZATION}
FUNCTIONS = {C.FUNCTION_DECL, C.CXX_METHOD, C.CONSTRUCTOR, C.DESTRUCTOR, C.CONVERSION_FUNCTION, C.FUNCTION_TEMPLATE}
POINTERS = {T.POINTER, T.LVALUEREFERENCE, T.RVALUEREFERENCE}
INTEGER = {T.UCHAR, T.SCHAR, T.CHAR_S, T.CHAR_U, T.BOOL, T.SHORT, T.USHORT, T.INT, T.UINT,
           T.LONG, T.ULONG, T.LONGLONG, T.ULONGLONG, T.CHAR16, T.CHAR32, T.WCHAR, T.ENUM}
STATICS = {C.NAMESPACE, C.LINKAGE_SPEC, C.TRANSLATION_UNIT, C.UNEXPOSED_DECL, *RECORDS}


class _String(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("flags", ctypes.c_uint)]


class _StringSet(ctypes.Structure):
    _fields_ = [("strings", ctypes.POINTER(_String)), ("count", ctypes.c_uint)]


class LibClangABIError(RuntimeError):
    """The isolated CIndex ABI probe failed. Never continue with candidate data."""


def _layouts():
    """Check the native C layout before the first by-value call into CIndex."""
    pointer = struct.calcsize("@P")
    if not hasattr(cindex, "_CXString"):
        raise LibClangABIError("CIndex binding has no recognized CXString layout")
    for typ, fmt, fields in (
        (_String, "@PI0P", {"data": 0, "flags": pointer}),
        (_StringSet, "@PI0P", {"strings": 0, "count": pointer}),
        (cindex._CXString, "@PI0P", {"spelling": 0, "free": pointer}),
        (Cursor, "@II3P", {"_kind_id": 0, "xdata": 4, "data": struct.calcsize("@II0P")}),
        (Type, "@I2P", {"_kind_id": 0, "data": struct.calcsize("@I0P")}),
    ):
        if (ctypes.sizeof(typ) != struct.calcsize(fmt) or ctypes.alignment(typ) != ctypes.alignment(ctypes.c_void_p)
                or any(getattr(getattr(typ, k, None), "offset", None) != v for k, v in fields.items())):
            raise LibClangABIError("CIndex structure layout mismatch: " + typ.__name__)


def _version():
    # Do not replace the Python binding's own result handlers.
    lib = ctypes.CDLL(conf.get_filename())
    read, text, dispose = lib.clang_getClangVersion, lib.clang_getCString, lib.clang_disposeString
    read.argtypes, read.restype = [], _String
    text.argtypes, text.restype = [_String], ctypes.c_char_p
    dispose.argtypes, dispose.restype = [_String], None
    value = read()
    try:
        return (text(value) or b"").decode("ascii")
    finally:
        dispose(value)


def _probe_abi():
    """Only execute in a sacrificial interpreter, with no project inputs."""
    _layouts()
    actual, package = _version(), version("libclang")
    major = actual.partition("clang version ")[2].partition(".")[0]
    if not major.isdigit() or major != package.partition(".")[0]:
        raise LibClangABIError(f"libclang major version mismatch: {actual!r}, Python package {package}")
    index = Index.create()
    source = "int abi_readback(int value) { return value; }"
    unit = index.parse("probe.c", args=["-xc", "-std=c11"], unsaved_files=[("probe.c", source)])
    entries = list(unit.cursor.get_children())
    if list(unit.diagnostics) or len(entries) != 1:
        raise LibClangABIError("in-memory CIndex translation unit failed")
    fn, = entries
    if (fn.kind != C.FUNCTION_DECL or fn.spelling != "abi_readback" or fn.type.kind != T.FUNCTIONPROTO
            or fn.result_type.kind != T.INT or [p.kind for p in fn.type.argument_types()] != [T.INT]
            or fn.extent.start.offset != 0 or fn.extent.end.offset != len(source)):
        raise LibClangABIError("CIndex CXCursor/CXString/CXType round trip failed")
    # Exercise the additional CXStringSet interface used for lifetime aliases.
    code = "struct Lifetime { Lifetime(); ~Lifetime(); };"
    cpp = index.parse("probe.cpp", args=["-xc++"], unsaved_files=[("probe.cpp", code)])
    methods = [n for n in cpp.cursor.walk_preorder() if n.kind in (C.CONSTRUCTOR, C.DESTRUCTOR)]
    if (list(cpp.diagnostics) or {n.kind for n in methods} != {C.CONSTRUCTOR, C.DESTRUCTOR}
            or not all(n.mangled_name and n.mangled_name in _manglings(n, probe=True) for n in methods)):
        raise LibClangABIError("CIndex CXStringSet round trip failed")
    return dict(version=actual, package=package, pointerBytes=ctypes.sizeof(ctypes.c_void_p))


@lru_cache(maxsize=1)
def check_abi():
    # Even an incompatible clang_getClangVersion can corrupt a caller's
    # stack. Run every native operation of the preflight behind a process
    # boundary before loading the same library in the scanner.
    try:
        proc = subprocess.run([sys.executable, "-I", "-B", Path(__file__).resolve(), "--probe-abi"],
                              cwd=Path(__file__).resolve().parent, text=True, capture_output=True, timeout=15)
        if proc.returncode:
            raise LibClangABIError(f"libclang ABI probe exited {proc.returncode}: {proc.stderr[-500:]}")
        return json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise LibClangABIError(f"libclang ABI probe unavailable: {exc}") from exc


def _manglings(node, *, probe=False):
    """The CIndex Python wrapper exposes only one constructor/destructor variant.

    Use CIndex's complete set, including deleting destructors, via the same
    pinned library. CXStringSet owns its strings and is disposed exactly once.
    """
    if node.kind not in (C.CONSTRUCTOR, C.DESTRUCTOR):
        return [node.mangled_name]
    lib = ctypes.CDLL(conf.lib._name)
    get, dispose, text = lib.clang_Cursor_getCXXManglings, lib.clang_disposeStringSet, lib.clang_getCString
    handle = ctypes.POINTER(_StringSet)
    get.argtypes, get.restype = [Cursor], handle
    text.argtypes, text.restype = [_String], ctypes.c_char_p
    dispose.argtypes, dispose.restype = [handle], None
    result = get(node)
    if not result:
        if probe:
            raise LibClangABIError("missing libclang CXStringSet")
        return [node.mangled_name]
    try:
        if (result.contents.count > 16 or result.contents.count and not result.contents.strings):
            raise LibClangABIError("invalid libclang CXStringSet")
        return [text(result.contents.strings[i]).decode() for i in range(result.contents.count)]
    finally:
        dispose(result)


def qualified(decl):
    names = []
    while decl and decl.kind != C.TRANSLATION_UNIT:
        if decl.spelling and decl.kind in RECORDS | {C.NAMESPACE, C.VAR_DECL, C.ENUM_DECL, C.TYPEDEF_DECL,
                                                    C.TYPE_ALIAS_DECL}:
            names.append(decl.spelling)
        decl = decl.semantic_parent
    return "::".join(reversed(names))


def _parse(tu, profile):
    compiler, *args = clang_frontend.arguments(Path.cwd(), tu, profile)
    resource = subprocess.check_output([compiler, "-print-resource-dir"], text=True, timeout=10).strip()
    args += ["-resource-dir", resource, "-Wglobal-constructors", "-Wexit-time-destructors"]
    unit = Index.create().parse(tu["source"], args=args)
    errors = [str(d) for d in unit.diagnostics if d.severity >= Diagnostic.Error]
    if errors:
        raise ValueError("Clang 定界解析失败 " + " ".join(errors[:2]))
    return unit


def _unit(tu, profile, inputs, keys):
    unit = _parse(tu, profile)
    source = tu["source"]
    paths = {str(Path(p).resolve()): p for p in inputs}
    paths.update({p: p for p in inputs})

    def path(location):
        return paths.get(location.file.name) if location.file else None

    def location(node):
        loc = node.location
        return dict(file=path(loc), line=loc.line, offset=loc.offset, tu=source)

    def bounds(node):
        span = node.extent
        if path(span.start) == path(span.end) == path(node.location) and path(span.start):
            return [span.start.offset, span.end.offset]

    def identity(node):
        if not node:
            return None
        decl = node.canonical
        usr = decl.get_usr()
        if not usr:
            return None
        if decl.kind == C.VAR_DECL and decl.linkage == LinkageKind.EXTERNAL:
            return "global/" + usr
        return source + "/" + usr

    warnings = defaultdict(set)
    for d in unit.diagnostics:
        if d.option in ("-Wglobal-constructors", "-Wexit-time-destructors"):
            warnings[path(d.location), d.location.offset].add(d.option)

    records, variables, functions, edges, groups = {}, {}, {}, {}, []
    layouts = {}
    pointer_groups = []
    local_statics, assertions, storage_uses = [], [], []

    def edge(provider, consumer, kind, at):
        if provider and consumer and provider != consumer:
            slot = provider, consumer, kind
            if slot not in edges:
                edges[slot] = {"from": provider, "to": consumer, "kind": kind, **location(at)}

    def value(typ, user, reason, at, depth=0):
        if depth > 32:
            raise ValueError("定界类型嵌套过深")
        written, typ = typ, typ.get_canonical()
        if typ.kind in POINTERS:
            return
        if typ.kind in (T.CONSTANTARRAY, T.INCOMPLETEARRAY, T.VARIABLEARRAY):
            return value(typ.element_type, user, reason, at, depth + 1)
        for value_type in (written, typ):
            decl = value_type.get_declaration()
            if decl and decl.kind in RECORDS | {C.ENUM_DECL, C.TYPEDEF_DECL, C.TYPE_ALIAS_DECL}:
                uid = identity(decl)
                if uid:
                    layouts[uid] = dict(source=source, qualified=qualified(decl), spelling=decl.type.spelling)
                    edge(uid, user, reason, at)
        if typ.kind != T.RECORD:
            return
        edge(identity(typ.get_declaration()), user, reason, at)
        for idx in range(typ.get_num_template_arguments()):
            value(typ.get_template_argument_type(idx), user, "template-argument", at, depth + 1)

    def uses(node, user, receiver=None, escaping=False):
        kind = node.kind
        direct = None
        if kind in (C.MEMBER_REF_EXPR, C.MEMBER_REF, C.DECL_REF_EXPR):
            member = node.referenced
            if member and member.kind == C.FIELD_DECL:
                direct = identity(member.semantic_parent)
                bit = member.get_field_offsetof()
                width = member.type.get_canonical().get_size()
                precise = bit >= 0 and bit % 8 == 0 and width > 0 and not member.is_bitfield()
                storage_uses.append(dict(record=direct, user=user, field=identity(member),
                                         byteOffset=bit // 8, width=width, **location(node),
                                         kind="field" if precise and not escaping else "possible-escape"))
        if kind in (C.UNEXPOSED_EXPR, C.PAREN_EXPR):
            direct = receiver
        if kind.is_expression():
            typ = node.type.get_canonical()
            if typ.kind in POINTERS:
                typ = typ.get_pointee().get_canonical()
            if typ.kind == T.RECORD:
                provider = identity(typ.get_declaration())
                if provider and provider != receiver:
                    storage_uses.append(dict(record=provider, user=user, kind="whole-or-escape", **location(node)))
        # Taking a field's address may permit byte access outside that field.
        escaping = escaping or (kind == C.UNARY_OPERATOR and any(t.spelling == "&" for t in node.get_tokens()))

        if kind == C.VAR_DECL:
            value(node.type, user, "local-value", node)
            if user in functions and node.storage_class == StorageClass.STATIC:
                # A block-scope static is guarded on entry to its owner. It
                # must never be detached as a TU load-time constructor.
                local_statics.append(dict(symbol=node.mangled_name, owners=functions[user]["keys"],
                                          threadLocal=node.tls_kind.name != "NONE", **location(node)))
        elif kind in (C.MEMBER_REF_EXPR, C.MEMBER_REF):
            field = node.referenced
            if field and (field.kind == C.FIELD_DECL or field.kind == C.CXX_METHOD and field.is_virtual_method()):
                edge(identity(field.semantic_parent), user, "member-access", node)
                for child in node.get_children():
                    base = child.type.get_canonical()
                    value(base.get_pointee() if base.kind in POINTERS else base, user, "member-base", node)
        elif kind in (C.DECL_REF_EXPR, C.VARIABLE_REF):
            ref = node.referenced
            if ref and ref.kind == C.VAR_DECL and ref.lexical_parent and ref.lexical_parent.kind in STATICS:
                edge(identity(ref), user, "global-reference", node)
            if ref and ref.kind in FUNCTIONS:
                edge(identity(ref), user, "function-reference", node)
            if ref and ref.kind == C.ENUM_CONSTANT_DECL:
                value(ref.type, user, "enum-constant", node)
        elif kind == C.CALL_EXPR:
            callee = node.referenced
            if callee and callee.kind in FUNCTIONS:
                edge(identity(callee), user, "call", node)
                value(callee.result_type, user, "call-result", node)
                for arg in callee.get_arguments() or ():
                    value(arg.type, user, "call-value", node)
                if callee.kind in (C.CONSTRUCTOR, C.DESTRUCTOR):
                    edge(identity(callee.semantic_parent), user, "lifetime", node)
        elif kind in (C.CXX_UNARY_EXPR, C.CXX_TYPEID_EXPR):
            # A type-id naming a pointer does not evaluate its pointee's size.
            for operand in node.get_children():
                typ = operand.type.get_canonical()
                if operand.kind == C.TYPE_REF and any(t.spelling == "*" for t in node.get_tokens()):
                    continue
                value(typ.get_pointee() if typ.kind in (T.LVALUEREFERENCE, T.RVALUEREFERENCE) else typ,
                      user, "size-or-alignment", node)
        elif kind in (C.CXX_NEW_EXPR, C.CXX_DELETE_EXPR, C.ARRAY_SUBSCRIPT_EXPR, C.CXX_DYNAMIC_CAST_EXPR,
                      C.BINARY_OPERATOR, C.COMPOUND_ASSIGNMENT_OPERATOR, C.UNARY_OPERATOR):
            # Array indexing consumes the stride of the *input* pointer.
            # Loading a T* from an array of pointers does not inspect T.
            operands = list(node.get_children())
            if kind == C.CXX_NEW_EXPR:
                operands = [node]
            elif kind == C.CXX_DYNAMIC_CAST_EXPR:
                operands.append(node)
            elif kind in (C.BINARY_OPERATOR, C.COMPOUND_ASSIGNMENT_OPERATOR, C.UNARY_OPERATOR):
                # Exclude nested operators (e.g. a comparison with an
                # unrelated arithmetic expression inside a call).
                ranges = [(x.extent.start.offset, x.extent.end.offset) for x in operands]
                if not any(x.type.get_canonical().kind == T.POINTER for x in operands) or not any(
                    t.spelling in {"+", "-", "++", "--", "+=", "-="}
                    and not any(lo <= t.location.offset < hi for lo, hi in ranges)
                    for t in node.get_tokens()
                ):
                    operands = []
            for expr in operands:
                typ = expr.type.get_canonical()
                if typ.kind == T.POINTER:
                    value(typ.get_pointee(), user, "pointer-layout", node)
        if kind in (C.BINARY_OPERATOR, C.COMPOUND_ASSIGNMENT_OPERATOR) and user in variables:
            operands = list(node.get_children())
            if len(operands) == 2:
                left, right = operands
                assign = kind == C.COMPOUND_ASSIGNMENT_OPERATOR or any(
                    token.spelling == "=" and left.extent.end.offset <= token.location.offset < right.extent.start.offset
                    for token in node.get_tokens())
                if assign:
                    for sub in left.walk_preorder():
                        if sub.kind == C.DECL_REF_EXPR and sub.referenced and sub.referenced.kind == C.VAR_DECL:
                            edge(user, identity(sub.referenced), "initialization-write", node)
        for child in node.get_children():
            if child.kind not in FUNCTIONS and child.kind not in RECORDS:
                uses(child, user, direct, escaping)

    def add_record(node, uid):
        fields = []
        bases, methods = False, False
        for child in node.get_children():
            if child.kind == C.FIELD_DECL:
                typ = child.type.get_canonical()
                value(child.type, uid, "field-value", child)
                bit = child.get_field_offsetof()
                fields.append(dict(name=child.spelling, offset=bit // 8, size=typ.get_size(),
                                   identity=identity(child), byteArray=typ.kind == T.CONSTANTARRAY
                                   and typ.element_type.get_canonical().kind in (T.UCHAR, T.SCHAR, T.CHAR_S, T.CHAR_U),
                                   embedded=identity(typ.get_declaration()) if typ.kind == T.RECORD else None,
                                   kind=typ.kind.name, bitfield=child.is_bitfield() or bit < 0 or bool(bit % 8),
                                   scalar=typ.kind in INTEGER | {T.FLOAT, T.DOUBLE} and bit >= 0 and bit % 8 == 0
                                   and not child.is_bitfield(), span=bounds(child)))
            elif child.kind == C.CXX_BASE_SPECIFIER:
                value(child.type, uid, "base-class", child)
                bases = True
            elif child.kind in FUNCTIONS:
                methods = True
        records[uid] = dict(id=uid, name=node.spelling, qualified=qualified(node), fields=fields,
                            container=identity(node.semantic_parent) if node.semantic_parent.kind in RECORDS else None,
                            methods=methods, bases=bases, size=node.type.get_size(), align=node.type.get_align(),
                            span=bounds(node), kind=node.kind.name, **location(node))

    def add_function(node, uid):
        if node.kind == C.FUNCTION_TEMPLATE:
            return
        name = node.mangled_name
        variants = _manglings(node)
        bindings = [keys[n] for n in variants if n in keys]
        key = keys.get(name) or next(iter(bindings), None)
        functions[uid] = dict(key=key, keys=bindings, name=name, variants=variants,
                              private=node.linkage in (LinkageKind.INTERNAL, LinkageKind.UNIQUE_EXTERNAL),
                              defaulted=node.kind in (C.CONSTRUCTOR, C.DESTRUCTOR, C.CXX_METHOD)
                              and node.is_default_method(),
                              standalone=node.kind == C.FUNCTION_DECL, span=bounds(node), **location(node))
        offset = 0
        if node.kind in (C.CXX_METHOD, C.CONSTRUCTOR, C.DESTRUCTOR, C.CONVERSION_FUNCTION) and not node.is_static_method():
            pointer_groups.append((key, offset, identity(node.semantic_parent), "this"))
            offset += 1
        value(node.result_type, uid, "return-value", node)
        arguments = list(node.get_arguments() or ())
        for arg in arguments:
            value(arg.type, uid, "parameter-value", arg)
        for arg in arguments:
            canon = arg.type.get_canonical()
            if canon.kind in POINTERS:
                pointer_groups.append((key, offset, identity(canon.get_pointee().get_declaration()), "arg"))
            elif canon.kind not in INTEGER:
                break  # remaining SysV integer-register positions are ambiguous
            offset += 1
        uses(node, uid)

    def add_global(node, uid):
        pos = location(node)
        typ = node.type.get_canonical()
        evidence = sorted(warnings[pos["file"], pos["offset"]])
        variables[uid] = dict(id=uid, name=node.mangled_name, spelling=node.spelling, qualified=qualified(node),
                              linkage=node.linkage.name, storage=node.storage_class.name,
                              kind="AUTO" if node.type.kind == T.AUTO else typ.kind.name,
                              size=typ.get_size(), align=typ.get_align(), pod=typ.is_pod(),
                              const=typ.is_const_qualified(), threadLocal=node.tls_kind.name != "NONE",
                              attributes=[v.kind.name for v in node.get_children() if v.kind.is_attribute()],
                              dynamic=bool(evidence), evidence=evidence, span=bounds(node), **pos)
        value(typ, uid, "global-value", node)
        uses(node, uid)

    def visit(node):
        if node.kind != C.TRANSLATION_UNIT and not path(node.location):
            return
        if node.kind == C.STATIC_ASSERT:
            # Some C++ compiler traits are outside tree-sitter's grammar.
            # Only Clang-verified non-executable assertions can be projected
            # out for indexing, never a declaration with an embedded body.
            span = bounds(node)
            if span and not any(n.kind in FUNCTIONS | RECORDS | {C.LAMBDA_EXPR, C.COMPOUND_STMT, C.VAR_DECL}
                                for n in node.walk_preorder() if n != node):
                assertions.append(dict(file=path(node.location), span=span))
            return
        if node.kind in FUNCTIONS:
            if (node.is_definition() or node.is_default_method()) and (uid := identity(node)):
                add_function(node, uid)
            return
        if node.kind == C.VAR_DECL:
            if node.is_definition() and node.lexical_parent.kind in STATICS and (uid := identity(node)):
                add_global(node, uid)
            return
        if node.kind in RECORDS and node.is_definition() and (uid := identity(node)):
            add_record(node, uid)
        if node.kind in STATICS:
            for child in node.get_children():
                visit(child)

    visit(unit.cursor)
    for key, slot, provider, mode in pointer_groups:
        if key and provider in records and records[provider]["qualified"]:
            record = records[provider]
            token = sha256(provider.encode()).hexdigest()[:16]
            group = f'{mode}/{token}/{record["qualified"]}'
            groups.append([key, slot, group])
            record.setdefault("groups", []).append(group)
    return dict(records=records, layouts=layouts, globals=variables, functions=functions, edges=list(edges.values()),
                groups=groups, localStatics=local_statics, assertions=assertions, storageUses=storage_uses)


def _collect(inputs, profile, units, plan):
    result = dict(libclang=check_abi(), records={}, layouts={}, globals={}, functions={}, edges=[], groups=[],
                  localStatics=[], assertions=[], storageUses=[])
    for tu in plan:
        if tu["source"] not in inputs or not rebuild.valid_input(tu["source"]):
            raise ValueError("定界源文件未登记")
        matching = defaultdict(list)
        for u in units:
            if u["address"] in tu["addresses"]:
                matching[u["name"]].append(u.get("key", u["name"]))
        keys = {name: values[0] for name, values in matching.items() if len(values) == 1}
        facts = _unit(tu, profile, inputs, keys)
        for kind, values in facts.items():
            if isinstance(values, dict):
                shared = result[kind].keys() & values.keys()
                if any(result[kind][k] != values[k] for k in shared):
                    raise ValueError("对象定义归属有歧义")
                result[kind].update(values)
            else:
                result[kind].extend(values)
    return result


def scan(folder, inputs, profile, units, plan):
    """Bound front-end failures to this audit. Never import code from the candidate."""
    request = dict(inputs=list(inputs), profile=profile, plan=plan,
                   units=[dict(name=u["name"], key=u.get("key", u["name"]), address=u["address"]) for u in units])
    proc = subprocess.run([sys.executable, "-I", "-B", Path(__file__).resolve()], cwd=folder,
                          input=json.dumps(request), text=True, capture_output=True, timeout=90)
    if proc.returncode == 78 or proc.returncode < 0:
        raise LibClangABIError(f"libclang scanner exited {proc.returncode}: {proc.stderr[-500:]}")
    if proc.returncode:
        raise ValueError("无法独立重建声明使用闭包 " + proc.stderr[-500:])
    return json.loads(proc.stdout)


def paths(facts, root, *, calls=False, stop_at_globals=False, writes=False):
    """One concrete use path per consumer, retaining the source location of each edge."""
    edges = defaultdict(list)
    for edge in facts["edges"]:
        source, kind = edge["from"], edge["kind"]
        if kind == "initialization-write" and not writes:
            continue
        if kind == "function-reference":
            continue
        if kind == "call" and (not calls or calls == "inline" and facts["functions"].get(source, {}).get("key")):
            continue
        edges[source].append(edge)
    queue = deque([root])
    seen = {root: []}
    while queue:
        node = queue.popleft()
        for edge in edges[node]:
            end = edge["to"]
            if end in seen:
                continue
            seen[end] = [*seen[node], edge]
            if end in facts["functions"] or stop_at_globals and end in facts["globals"]:
                if not calls or end not in facts["functions"]:
                    continue
            queue.append(end)
    return seen


def users(facts, root, **kwargs):
    functions = facts["functions"]
    return {k: path for n, path in paths(facts, root, **kwargs).items()
            if n in functions for k in functions[n]["keys"]}


def unproven_system_users(facts, unresolved):
    """Intersect unproved names with this TU's independently collected layout uses.

    The ledger can only *remove* nominations. Proof and the decision to
    retain an opaque pointer still come from the normal independent audit.
    """
    def normalized(name):
        return "".join(name.split()).removeprefix("::")

    names = defaultdict(list)
    for file, records in unresolved.items():
        for issue in records:
            if issue.get("qualified"):
                names[file, normalized(issue["qualified"])].append(issue)
    blocked = {}
    for uid, layout in facts.get("layouts", {}).items():
        for spelling in sorted({layout["qualified"], layout["spelling"]}):
            failures = names.get((layout["source"], normalized(spelling)))
            if not failures:
                continue
            for key, path in users(facts, uid, calls="inline").items():
                blocked.setdefault(key, dict(blocker="UNPROVEN_SYSTEM_TYPE", type=spelling, record=uid,
                                             file=layout["source"], uses=path, evidence=failures))
    return blocked


def opaque_users(facts, slots):
    """Only disjoint, directly selected fields are separable from unproved storage."""
    blocked = {}
    for slot in slots:
        uid = slot["record"]
        lo, hi = slot["offset"], slot["offset"] + slot["width"]
        uses = [item for item in facts["storageUses"] if item["record"] == uid]
        suspect, direct = {}, set()
        for use in uses:
            user = use["user"]
            if use["kind"] == "field":
                direct.add(user)
                if use["byteOffset"] >= hi or use["byteOffset"] + use["width"] <= lo:
                    continue
            suspect[user] = use
        for edge in facts["edges"]:
            if edge["from"] != uid:
                continue
            if edge["kind"] in {"member-access", "member-base"} and edge["to"] in direct:
                continue
            suspect.setdefault(edge["to"], edge)
        for user, use in suspect.items():
            for key, path in users(facts, user, calls=True, writes=True).items():
                blocked.setdefault(key, dict(blocker="UNPROVEN_FIELD_STORAGE", slot=slot, uses=[use, *path]))
    return blocked


def used_records(facts):
    """Walk back to layouts even when there is no argument-register load.

    Examples include a constant-folded sizeof, pointer stride, embedded
    bases, global storage and a fully inlined access through a local value.
    Merely declaring a pointer or reference did not create a layout edge.
    """
    incoming = defaultdict(set)
    for edge in facts["edges"]:
        if edge["kind"] not in ("function-reference", "initialization-write"):
            incoming[edge["to"]].add(edge["from"])
    seen = {uid for uid, fn in facts["functions"].items() if fn["keys"]}
    pending = list(seen)
    while pending:
        for uid in incoming[pending.pop()] - seen:
            seen.add(uid)
            pending.append(uid)
    return seen & facts["records"].keys()


if __name__ == "__main__":
    try:
        print(json.dumps(_probe_abi() if sys.argv[1:] == ["--probe-abi"] else _collect(**json.load(sys.stdin))))
    except LibClangABIError as error:
        print(error, file=sys.stderr)
        raise SystemExit(78) from None
    except ValueError as error:
        # Return the actual candidate diagnostic, not the host's traceback.
        raise SystemExit(str(error)) from None
