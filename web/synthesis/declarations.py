"""Compiler-owned declaration identities, shared definitions and request slices."""
from collections import defaultdict
from hashlib import sha256

import clang_frontend
from forensics.dwarf import lifetime_symbols
import source_batches


FUNCTIONS = {"FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl",
             "CXXConversionDecl"}
RECORDS = {"CXXRecordDecl", "RecordDecl", "ClassTemplateSpecializationDecl"}


def _nodes(roots):
    queue = list(roots)
    while queue:
        node = queue.pop()
        yield node
        queue.extend(node.get("inner", ()))


def _symbols(graph, keys):
    return {symbol for key in keys for node in [graph["entities"]["func:" + key]]
            for symbol in (node["name"], *node.get("aliases", ()))}


def _ordinary(symbols):
    return {s for s in symbols if not source_batches.compiler_init(s)}


def inline_owners(graph, keys):
    targets = {"func:" + key for key in keys}
    providers = {e["from"] for e in graph["edges"] if e["to"] in targets and e["kind"] in ("inline", "cleanup")}
    return [graph["entities"][p] for p in sorted(providers) if graph["entities"][p]["origin"] == "project"]


def _argument(expr, params, instance):
    """Identify a direct argument base. Do not guess through indexing, calls or pointer arithmetic."""
    operands = expr.get("inner", ())
    while len(operands) == 1:
        base, = operands
        kind = base.get("kind")
        if kind == "CXXThisExpr" and instance:
            return 0
        if kind == "DeclRefExpr":
            return params.get(base.get("referencedDecl", {}).get("id"))
        if kind not in ("ImplicitCastExpr", "ParenExpr"):
            return None
        operands = base.get("inner", ())
    return None


def index(directory, source, tu, profile):
    """The JSON AST is ephemeral. Never persist an address-like Clang node ID."""
    raw = source[tu["source"]]
    roots = clang_frontend.tree(directory, tu, profile)
    if not roots:
        return None
    clang_frontend.check_policy(roots)
    functions, fields, members, records, parents = defaultdict(list), {}, defaultdict(list), {}, {}
    objects = {}
    stack = [(node, ()) for node in roots]
    while stack:
        node, scope = stack.pop()
        kind = node.get("kind")
        if node.get("isImplicit"):
            continue
        name = node.get("name")
        if kind == "NamespaceDecl" or kind in RECORDS:
            if name:
                scope = (*scope, name)
            parents[node["id"]] = scope
            if kind in RECORDS and node.get("completeDefinition"):
                for child in node.get("inner", ()):
                    if child.get("kind") == "FieldDecl":
                        # Distinct specializations can have the same spelling
                        # and source offset. Intern their Decl IDs per TU parse.
                        fields[child["id"]] = dict(owner="::".join(scope), declaration=len(fields),
                                                   offset=child.get("loc", {}).get("offset"))
                records[node["id"]] = "::".join(scope)
        elif kind == "VarDecl":
            own = clang_frontend.extent(node, 0, len(raw))
            symbol = node.get("mangledName")
            if own and symbol and (node.get("init") or node.get("storageClass") != "extern"):
                objects[symbol] = dict(name=name, span=list(own), initialized="init" in node,
                                       storage=node.get("storageClass"))
            continue
        elif kind in FUNCTIONS:
            symbol = node.get("mangledName")
            if not symbol:
                continue
            own = clang_frontend.extent(node, 0, len(raw))
            body = next((c for c in node.get("inner", ()) if c.get("kind") in ("CompoundStmt", "CXXTryStmt")), None)
            qualified = "::".join((*parents.get(node.get("parentDeclContextId"), scope), name or ""))
            typ = node.get("type", {})
            begin = node.get("range", {}).get("begin", {})
            expanded = begin.get("expansionLoc", {})
            generated = "offset" in expanded and "includedFrom" not in expanded
            functions[symbol].append(dict(symbol=symbol, name=name, qualified=qualified, span=own,
                                          macro=generated,
                                          body=bool(body), hasStatements=bool(body and body.get("inner")),
                                          initializers=any(c.get("kind") == "CXXCtorInitializer" and c.get("inner")
                                                           for c in node.get("inner", ())),
                                          inline=node.get("inline", False), kind=kind,
                                          type=typ.get("desugaredQualType", typ.get("qualType"))))
            if body and own:
                instance = kind != "FunctionDecl" and node.get("storageClass") != "static"
                params = {p["id"]: i + int(instance) for i, p in enumerate(c for c in node.get("inner", ())
                                                           if c.get("kind") == "ParmVarDecl")}
                for expr in _nodes([body]):
                    if expr.get("kind") != "MemberExpr":
                        continue
                    pos = _argument(expr, params, instance)
                    ref = expr.get("referencedMemberDecl")
                    if pos is not None and ref and clang_frontend.extent(expr, 0, len(raw)):
                        members[symbol].append((ref, expr["name"], pos))
            continue
        stack.extend((child, scope) for child in reversed(node.get("inner", ())))
    references = {}
    for symbol, refs in members.items():
        references[symbol] = [dict(fields[f], field=name, argument=n) for f, name, n in refs
                              if f in fields and fields[f]["owner"]]
    return dict(functions=dict(functions), members=references, records=sorted(set(records.values())),
                objects=objects)


def matches_inline(row, node):
    if node["linkage"]:
        return row["symbol"] in lifetime_symbols(node["linkage"], node["role"], declaration=True)
    return row["qualified"] == node["qualified"]


def inline_present(index, node, *, shared=False):
    if not index:
        return False
    matches = set()
    for rows in index["functions"].values():
        for row in rows:
            if not row["body"] or not matches_inline(row, node):
                continue
            if shared and (not row["inline"] or row["span"] or row["macro"]):
                return False
            if (row["kind"] in ("CXXConstructorDecl", "CXXDestructorDecl")
                    and not (row["hasStatements"] or row["initializers"])):
                return False
            matches.add((row["symbol"], row["type"]))
    return len(matches) == 1


def source_names(row):
    """One Clang declaration can name several complete/base ABI entries.

    This relation applies to the declaration only. Never substitute it for
    the symbol, address or relocation identity in an object measurement.
    """
    role = {"CXXConstructorDecl": "constructor", "CXXDestructorDecl": "destructor"}.get(row["kind"])
    return lifetime_symbols(row["symbol"], role, declaration=True)


def check_interface(index, graph, keys, *, language, allow_lifetime=False, reserved=()):
    """Only actual, evidenced shared inline definitions may appear before the body requests."""
    if index is None:
        raise ValueError("Clang could not confirm the shared declarations")
    ordinary = _ordinary(_symbols(graph, keys))
    project = [n for n in inline_owners(graph, keys) if n["id"] not in reserved]
    visible = set()
    for symbol, rows in index["functions"].items():
        for row in rows:
            names = source_names(row) if language == "c++" else {symbol}
            visible.update(names)
            if row["body"] and row["macro"]:
                raise ValueError("macro-generated implementation in interface " + symbol)
            if not row["span"] or not row["body"]:
                continue
            lifetime = row["kind"] in ("CXXConstructorDecl", "CXXDestructorDecl")
            if (names & ordinary or lifetime and not (allow_lifetime and (row["hasStatements"] or row["initializers"]))
                    or not row["inline"] or not any(matches_inline(row, n) for n in project)):
                raise ValueError("unrequested implementation in interface " + symbol)
    missing = []
    for key in keys:
        names = _ordinary(_symbols(graph, [key]))
        if names and not names.intersection(visible):
            missing.append(key)
    if missing:
        raise ValueError("missing or incorrectly linked declarations " + ", ".join(sorted(missing)))


def check_bodies(index, graph, keys):
    if index is None:
        raise ValueError("unresolved definition identity")
    bodies = [(source_names(row), row) for rows in index["functions"].values() for row in rows
              if row["span"] and row["body"]]
    for key in keys:
        symbols = _symbols(graph, [key])
        matches = [row for names, row in bodies if names & symbols]
        if len(matches) != 1:
            raise ValueError("missing or ambiguous ELF definition " + key)


def slice_interface(index, raw, interface_end, symbols, language):
    """A reduced view never changes the compiled preamble or the facts."""
    header = raw[:interface_end]
    if not index:
        return header.decode()
    keep = set()
    discard = set()
    for symbol, rows in index["functions"].items():
        for row in rows:
            span = row["span"]
            if not span or span[1] > interface_end or row["body"]:
                continue
            (keep if source_names(row) & symbols else discard).add(span)
    for node in reversed(source_batches.parse(header.decode(), language).named_children):
        spans = {(lo, hi) for lo, hi in discard | keep if node.start_byte <= lo < hi <= node.end_byte}
        if spans and not spans.intersection(keep) and node.type in ("declaration", "linkage_specification"):
            header = header[:node.start_byte] + header[node.end_byte:]
    return header.decode()


def signatures(index, symbols):
    if not index:
        return {}
    types = defaultdict(set)
    for rows in index["functions"].values():
        for row in rows:
            if row["type"]:
                for symbol in source_names(row):
                    types[symbol].add(row["type"])
    return {n: sorted(types[n]) for n in sorted(symbols)}


def digest_interface(index, source, tu, end, symbols):
    text = source[tu["source"]][:end]
    return dict(sha256=sha256(text).hexdigest(), signatures=signatures(index, symbols),
                globals=index["objects"] if index else {})


def rejected_prototypes(data, file, diagnostics, symbols):
    """Retire uniquely located decompiler prototypes. Never cut a type, body or macro.

    A column may be a display column rather than a UTF-8 byte offset. Require
    a single declaration covering the complete diagnostic line instead.
    """
    root = source_batches.parse(data.decode(), "c")
    remove = {}
    for row in (diagnostics["primary"], *diagnostics.get("additional", ())):
        if row.get("file") != file or not row.get("line"):
            continue
        line = row["line"] - 1
        covering = [n for n in root.named_children if n.start_point.row <= line <= n.end_point.row]
        if len(covering) != 1 or covering[0].type != "declaration":
            continue
        node, = covering
        if any(n.type in ("struct_specifier", "union_specifier", "enum_specifier")
               and n.child_by_field_name("body") for n in node.named_children):
            continue
        declarations = node.children_by_field_name("declarator")
        if len(declarations) != 1 or declarations[0].type == "init_declarator":
            continue
        names = {source_batches.declarator_name(n)
                 for n in source_batches.descendants(node, "function_declarator")}
        if len(names) != 1:
            continue
        name, = names
        candidates = [key for key, symbol in symbols.items() if symbol == name]
        if len(candidates) == 1:
            remove[(node.start_byte, node.end_byte)] = candidates[0]
    for start, end in sorted(remove, reverse=True):
        data = data[:start] + data[end:]
    return data.decode(), set(remove.values())
