"""Assemble independently generated definitions around a single translation-unit interface."""

import re
import shutil
import subprocess

from tree_sitter import Language, Parser
import tree_sitter_c
import tree_sitter_cpp


LANGUAGES = {"c": Language(tree_sitter_c.language()), "c++": Language(tree_sitter_cpp.language())}
MAX_FUNCTIONS = 12
MAX_CHARACTERS = 48_000


def parse(source, language):
    root = Parser(LANGUAGES[language]).parse(source.encode()).root_node
    if root.has_error:
        node = root
        while not (node.is_missing or node.is_error):
            child = next((c for c in node.children if c.has_error or c.is_missing), None)
            if child is None:
                break
            node = child
        line, column = node.start_point
        lines = source.splitlines()
        near = lines[line].strip()[:200] if line < len(lines) else "<EOF>"
        raise ValueError(f"Tree-sitter {language} 第 {line+1} 行第 {column+1} 列 {node.type} · {near}")
    return root


def descendants(node, kind):
    if node.type == kind:
        yield node
    else:
        for child in node.named_children:
            yield from descendants(child, kind)


def declarator_name(node):
    node = node.child_by_field_name("declarator")
    while node:
        if node.type == "identifier":
            return node.text.decode()
        node = node.child_by_field_name("declarator")
    return None


def tokens(node):
    # Preserve literal spelling and ignore formatting/comments between tokens.
    if node.type == "comment":
        return
    if not node.child_count or node.type in ("string_literal", "char_literal", "raw_string_literal"):
        yield node.text
    else:
        for child in node.children:
            yield from tokens(child)


def shared_declarations(source, language, symbols):
    tree = parse(source, language)
    if next(descendants(tree, "function_definition"), None) is not None:
        raise ValueError("共享声明包含函数实现")
    if language == "c":
        declared = {declarator_name(node) for node in descendants(tree, "function_declarator")}
        missing = [name for name in symbols if name not in declared]
        if missing:
            raise ValueError("共享声明缺少函数原型：" + ", ".join(missing))
    return {tuple(tokens(node)) for node in tree.named_children if node.type != "comment"}


def definition(fragment, symbol, language, shared):
    tree = parse(fragment, language)
    kept = []
    for node in tree.named_children:
        if node.type == "comment" or tuple(tokens(node)) in shared:
            continue
        kept.append(node)
    if len(kept) != 1:
        raise ValueError(symbol + " 必须只提供一个函数，共享声明须与首批一致")
    node = kept[0]
    # Preserve extern "C" and namespace wrappers in C++.
    inner = node
    while inner.type in ("linkage_specification", "namespace_definition", "declaration_list", "template_declaration"):
        if inner.type == "template_declaration":
            children = [c for c in inner.named_children if c.type not in ("template_parameter_list","comment","requires_clause")]
            if len(children) != 1:
                break
            inner = children[0]
            continue
        if inner.type == "declaration_list":
            children = [n for n in inner.named_children if n.type != "comment"]
            if len(children) != 1:
                break
            inner = children[0]
        else:
            inner = inner.child_by_field_name("body")
            if inner is None:
                break
    if inner is None or inner.type != "function_definition":
        raise ValueError(symbol + " 缺少完整函数定义 · " + (inner.type if inner else node.type) + " · " + node.text.decode()[:160])
    if language == "c" and declarator_name(inner) != symbol:
        raise ValueError(symbol + " 的函数名与 ELF 不符")
    return node.text.decode()


def special_members(names):
    candidates = [n for n in names if n.startswith("_ZN") and re.search(r"[CD][012]E", n)]
    demangler = shutil.which("c++filt")
    if not candidates or not demangler:
        return set()
    try:
        result = subprocess.run([demangler, "-n"], input="\n".join(candidates)+"\n",
                                text=True, capture_output=True, timeout=10, check=True)
    except (OSError, subprocess.SubprocessError):
        return set()
    members = set()
    for name, signature in zip(candidates, result.stdout.splitlines()):
        match = re.search(r"(?:^|::)([A-Za-z_]\w*)(?:<.*>)?::~?([A-Za-z_]\w*)\(", signature)
        if match and match[1] == match[2]:
            members.add(name)
    return members


def assemble(groups, context, lookup, generate, check_source):
    language = context["toolchain"].get("language", "c")
    catalog = [
        dict(name=u["name"], address=u["address"], hidden=u.get("hidden", False), local=u.get("local", False),
             signature=u["code"].partition("{")[0][:500], entry=u["asm"].splitlines()[:6])
        for group in groups for u in group
    ]
    symbols = [u["name"] for u in catalog]
    implicit = special_members(symbols) if language == "c++" else set()
    # Feed validation errors back to the same stage. Keep accepted batches intact.
    calls = []
    def ask(request, validate):
        for attempt in range(2):
            answer, call = generate(request, lookup)
            calls.append(call)
            try:
                return validate(answer)
            except ValueError as exc:
                if attempt:
                    raise
                request = dict(request, validationError=str(exc), previous=answer)

    def accept_header(answer):
        header = check_source(answer, declarations=True, language=language)
        if context.get("globalInitializers"):
            shared = {tuple(tokens(n)) for n in parse(header, language).named_children if n.type != "comment"}
            return header, shared
        return header, shared_declarations(header, language, symbols)

    header, shared = ask(dict(context, phase="interface", functions=catalog), accept_header)
    interface_calls = len(calls)
    definitions = {}
    body_context = {k:v for k,v in context.items() if k not in
                    ("globalInitializers", "initializationLedger", "staticDefinitionHeaders")}
    for group in groups:
        names = {u["name"] for u in group}
        def accept_bodies(answer):
            if not isinstance(answer, list):
                raise ValueError("函数批次必须按 ELF 符号分别返回定义")
            batch = {}
            for row in answer:
                name = row["symbol"]
                if name not in names or name in batch:
                    raise ValueError("未知或重复的批次符号：" + name)
                if name in implicit and row["source"].strip() == "/* compiler-emitted */":
                    batch[name] = None
                else:
                    batch[name] = definition(check_source(row["source"], language=language), name, language, shared)
            if batch.keys() != names:
                raise ValueError("本批缺少函数：" + ", ".join(sorted(names - batch.keys())))
            return batch

        definitions.update(ask(dict(body_context, phase="definitions", interface=header, functions=group,
                                    compilerEmittable=sorted(implicit & names)),
                               accept_bodies))
    parts = [header.rstrip()]
    offset = len(parts[0].encode())
    spans = {}
    for name in symbols:
        part = definitions[name]
        if part is None:
            continue
        start = offset + 2
        offset = start + len(part.encode())
        spans[name] = [start, offset]
        parts.append(part)
    return "\n\n".join(parts) + "\n", dict(
        calls[0], batches=len(groups), interfaceCalls=interface_calls, modelCalls=len(calls),
        compilerEmitted=[name for name in symbols if definitions[name] is None],
        sourceMap=dict(sharedBytes=len(parts[0].encode()), functions=spans),
        evidenceQueries=[q for c in calls for q in c.get("evidenceQueries", [])])
