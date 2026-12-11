"""Assemble independently generated definitions around a single translation-unit interface."""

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
    while inner.type in ("linkage_specification", "namespace_definition", "declaration_list"):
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
        raise ValueError(symbol + " 缺少完整函数定义")
    if language == "c" and declarator_name(inner) != symbol:
        raise ValueError(symbol + " 的函数名与 ELF 不符")
    return node.text.decode()


def assemble(groups, context, lookup, generate, check_source):
    language = context["toolchain"].get("language", "c")
    catalog = [
        dict(name=u["name"], address=u["address"], hidden=u.get("hidden", False), local=u.get("local", False),
             signature=u["code"].partition("{")[0][:500], entry=u["asm"].splitlines()[:6])
        for group in groups for u in group
    ]
    symbols = [u["name"] for u in catalog]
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
                request = dict(request, validationError=str(exc))

    def accept_header(answer):
        header = check_source(answer, declarations=True, language=language)
        return header, shared_declarations(header, language, symbols)

    header, shared = ask(dict(context, phase="interface", functions=catalog), accept_header)
    interface_calls = len(calls)
    definitions = {}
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
                batch[name] = definition(check_source(row["source"], language=language), name, language, shared)
            if batch.keys() != names:
                raise ValueError("本批缺少函数：" + ", ".join(sorted(names - batch.keys())))
            return batch

        definitions.update(ask(dict(context, phase="definitions", interface=header, functions=group),
                               accept_bodies))
    parts = [header.rstrip()]
    offset = len(parts[0].encode())
    spans = {}
    for name in symbols:
        part = definitions[name]
        start = offset + 2
        offset = start + len(part.encode())
        spans[name] = [start, offset]
        parts.append(part)
    return "\n\n".join(parts) + "\n", dict(
        calls[0], batches=len(groups), interfaceCalls=interface_calls, modelCalls=len(calls),
        sourceMap=dict(sharedBytes=len(parts[0].encode()), functions=spans),
        evidenceQueries=[q for c in calls for q in c.get("evidenceQueries", [])])
