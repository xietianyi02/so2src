"""Validate generated translation units before they reach any compiler."""

import re
from io import StringIO

from pcpp import Action, OutputDirective, Preprocessor

from source_batches import parse

# Preprocessor replacement lists and pragma arguments are opaque Tree-sitter nodes.
# Tokenize these too, without interpreting the contents of comments or literals.
IGNORED = (
    r'(?P<comment>/\*[\s\S]*?\*/|//[^\n]*)'
    r'|(?P<string>(?:u8|[LuU])?R"(?P<delimiter>[^\s()\\]{0,16})\([\s\S]*?\)(?P=delimiter)"'
    r'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\')'
)
TOKENS = re.compile(IGNORED + r"|(?P<number>\d(?:[\w.]|'[\w])*)"
                    + r'|(?P<token>[\w$]+|%:|##|\?\?|[^\s])')
LOCATIONS = re.compile(IGNORED + r'|^#[ \t]+\d+[ \t]+"(?P<file>[^"\n]*)".*$', re.MULTILINE)
ASM = {"asm", "__asm", "__asm__"}
FORBIDDEN = ASM | {"_Pragma", "__pragma", "__has_include", "__has_include_next", "__has_embed",
                   "??", "%:", "\\", "_declspec", "__declspec", "__declspec__"}
DATA_SECTIONS = {'".data"', '".rodata"', '".bss"', '".data.rel.ro"'}
HEADER = re.compile(r"<[\w+-][\w.+-]*(?:/[\w+-][\w.+-]*)*>", re.ASCII)


def tokens(text):
    return [m.group() for m in TOKENS.finditer(text) if m.lastgroup != "comment"]


def walk(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.named_children))


def normalize_name(word):
    return word.removeprefix("__").removesuffix("__")


def declares_function(declarator):
    kind = None
    node = declarator
    while node:
        if node.type in ("function_declarator", "pointer_declarator", "array_declarator", "reference_declarator"):
            kind = node.type
        if node.type == "parenthesized_declarator":
            node = next(iter(node.named_children), None)
        else:
            node = node.child_by_field_name("declarator")
    return kind == "function_declarator"


def check_attribute(node, sections):
    if node.type == "attribute":
        attributes = [(node.child_by_field_name("name"), node)]
    else:
        args = next((n for n in node.named_children if n.type == "argument_list"), None)
        attributes = [(n.child_by_field_name("function") or n, n) for n in args.named_children] if args else []
    data_names = []
    for ident, attr in attributes:
        name = normalize_name(ident.text.decode())
        if name == "naked":
            raise ValueError("候选包含 naked 属性")
        if name == "section":
            args = next((n for n in attr.named_children if n.type == "argument_list"), None)
            parent = node.parent
            while parent and parent.type not in ("declaration", "function_definition"):
                parent = parent.parent
            if (not args or len(args.named_children) != 1 or args.named_children[0].text.decode() not in sections
                    or not parent or parent.type != "declaration"
                    or any(declares_function(d) for d in parent.children_by_field_name("declarator"))):
                raise ValueError("section 属性必须指向已知的非执行数据节")
            data_names.append(ident)
    return data_names


def check_directive(node):
    name = node.child_by_field_name("directive").text.decode().lstrip("#").strip()
    argument = node.child_by_field_name("argument")
    words = tokens(argument.text.decode()) if argument else []
    if name == "undef" and len(words) == 1 and words[0].isidentifier():
        return
    if name == "pragma":
        if words == ["once"]:
            return
        if words[:2] == ["pack", "("] and words[-1:] == [")"]:
            args = words[2:-1]
            # pack(), pack(n), pack(push/pop[, id][, n]). The target can expand
            # a named alignment. Keep the token boundaries of the pragma itself.
            atom = r"(?:0|1|2|4|8|16|[a-zA-Z_]\w*)"
            if not args or (args[1::2] == [","] * (len(args) // 2)
                            and len(args) in (1, 3, 5)
                            and all(re.fullmatch(atom, w) for w in args[::2])
                            and (len(args) == 1 or args[0] in ("push", "pop"))):
                return
    raise ValueError("不允许的预处理指令 #" + name)


class MacroCheck(Preprocessor):
    """Expand user-defined token pastes without opening any include files."""
    def on_directive_handle(self, directive, toks, ifpassthru, precedingtoks):
        if directive.value == "include":
            raise OutputDirective(Action.IgnoreAndRemove)
        return super().on_directive_handle(directive, toks, ifpassthru, precedingtoks)

    def on_file_open(self, is_system_include, includepath):
        raise ValueError("宏检查不读取外部文件")

    def on_error(self, file, line, msg):
        raise ValueError(f"宏展开第 {line} 行 · {msg}")


def check_expansion(expanded, language, **policy):
    words = tokens(expanded)
    if FORBIDDEN.intersection(words) or "##" in words:
        raise ValueError("宏在候选源码中展开了汇编或受限操作")
    if "#" in words or any(normalize_name(w) in {"naked", "section"} for w in words):
        safe_source(expanded, declarations=True, language=language, **policy)


def safe_source(text, *, declarations=False, language="c", controlled_headers=(), data_sections=None):
    sections = DATA_SECTIONS if data_sections is None else {f'"{s}"' for s in data_sections if re.fullmatch(r"[.a-zA-Z0-9_-]+", s)}
    text = text.strip()
    if text.startswith("```"):
        match = re.fullmatch(r"```(?:c|cpp|c\+\+)?\s*\n(.*?)\n```", text, re.S | re.I)
        text = match[1] if match else ""
    if not text or language not in ("c", "c++"):
        raise ValueError("缺少完整 C/C++ 源码或语言无效")
    # Splicing precedes both comment recognition and preprocessing. Trigraphs
    # can create a splice even inside an apparent comment.
    if "\x00" in text or re.search(r"\?\?[=/\x27()!<>-]", text):
        raise ValueError("候选包含不允许的字符或三字符组")
    logical = re.sub(r"\\[ \t]*\n", "", text.replace("\r\n", "\n").replace("\r", "\n")) + "\n"
    words = tokens(logical)
    if any(a in ASM and b == "(" for a,b in zip(words, words[1:])):
        raise ValueError('不允许汇编或 asm 名称标签。外部导入可将 ELF 修饰名用作 extern "C" 标识符。')
    root = parse(logical, language)
    lexical = bytearray(logical.encode())
    has_function = False
    macros = set()
    controlled_headers = set(controlled_headers)
    for node in walk(root):
        if root.has_error and node.has_error:
            if node.type in ("attribute", "attribute_specifier", "preproc_include", "preproc_call",
                             "preproc_def", "preproc_function_def"):
                raise ValueError("无法确认属性或预处理指令范围")
            if node.is_error and any(t in {"#", "##", "import"} or normalize_name(t) in {"section", "naked"}
                                     for t in tokens(node.text.decode())):
                raise ValueError("无法确认受限语法范围")
        if node.type in ("gnu_asm_expression", "asm_statement", "ms_asm_block", "import_declaration"):
            raise ValueError("不允许汇编或外部导入")
        if node.type == "function_definition":
            has_function = True
        elif node.type == "preproc_include":
            path = node.child_by_field_name("path")
            name = path.text.decode()
            system = path.type == "system_lib_string" and HEADER.fullmatch(name)
            local = (path.type == "string_literal" and name[1:-1] in controlled_headers
                     and HEADER.fullmatch("<" + name[1:-1] + ">"))
            if ".." in name or not (system or local):
                raise ValueError("include 只允许相对的系统头或显式登记的项目头")
            lexical[path.start_byte:path.end_byte] = b" " * (path.end_byte - path.start_byte)
        elif node.type == "preproc_call":
            check_directive(node)
        elif node.type in ("preproc_def", "preproc_function_def"):
            macros.add(node.child_by_field_name("name").text.decode())
            value = node.child_by_field_name("value")
            if value and any(normalize_name(w) in {"naked", "section"} for w in tokens(value.text.decode())):
                raise ValueError("宏替换体不能指定 naked 或段放置")
        elif node.type in ("attribute", "attribute_specifier"):
            for ident in check_attribute(node, sections):
                lexical[ident.start_byte:ident.end_byte] = b" " * (ident.end_byte - ident.start_byte)
        elif node.type in ("comment", "string_literal", "char_literal", "raw_string_literal"):
            lexical[node.start_byte:node.end_byte] = b" " * (node.end_byte - node.start_byte)
        elif node.type.startswith("preproc_") and node.type not in {
            "preproc_params", "preproc_arg", "preproc_directive", "preproc_defined",
            "preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif",
        }:
            raise ValueError("不支持的预处理语法 " + node.type)
    # A macro can supply either the attribute name or its arguments, even
    # through other macros. Refuse ambiguous placement before expansion.
    words = tokens(lexical.decode())
    if root.has_error and any(normalize_name(w) in {"naked", "section"} for w in words):
        raise ValueError("无法确认属性的作用范围")
    if FORBIDDEN.intersection(words):
        raise ValueError("候选包含不允许的汇编、预处理操作或外部输入")
    depth = 0
    for i, word in enumerate(words):
        if word == "(" and (depth or (i and words[i-1] in macros)):
            depth += 1
        elif depth and word == ")":
            depth -= 1
        elif depth and normalize_name(word) in {"naked", "section"}:
            raise ValueError("不能通过宏参数指定 naked 或段放置")
    if "##" in words:
        preprocessor = MacroCheck()
        preprocessor.line_directive = None
        preprocessor.parse(logical)
        output = StringIO()
        preprocessor.write(output)
        check_expansion(output.getvalue(), language, controlled_headers=controlled_headers, data_sections=data_sections)
    if not declarations and not has_function:
        raise ValueError("没有取得完整的函数定义")
    return text.strip() + "\n"


def check_expanded(path, language, sources=("candidate.c",), **policy):
    """Inspect tokens attributed to the candidate by its actual target preprocessor."""
    text = path.read_text(encoding="utf-8")
    owned = seen = False
    parts = []
    start = 0
    for match in LOCATIONS.finditer(text):
        location = match["file"]
        if location is None:
            continue
        if owned:
            parts.append(text[start:match.start()])
        owned = location.removeprefix("./") in sources
        seen |= owned
        start = match.end()
    if not seen:
        raise ValueError("目标预处理输出缺少候选源码位置")
    if owned:
        parts.append(text[start:])
    check_expansion("".join(parts), language, **policy)
