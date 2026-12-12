"""Read only C/C++ delivery files. Never follow a URL into a run or attempt directory."""

import json
import re
from zipfile import ZipFile

import rebuild
from source_batches import LANGUAGES, Parser

LIMIT = 16 * 1024 * 1024
EXTENSIONS = (".c", ".cpp", ".h", ".hpp")


def archives(data):
    folder = data / "exports"
    if folder.is_dir() and not folder.is_symlink():
        for path in sorted(folder.iterdir()):
            if (
                re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", path.name)
                and not path.is_symlink()
                and (path / "boundaries.json").is_file()
            ):
                yield dict(id="export-" + path.name, name=path.name, archived=True)


def is_source(name):
    return (
        name.endswith(EXTENSIONS)
        and "\\" not in name
        and not any(ord(c) < 32 for c in name)
        and rebuild.valid_input(name.removeprefix("unrecovered/"))
    )


def _tokens(raw, name):
    if len(raw) > 1024 * 1024:
        return [("", raw.decode())]
    root = Parser(LANGUAGES["c" if name.endswith(".c") else "c++"]).parse(raw).root_node
    stack, pieces, start = [root], [], 0
    while stack:
        node = stack.pop()
        t = node.type
        if t == "comment":
            color = "comment"
        elif t in ("string_literal", "char_literal", "system_lib_string", "raw_string_literal"):
            color = "string"
        elif t in ("number_literal", "true", "false", "null", "nullptr"):
            color = "number"
        elif t in ("primitive_type", "type_identifier", "namespace_identifier"):
            color = "type"
        elif not node.is_named and (t.startswith("#") or t.isalpha()):
            color = "keyword"
        elif (
            t in ("identifier", "field_identifier")
            and node.parent
            and node.parent.type in ("function_declarator", "call_expression", "qualified_identifier")
        ):
            color = "function"
        else:
            stack.extend(reversed(node.children))
            continue
        if node.is_missing or node.start_byte < start:
            continue
        if node.start_byte > start:
            pieces.append(("", raw[start : node.start_byte].decode()))
        pieces.append((color, node.text.decode()))
        start = node.end_byte
    if start < len(raw):
        pieces.append(("", raw[start:].decode()))
    return pieces


def _read(names, read, filename):
    files = sorted(n for n in names if is_source(n))
    if not files:
        raise FileNotFoundError("此任务尚无可浏览的源码")
    if filename is not None:
        if filename not in files:
            raise FileNotFoundError("源码文件不存在")
        content = read(filename)
        return dict(tokens=_tokens(content, filename), size=len(content))
    ledger = None
    if "boundaries.json" in names:
        data = json.loads(read("boundaries.json"))
        ledger = {k: data[k] for k in ("exact", "total", "wholeLibrary", "functions", "error") if k in data}
    return dict(files=files, boundaries=ledger)


def browse(path, filename=None):
    if path.is_symlink():
        raise ValueError("不支持符号链接")
    if path.is_dir():
        entries = {
            f.relative_to(path).as_posix(): f
            for f in path.rglob("*")
            if f.is_file() and not f.is_symlink() and f.resolve() == path.resolve() / f.relative_to(path)
        }

        def read(name):
            if entries[name].stat().st_size > LIMIT:
                raise ValueError("文件超过 16 MiB，请在本地工程查看")
            return entries[name].read_bytes()

        return _read(entries, read, filename)
    with ZipFile(path) as archive:

        def read_member(name):
            if archive.getinfo(name).file_size > LIMIT:
                raise ValueError("文件超过 16 MiB，请下载工程查看")
            return archive.read(name)

        names = archive.namelist()
        if len(set(names)) != len(names):
            raise ValueError("归档文件名重复")
        return _read(names, read_member, filename)
