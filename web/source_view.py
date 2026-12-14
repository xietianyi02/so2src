"""Read only C/C++ delivery files. Never follow a URL into a run or attempt directory."""

import json
from collections import defaultdict
from pathlib import PurePosixPath
import re
from zipfile import ZipFile

import rebuild
from forensics import source_paths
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
                and not (path / "boundaries.json").is_symlink()
                and (path / "boundaries.json").is_file()
            ):
                download = path / "project.zip"
                yield dict(id="export-" + path.name, name=path.name, archived=True,
                           downloadable=not download.is_symlink() and download.is_file())


def _verified_instructions(row, proof):
    """Display a whole result only for a matching independent replay and original."""
    if not isinstance(row, dict) or not isinstance(proof, dict):
        return
    replay = row.get("replay")
    count = proof.get("matchedInstructions")
    if (row.get("wholeLibrary") is True and row.get("mode") != "candidate" and isinstance(replay, dict)
            and replay.get("network") is False
            and proof.get("exact") is True and proof.get("executableMappingsEqual") is True
            and proof.get("boundariesConfirmed") is True and type(count) is int and count > 0
            and all(type(proof.get(k)) is int for k in ("originalInstructions", "rebuiltInstructions"))
            and proof.get("originalInstructions") == proof.get("rebuiltInstructions") == count
            and all(isinstance(d, str) and re.fullmatch("[0-9a-f]{64}", d)
                    for d in (row.get("originalSha256"), replay.get("sha256")))
            and proof.get("originalSha256") == row["originalSha256"]
            and proof.get("rebuiltSha256") == replay["sha256"]):
        return dict(matchedInstructions=count, originalInstructions=count)


def related_candidates(data, run):
    """Link separate replay archives by original digest, never by library name."""
    index = run / "index.json"
    try:
        digest = json.loads(index.read_text())["sha256"]
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            return
    except (OSError, KeyError, ValueError, TypeError):
        return
    candidates = []
    for item in archives(data):
        path = data / "exports" / item["name"] / "boundaries.json"
        try:
            if path.is_symlink() or path.stat().st_size > LIMIT:
                continue
            row = json.loads(path.read_text())
            if not isinstance(row, dict) or row.get("originalSha256") != digest:
                continue
            if row.get("wholeLibrary") is True:
                proof = path.with_name("independent.json")
                if proof.is_symlink() or proof.stat().st_size > LIMIT:
                    continue
                if result := _verified_instructions(row, json.loads(proof.read_text())):
                    yield dict(item, matched=result["matchedInstructions"], total=result["originalInstructions"],
                               wholeLibrary=True)
            elif (row.get("mode") == "candidate"
                    and type(row.get("matchedInstructions")) is int
                    and type(row.get("originalInstructions")) is int
                    and 0 <= row["matchedInstructions"] <= row["originalInstructions"] > 0):
                candidates.append(dict(item, matched=row["matchedInstructions"], total=row["originalInstructions"]))
        except (OSError, ValueError):
            continue
    yield from candidates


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


def _legacy_headers(graph_path, digest, units, initializers):
    """Read-only labels for existing jobs. Never attribute a fragment by its generated name."""
    if (not digest or graph_path.is_symlink() or not graph_path.is_file()
            or graph_path.stat().st_size > LIMIT):
        return {}
    graph = json.loads(graph_path.read_bytes())
    if graph.get("originalSha256") != digest:
        return {}
    entities = graph["entities"]
    roots, objects = defaultdict(set), {}
    for node in entities.values():
        source = node.get("tu")
        tu = units.get(source)
        if not tu or tu.get("evidence") != "DWARF" or node.get("confidence") != "confirmed":
            continue
        # Older manifests omitted comp_dir. Only strip a unique prefix witnessed
        # by a function recorded in the CU's own relative source file.
        if node.get("kind") == "FuncNode" and node.get("cu") == tu.get("cuOffset"):
            sig = node.get("signature") or {}
            original = source_paths.relative_file(tu.get("originalFile"))
            if original and sig.get("origin") == "project" and sig.get("file"):
                absolute = PurePosixPath(sig["file"])
                parts = PurePosixPath(original).parts
                if absolute.is_absolute() and absolute.parts[-len(parts):] == parts:
                    roots[source].add(absolute.parents[len(parts) - 1])
        decl = node.get("sourceDeclaration")
        if node.get("role") == "object" and decl and decl.get("origin") == "project":
            ref = decl["declaration"]
            for symbol in node["symbols"]:
                key = source, symbol, ref["cu"], ref["die"]
                if objects.setdefault(key, decl) != decl:
                    objects[key] = None

    result = {}
    for address, fn in initializers.items():
        owner = entities.get("init:" + address, {})
        source = owner.get("tu")
        if source not in units or len(roots[source]) != 1:
            continue
        root, = roots[source]
        for item in fn.get("sourceIncludes", ()):
            file = "include/" + item["header"]
            if (not item.get("typed") or file not in owner.get("definitionHeaders", ())
                    or file not in units[source].get("extraHeaders", ())):
                continue
            start, end = item["rows"]
            if not 0 <= start < end <= len(fn["events"]):
                continue
            symbols = {(row["write"] or {}).get("symbol") for row in fn["events"][start:end] if "write" in row}
            stores = fn.get("objectStores", {})
            if not symbols or len(symbols) != item["count"] or not symbols <= stores.keys():
                continue
            declarations = []
            for symbol in symbols:
                ref = stores[symbol]
                declarations.append(objects.get((source, symbol, ref["cu"], ref["die"])))
            if not all(declarations):
                continue
            paths = {source_paths.relative_file(d["file"], root) for d in declarations}
            if len(paths) == 1 and (path := paths.pop()):
                result[file] = source_paths.header_origin(path, [d["line"] for d in declarations], "initializer")
    return result


def _origins(names, read, graph_path, digest):
    if "project.json" not in names:
        return {}
    units = {tu["source"]: tu for tu in json.loads(read("project.json"))["units"]}
    result = {}
    for source, tu in units.items():
        path = source_paths.relative_file(tu.get("originalPath", tu.get("originalFile")))
        if path and tu.get("evidence") in ("DWARF", "STT_FILE"):
            result[source] = dict(kind="source", path=path, evidence=tu["evidence"])
        result[tu["header"]] = dict(kind="types")
        for name in tu.get("extraHeaders", ()):
            origin = tu.get("headerOrigins", {}).get(name, {})
            kind = origin.get("kind", "generated")
            path = source_paths.relative_file(origin.get("path"))
            result[name] = source_paths.header_origin(path, [origin.get("firstLine"), origin.get("lastLine")], kind)
    if graph_path and "init-evidence.json" in names and any("headerOrigins" not in t for t in units.values()):
        try:
            initializers = json.loads(read("init-evidence.json"))["initializers"]
            result.update(_legacy_headers(graph_path, digest, units, initializers))
        except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
            pass  # Optional provenance cannot prevent browsing a delivery.
    return result


def _read(names, read, filename, graph_path=None):
    files = sorted(n for n in names if is_source(n))
    if not files:
        raise FileNotFoundError("此任务尚无可浏览的源码")
    if filename is not None:
        if filename not in files:
            raise FileNotFoundError("源码文件不存在")
        content = read(filename)
        return dict(tokens=_tokens(content, filename), size=len(content))
    ledger = digest = None
    if "boundaries.json" in names:
        data = json.loads(read("boundaries.json"))
        digest = data.get("originalSha256")
        ledger = {k: data[k] for k in ("exact", "total", "wholeLibrary", "functions", "error", "mode") if k in data}
        if data.get("mode") == "candidate":
            ledger.update({k: data[k] for k in ("matchedInstructions", "originalInstructions") if k in data})
        elif data.get("wholeLibrary") and "independent.json" in names:
            proof = _verified_instructions(data, json.loads(read("independent.json")))
            if proof:
                ledger.update(proof)
            else:
                ledger.update(wholeLibrary=False, proofMismatch=True)
    try:
        origins = _origins(names, read, graph_path, digest)
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
        origins = {}
    return dict(files=files, boundaries=ledger,
                origins={k: origins[k] for k in files if k in origins and not k.startswith("unrecovered/")})


def browse(path, filename=None, *, graph_path=None):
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
        return _read(names, read_member, filename, graph_path)
