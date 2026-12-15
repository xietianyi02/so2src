"""Read-only signature evidence for the workbench and the model. Never emit source."""
from contextlib import closing
from functools import lru_cache
import json
import shutil
import sqlite3
import subprocess

from source_batches import LANGUAGES, Parser
from forensics.ir import arity


def demangle(names):
    names = list(dict.fromkeys(n for n in names if n.startswith("_Z") and n.isascii()
                               and n.isidentifier() and len(n) <= 4096))
    tool = shutil.which("c++filt")
    result = {}
    if tool:
        for start in range(0, len(names), 512):
            batch = names[start:start+512]
            try:
                lines = subprocess.run([tool, "-n"], input="\n".join(batch)+"\n", text=True,
                                       capture_output=True, timeout=5, check=True).stdout.splitlines()
            except (OSError, UnicodeError, subprocess.SubprocessError):
                break
            if len(lines) == len(batch):
                result.update((n, s) for n, s in zip(batch, lines) if s and s != n)
    return result


def _debug_rows(graph):
    ambiguous = {c["entity"] for c in graph["conflicts"] if c["reason"] == "ambiguous-signature"}
    for key, node in graph["entities"].items():
        if node["kind"] != "FuncNode" or not node.get("signature"):
            continue
        sig = node["signature"]
        yield hex(node["address"]), dict(
            ambiguous=key in ambiguous, qualified=sig["qualified"], linkage=sig["linkage"],
            result=sig["result"], role=sig["role"], file=sig.get("file"), line=sig.get("line"),
            variadic=sig["variadic"], parameters=[p for p in sig["parameters"] if not p["artificial"]],
            artificial=sum(p["artificial"] for p in sig["parameters"]))


def publish(path, graph):
    # Store a small projection. Never load an entire dependency graph per page.
    with closing(sqlite3.connect(path, timeout=30)) as db:
        if db.execute("SELECT snapshot FROM metadata").fetchone()[0] != graph["originalSha256"]:
            raise ValueError("签名与取证快照不匹配")
        with db:
            db.executemany("UPDATE symbols SET debug=? WHERE address=?",
                           ((json.dumps(sig, ensure_ascii=False), a) for a, sig in _debug_rows(graph)))


@lru_cache(maxsize=2)
def _legacy_graph(path, snapshot, modified):
    graph = json.loads(path.read_bytes())
    return dict(_debug_rows(graph)) if graph["originalSha256"] == snapshot else {}


def indexed(db):
    return "debug" in {row[1] for row in db.execute("PRAGMA table_info(symbols)")}


def evidence(db, work, address):
    if indexed(db):
        row = db.execute("SELECT name,display,debug FROM symbols WHERE address=?", (address,)).fetchone()
        if row:
            raw, display, debug = row
            return raw, display, json.loads(debug) if debug else None
    else:
        row = db.execute("SELECT name FROM symbols WHERE address=?", (address,)).fetchone()
        if row:
            raw, = row
            debug = None
            path = work / "dependency-graph.json"
            try:
                stat = path.stat()
                if stat.st_size <= 16 << 20:
                    snapshot, = db.execute("SELECT snapshot FROM metadata").fetchone()
                    debug = _legacy_graph(path, snapshot, stat.st_mtime_ns).get(address)
            except (OSError, ValueError, KeyError, TypeError):
                pass
            return raw, demangle([raw]).get(raw), debug
    raise ValueError("未找到该函数入口")


def _parameters(decl):
    while decl:
        if decl.type == "function_declarator":
            return decl.child_by_field_name("parameters")
        decl = decl.child_by_field_name("declarator")


def _symbol_count(display):
    if not display:
        return None
    # Parse the demangler's parameter list structurally, including nested declarators.
    root = Parser(LANGUAGES["c++"]).parse(("void " + display + ";").encode()).root_node
    if root.has_error or root.named_child_count != 1:
        return None
    params = _parameters(root.named_children[0])
    if params and b"..." not in params.text and all(
            p.type == "parameter_declaration" for p in params.named_children):
        return params.named_child_count


def _observation(code, language):
    if not code or language not in LANGUAGES or len(code) > 512 * 1024:
        return None, None
    root = Parser(LANGUAGES[language]).parse(code.encode()).root_node
    definitions = [n for n in root.named_children if n.type == "function_definition"]
    if len(definitions) != 1:
        return None, None
    fn, = definitions
    params = _parameters(fn)
    body = fn.child_by_field_name("body")
    if not params or params.has_error or not body or fn.child_by_field_name("declarator").has_error:
        return None, None
    header = code.encode()[fn.start_byte:body.start_byte].decode().strip()
    if any(p.type not in ("parameter_declaration", "comment") for p in params.named_children):
        return header, None
    try:
        return header, arity(fn.text.decode(), language)
    except RecursionError:
        return header, None


def _type_label(item):
    # Preserve the DWARF modifier path rather than inventing a C++ declarator.
    return " → ".join([*item["modifiers"], item["name"]])


def review(db, work, address, views):
    raw, display, debug = evidence(db, work, address)
    notes, unresolved, counts = [], [], {}
    placeholder = raw == "sub_" + address.removeprefix("0x")
    title = display or ("原名未知" if placeholder else raw)
    source = "C++ 符号解修饰" if display else ("地址占位名" if placeholder else "取证索引")
    abi = _symbol_count(display)
    expected = abi
    if abi is not None:
        notes.append(f"C++ 符号支持 {abi} 个显式参数")
    rejected = bool(debug and (debug["ambiguous"] or (
        debug["linkage"] and debug["linkage"] != raw and not placeholder)))
    if rejected:
        unresolved.append("DWARF 有多个签名或链接名与索引不符，未采用该声明")
        debug = None
    result = None
    if debug:
        name = debug["qualified"]
        if name and "<anonymous>" not in name:
            notes.append("DWARF 声明名 " + name)
            if not display:
                title, source = name, "DWARF"
        if debug["file"]:
            notes.append("声明位置 " + debug["file"] + (f':{debug["line"]}' if debug["line"] else ""))
        params = debug["parameters"]
        labels = [_type_label(p) for p in params]
        if debug["variadic"]:
            labels.append("…")
        notes.append("DWARF 显式参数 " + ("，".join(labels) or "无"))
        if debug["artificial"]:
            notes.append(f'另有 {debug["artificial"]} 个编译器隐式参数，工具可能将其列出')
        if debug["variadic"] or (abi is not None and abi != len(params)):
            expected = None
            unresolved.append("可变参数或 DWARF 与符号参数数量不符，暂不裁决")
        else:
            expected = len(params)
        if debug["role"] in ("constructor", "destructor"):
            result = "不适用（构造或析构函数）"
        else:
            result = _type_label(debug["result"])
        notes.append("DWARF 返回类型 " + result)
    if not debug and not rejected:
        notes.append("该作业未索引到可用的 DWARF 签名")
    if result is None:
        unresolved.append("返回类型未确认，不能仅凭伪代码推定")
    for view in views:
        header, count = _observation(view["code"], view["language"])
        counts[view["engine"]] = count
        view["signature"] = header
        view["parameterNote"] = "参数数量未知" if count is None else f"列出 {count} 个参数"
    observed = {n for n in counts.values() if n is not None}
    # A presentation difference is not a canonical type comparison.
    headers = {" ".join(v["signature"].split()) for v in views if v["signature"]}
    if len(observed) > 1:
        notes.append("工具列出的参数数量不一致")
    elif len(headers) > 1:
        unresolved.append("工具签名写法不同，名称、类型别名和调用约定需进一步核实")
    if expected is None:
        unresolved.append("显式参数数量未确认，需核对 ABI 和调用点")
    else:
        different = [k for k, n in counts.items() if n is not None and n != expected]
        if different:
            notes.append("、".join(different) + " 与显式参数数量不同，需区分隐式参数和寄存器推断")
    if any(n is None for n in counts.values()):
        unresolved.append("部分工具缺少可可靠解析的签名")
    return dict(title=title, source=source, symbol=raw, notes=notes, unresolved=unresolved,
                differentHeaders=len(headers) > 1, ambiguousDwarf=rejected,
                explicitParameters=expected, symbolParameters=abi, toolParameters=counts,
                dwarfParameters=len(debug["parameters"]) if debug and not debug["variadic"] else None,
                hasDwarfResult=result is not None)
