"""Read Itanium ABI nodes from the installed LLVM parser, never C++ source text."""

import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


def parse(names):
    """Index actual ELF names. Failure disables just the affected ABI inference."""
    import ziglang

    names = sorted({s for s in names if s.startswith("_Z") and s.isascii() and s.isidentifier()
                    and len(s) <= 4096})
    if not names:
        return {}, None
    cxx = shutil.which("clang++") or shutil.which("c++")
    root = Path(ziglang.__file__).parent / "lib/libcxxabi"
    if not cxx or not (root / "src/demangle/ItaniumDemangle.h").is_file():
        return {}, "LLVM Itanium headers or C++ compiler unavailable"
    result = {}
    try:
        with TemporaryDirectory(prefix="so2src-itanium-") as tmp:
            tool = Path(tmp) / "itanium"
            command = [cxx, "-std=c++17", "-DNDEBUG", "-I", root / "src", "-I", root / "include",
                       Path(__file__).with_name("itanium_ast.cpp"), "-o", tool]
            built = subprocess.run(command, cwd=tmp, capture_output=True, timeout=90)
            if built.returncode:
                return {}, built.stderr[:1200].decode(errors="replace")
            for start in range(0, len(names), 128):
                batch = names[start:start+128]
                process = subprocess.run([tool], input="\n".join(batch)+"\n", cwd=tmp,
                                         capture_output=True, text=True, timeout=10)
                rows = process.stdout.splitlines()
                if not process.returncode and len(rows) == len(batch):
                    for key, row in zip(batch, rows, strict=True):
                        tree = json.loads(row)
                        if isinstance(tree, list) and tree:
                            result[key] = tree
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return result, str(exc)[:500]
    return result, None


def qualified(node):
    """Simple identifier paths only. Reject operators, tags, locals and templates."""
    if not node:
        return ()
    if node[0] == "NameType" and node[1].isascii() and node[1].isidentifier():
        return (node[1],)
    if node[0] in ("NestedName", "QualifiedName"):
        left, right = qualified(node[1]), qualified(node[2])
        if left and right:
            return left + right
    return ()


def function(node):
    if not node or node[0] != "FunctionEncoding":
        return None
    _, result, name, arguments, attributes, requires, cv, ref = node
    if attributes or requires:
        return None
    return dict(name=qualified(name), parameters=arguments, result=result, cv=cv, ref=ref)


def template_method(node):
    """Return a specialization's *separate* name, arguments and method."""
    fn = function(node)
    if not fn or node[2][0] != "NestedName":
        return
    _, owner, selector = node[2]
    if owner[0] != "NameWithTemplateArgs" or selector[0] != "NameType":
        return
    _, primary, args = owner
    if (args[0] != "TemplateArgs" or args[2] or not (path := qualified(primary))
            or not qualified(selector)):
        return
    return path, args[1], selector[1]


def method_instance(node):
    """A templated member of an ordinary record, with concrete argument packs.

    The pack in the template-id and its expansion in the function type
    are distinct nodes. Do not count an empty pack as an ABI parameter.
    """
    fn = function(node)
    if not fn or node[2][0] != "NameWithTemplateArgs":
        return
    _, primary, arguments = node[2]
    path = qualified(primary)
    if len(path) < 2 or arguments[0] != "TemplateArgs" or arguments[2]:
        return
    expanded = []
    for arg in fn["parameters"]:
        if arg[0] == "ParameterPackExpansion":
            if arg[1][0] != "ParameterPack":
                return
            expanded.extend(arg[1][1])
        else:
            expanded.append(arg)
    return dict(fn, name=path, templates=arguments[1], parameters=expanded)


def lifetime(node):
    """Return the owner, special-member kind and ABI variant as distinct facts."""
    fn = function(node)
    if not fn or fn["cv"] or fn["ref"] or fn["result"] or node[2][0] != "NestedName":
        return None
    _, name, part = node[2]
    if part[0] != "CtorDtorName" or not (owner := qualified(name)):
        return None
    return dict(owner=owner, role="destructor" if part[2] else "constructor",
                variant=part[3], parameters=fn["parameters"])


def standard_type(tree):
    """Expand the standard substitutions from LLVM's SpecialSubKind enum."""
    if tree[0] == "SpecialSubstitution":
        return ("std", ("allocator", "basic_string", "string", "istream", "ostream", "iostream")[tree[1]])
    return qualified(tree)


def stream_insertion(tree):
    """Recognize the standard stream insertion ABI via LLVM expression/type nodes."""
    if not tree or tree[0] != "FunctionEncoding":
        return
    name, params = tree[2:4]
    base = name[1] if name[0] == "NameWithTemplateArgs" else name
    if base[0] != "NestedName" or base[2] != ["NameType", "operator<<"]:
        return
    owner = standard_type(base[1])
    if owner == ("std", "ostream") and len(params) == 1:
        return params[0]
    if (owner == ("std",) and len(params) == 2 and params[0][0] == "ReferenceType"
            and params[0][1][0] == "NameWithTemplateArgs"
            and standard_type(params[0][1][1]) == ("std", "basic_ostream")):
        return params[1]
