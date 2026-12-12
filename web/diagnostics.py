"""Convert build errors and address differences into bounded repair actions."""

import json
import re

from toolchains import host_clang
import source_batches


def build_failure(logs, source, language, dependencies):
    error = next(
        (line.strip() for line in logs[-1]["stderr"].splitlines() if "error:" in line),
        logs[-1]["stderr"].strip()[:500],
    )
    if "undefined symbol" in logs[-1]["stderr"]:
        return dict(
            action="resolve-imports",
            error=error,
            needed=dependencies,
            symbols=re.findall(r"undefined symbol: ([^\n]+)", logs[-1]["stderr"]),
        )
    sources = source.values() if isinstance(source, dict) else (source.encode(),)
    if language == "c" and any(b"::" in data for data in sources):
        return dict(action="check-cxx-declarations", error=error)
    if logs[-1]["code"] in (124, 127):
        return dict(action="inspect-toolchain", error=error)
    return dict(action="isolate-functions", error=error)


def namespace_declaration(code):
    # A standalone qualified definition needs the namespace and a prior declaration.
    # Only synthesize a declaration whose entire simple scalar signature is visible.
    signature = re.match(
        r"^([\w\s*]+?)\s+((?:[A-Za-z_]\w*::)+)([A-Za-z_]\w*)(\([^(){};]*\))\s*\{", code
    )
    if not signature or "::" in signature[4] or re.search(r"\bthis\b", signature[4]):
        return code
    decl = f"{signature[1]} {signature[3]}{signature[4]};"
    for name in reversed(signature[2][:-2].split("::")):
        decl = f"namespace {name} {{ {decl} }}"
    return decl + "\n" + code


def function_span(run, path, language, name, profile=None):
    # C identifiers are already linker names. Byte offsets do not require a
    # host preprocessor and the chosen compiler checks the replacement on build.
    if language == "c":
        try:
            tree = source_batches.parse(path.read_text(), language)
        except ValueError:
            return None
        matches = [node for node in source_batches.descendants(tree, "function_definition")
                   if source_batches.declarator_name(node) == name]
        return (matches[0].start_byte, matches[0].end_byte) if len(matches) == 1 else None
    if profile and profile.get("kind") in ("native", "sysroot", "oci"):
        # Multi-batch C++ uses its saved ELF-symbol source map. A single-batch
        # target-specific C++ unit without one is repaired as a whole.
        return None
    result = run(
        [
            host_clang(),
            "--target=x86_64-unknown-linux-gnu",
            "-nostdlibinc",
            "-x",
            language,
            "-Xclang",
            "-ast-dump=json",
            "-fsyntax-only",
            path.name,
        ],
        path.parent,
    )
    if result["code"]:
        return None
    nodes = [json.loads(result["stdout"])]
    while nodes:
        node = nodes.pop()
        children = node.get("inner", [])
        if (
            node.get("kind") == "FunctionDecl"
            and node.get("mangledName", node.get("name")) == name
        ):
            if any(k.get("kind") == "CompoundStmt" for k in children):
                span = node["range"]
                if "offset" in span["begin"] and "offset" in span["end"]:
                    return (
                        span["begin"]["offset"],
                        span["end"]["offset"] + span["end"]["tokLen"],
                    )
        nodes.extend(children)
    return None
