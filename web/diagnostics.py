"""Convert build errors and address differences into bounded repair actions."""

import json
import re

from toolchains import host_clang
import source_batches


def build_failure(logs, source, language, dependencies):
    window = logs[-1].get("diagnosticStart") or logs[-1]["stderr"]
    error = next(
        (line.strip() for line in window.splitlines() if "error:" in line),
        window.strip()[:500],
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


def include_fixes(log, file, language):
    """Read only target compiler fix-its inserting a system include in the active TU."""
    from source_safety import safe_source
    fixes = set()
    pattern = re.compile(r'^fix-it:(".*?"):\{(\d+:\d+)-(\d+:\d+)\}:(".*")$')
    for line in (log.get("diagnosticStart") or log.get("stderr", "")).splitlines():
        match = pattern.match(line)
        if not match or match[2] != match[3]:
            continue
        try:
            if json.loads(match[1]) != file:
                continue
            text = safe_source(json.loads(match[4]), language=language, declarations=True)
            root = source_batches.parse(text, language)
            node, = root.named_children
            if node.type == "preproc_include" and not node.has_error:
                path = node.child_by_field_name("path")
                if path and path.type == "system_lib_string":
                    fixes.add(path.text[1:-1].decode())
        except (ValueError, TypeError):
            continue
    return sorted(fixes)


def compiler_diagnostics(log, affected, *, imports=(), globals_=()):
    """Group Clang/GCC diagnostics with declaration locations. Never propose a synthetic global."""
    pattern = re.compile(r"^(.+?):(\d+):(?:(\d+):)?\s*(fatal error|error|note|warning):\s*(.+)$")
    groups = []
    for line in (log.get("diagnosticStart") or log.get("stderr", "")).splitlines():
        match = pattern.match(line)
        if not match:
            continue
        path, line_no, column, level, text = match.groups()
        item = dict(file=path, line=int(line_no), column=int(column or 0), message=text[:500])
        if level == "note" and groups:
            groups[-1]["related"].append(item)
        elif level in ("error", "fatal error"):
            reason = "compile-error"
            if any(k in text for k in ("undeclared", "was not declared", "not declared in",
                                       "has not been declared", "implicit declaration of function")):
                symbols = {s for _, s in re.findall(r"(['‘])([^'’]+)['’]", text)}
                reason = ("missing-import" if symbols.intersection(imports) else
                          "missing-data-definition" if symbols.intersection(globals_) else "unresolved-identifier")
            elif any(k in text for k in ("conflicting types", "redefinition", "does not match",
                                         "ambiguating", "overload", "previous declaration", "conflicts with")):
                reason = "declaration-conflict"
            elif "static assertion" in text or "static_assert failed" in text:
                reason = "layout-assertion"
            groups.append(dict(item, reason=reason, related=[]))
    return dict(primary=groups[0] if groups else dict(message=log.get("stderr", "")[-800:], reason="build-failure"),
                additional=groups[1:8], affected=sorted(affected))
