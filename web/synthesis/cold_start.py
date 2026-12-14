"""Evidence-bound scheduling and compiler feedback for fresh graph generation."""

from collections import defaultdict

import dependency_graph as graph
import run_metrics
import source_batches
from forensics.dwarf import lifetime_symbols

from synthesis import declaration_state, graph_objects


def emitted_inlines(facts):
    """One project definition can be emitted and inlined in the same compilation.

    Use the same original declaration identity as the reverse dependency cut.
    A matching name, call site or a preemptible symbol alone proves no such relation.
    """
    nodes = facts["entities"]
    uses = defaultdict(list)
    for edge in facts["edges"]:
        if edge["kind"] in {"inline", "cleanup"}:
            uses[edge["from"]].append(edge)
    result = {}
    for inline, provider in graph_objects.inline_origins(facts).items():
        node, fn = nodes[inline], nodes[provider]
        if (
            not uses[inline]
            or fn.get("external")
            or not fn.get("key")
            or not fn.get("tu")
            or node.get("origin") != "project"
            or node.get("role") not in {"function", "method"}
            or node.get("declaration") != fn["signature"]["declaration"]
            or node.get("linkage") != fn["name"]
            or not all(e["hard"] and nodes[e["to"]].get("tu") == fn["tu"] for e in uses[inline])
        ):
            continue
        result[inline] = fn["key"]
    return result


def record_evidence(facts, keys, manifest):
    """Keep missing owners, their base classes and field evidence visible.

    These are hypotheses for a source proposal. Never insert a model answer
    into the measured header manifest or turn unknown bounds into a size.
    """
    nodes = facts["entities"]
    supplied = {"type:{cu:x}:{die:x}".format(**r) for r in manifest.get("types", ())}
    todo = [nodes[graph.function(k)].get("memberOf") for k in keys]
    result = {}
    while todo:
        identifier = todo.pop()
        if not identifier or identifier in supplied or identifier in result:
            continue
        node = nodes[identifier]
        result[identifier] = {
            k: node[k]
            for k in ("qualified", "layout", "origin", "size", "alignment", "members", "bases",
                      "virtualMethods", "specialMembers", "templateArguments", "callingConvention")
        }
        for child in (*node["members"], *node["bases"]):
            if not child["type"]["indirect"]:
                todo.append(child["type"].get("record"))
    return result


def cross_declarations(facts, compiler):
    """Extract only uniquely expressible external signatures for other TUs.

    The target is still responsible for compiling each side. Never project
    the layout of a by-value type from a different CU onto the caller.
    """
    uses = defaultdict(set)
    nodes = facts["entities"]
    for edge in facts["edges"]:
        if edge["requires"] != "signature" or edge["confidence"] not in {"confirmed", "preemptible"}:
            continue
        provider, caller = nodes[edge["from"]], nodes[edge["to"]]
        if (
            caller.get("key")
            and caller.get("tu")
            and provider.get("tu")
            and provider.get("key")
            and provider["tu"] != caller["tu"]
            and not provider.get("memberOf")
        ):
            uses[caller["tu"]].add(provider["key"])
    return {
        file: declaration_state.prototypes(
            facts, keys, compiler.manifest.get(file, {}), compiler.tus[file]["language"]
        )
        for file, keys in uses.items()
    }


def joint_recursion(facts):
    """Trial groups only. Never change the dependency strength of an original call.

    A matching target-checked declaration cuts a recursive edge. For a remaining
    cross-unit cycle, measure both objects under one snapshot before publishing.
    Indirect or interposable calls are insufficient to establish such a cycle.
    """
    nodes = facts["entities"]
    confirmed = declaration_state.confirmed(facts)
    pending = defaultdict(set)
    refs = {}
    for edge in facts["edges"]:
        if (
            edge["requires"] != "signature"
            or edge["confidence"] != "confirmed"
            or edge["kind"] not in {"call", "tail-jump", "function-address"}
        ):
            continue
        src, dst = edge["from"], edge["to"]
        provider, caller = nodes[src], nodes[dst]
        if not provider.get("key") or not caller.get("key") or edge["satisfied"]:
            continue
        if (provider["key"], caller["tu"]) not in confirmed:
            pending[src].add(dst)
            refs[src, dst] = edge["evidenceRef"]
    for component in graph.tarjan(pending, pending):
        if len({nodes[k]["tu"] for k in component}) < 2:
            continue
        members = set(component)
        for src in component:
            for dst in sorted(pending[src] & members):
                yield graph.edge(src, dst, "joint-recursion-trial", "joint-layout", refs[src, dst])


def virtual_entries(facts):
    """A virtual key method may be needed to emit an otherwise unused destructor.

    A shared vtable is a proposal for batching definitions only. The
    original dependency cut and each symbol's identity are unchanged.
    """
    nodes = facts["entities"]
    for provider in nodes.values():
        table = provider.get("vtable")
        if not table:
            continue
        groups = defaultdict(set)
        for slot in table["entries"]:
            target = nodes.get(slot["target"])
            if target and target.get("tu"):
                groups[target["tu"]].add(target["key"])
        for group in groups.values():
            roles = {nodes[graph.function(k)].get("signature", {}).get("role") for k in group}
            if {"destructor", "method"} <= roles:
                yield group, table


def linked_entries(facts):
    """Group concrete entries of the same lifetime declaration, including virtual D0."""
    entries = defaultdict(list)
    for key, state in facts["declarationStates"].items():
        ref = state.get("declaration")
        if not ref or state["role"] not in {"constructor", "destructor"}:
            continue
        names = lifetime_symbols(
            state["linkage"], state["role"], declaration=True, virtual=state.get("virtual", False)
        )
        if state["symbol"] in names:
            # The abstract DWARF spelling may contain C4/D4 while the
            # concrete entries use C1/C2 or D0/D1/D2.
            concrete = lifetime_symbols(state["symbol"], state["role"], declaration=True,
                                        virtual=state.get("virtual", False))
            entries[state["file"], ref["cu"], ref["die"], tuple(sorted(concrete))].append(key)
    for (_, cu, die, _), keys in entries.items():
        if len(keys) < 2:
            continue
        ref = graph.source_ref("original.so", cu=cu, die=die)
        for key, other in zip(keys, keys[1:] + keys[:1], strict=True):
            yield graph.edge(
                graph.function(key), graph.function(other), "lifetime-variants", "joint-layout", ref
            )


def member_candidate(unit, signature=None):
    """Recognize a complete qualified definition. Identity is checked later by Clang and ELF."""
    if not unit.get("code"):
        return None
    try:
        text = source_batches.definition(unit["code"], unit["name"], "c++", set())
        root = source_batches.parse(text, "c++")
        if root.has_error:
            return None
        (fn,) = source_batches.descendants(root, "function_definition")
        declarator = fn.child_by_field_name("declarator")
        while declarator:
            if signature and declarator.type == "function_declarator":
                params = declarator.child_by_field_name("parameters")
                if params and not signature.get("variadic"):
                    # A decompiler can expose the implicit object or other
                    # ABI-only arguments. Such a definition cannot implement
                    # the member already declared by this DWARF signature.
                    arity = sum(not p["artificial"] for p in signature["parameters"])
                    explicit = sum(p.type in ("parameter_declaration", "optional_parameter_declaration")
                                   for p in params.named_children)
                    if explicit > arity and any(p["artificial"] for p in signature["parameters"]):
                        return None
            if declarator.type == "qualified_identifier":
                return text
            declarator = declarator.child_by_field_name("declarator")
    except ValueError:
        return None


def _locate(snapshot, diagnostic):
    file = diagnostic.get("file")
    if file not in snapshot.files or not diagnostic.get("line"):
        return None
    lines = snapshot.files[file].splitlines(keepends=True)
    index = diagnostic["line"] - 1
    if not 0 <= index < len(lines):
        return None
    column = max(0, diagnostic.get("column", 0) - 1)
    offset = sum(map(len, lines[:index])) + column
    return file, offset, lines[index][max(0, column - 120) : column + 240].decode(errors="replace").strip()


def counterexample(snapshot, primary, editable, language):
    """Resolve a target diagnostic by byte range; never retry an unrelated declaration or sibling."""
    point = _locate(snapshot, primary)
    if point is None:
        return None
    file, offset, line = point
    for note in primary.get("related", ()):
        if related := _locate(snapshot, note):
            note["excerpt"] = related[2]
    for key in editable:
        ref = snapshot.spans.get(key)
        if not ref or ref["file"] != file:
            continue
        lo, hi = ref["span"]
        if not lo <= offset < hi:
            continue
        raw = snapshot.files[file][lo:hi]
        tree = source_batches.parse(raw.decode(), language)
        expr = tree.named_descendant_for_byte_range(offset - lo, offset - lo)
        while expr and not expr.type.endswith(("_expression", "_statement", "declaration")):
            expr = expr.parent
        primary["excerpt"] = line
        if expr:
            primary["expression"] = expr.text[:512].decode(errors="replace")
            primary["expressionKind"] = expr.type
            primary["expressionSpan"] = [lo + expr.start_byte, lo + expr.end_byte]
        primary["definition"] = key
        primary["sourceSha256"] = ref["sha256"]
        return key
    return None


def attribute(snapshot, diagnostic, editable, file, language):
    """Require distinct call sites and unique compiler notes in the same measured interface."""
    primary = diagnostic["primary"]
    key = counterexample(snapshot, primary, editable, language)
    if not key:
        return None
    declarations = [
        row
        for rows in snapshot.indices[file]["functions"].values()
        for row in rows
        if row["span"] and not row["body"] and row["span"][1] <= snapshot.ends[file]
    ]
    sites = defaultdict(set)
    for error in (primary, *diagnostic.get("additional", ())):
        if error is not primary:
            counterexample(snapshot, error, editable, language)
        if error.get("expressionKind") != "call_expression":
            continue
        providers = set()
        for note in error.get("related", ()):
            location = _locate(snapshot, note)
            if location and location[0] == file:
                providers.update(
                    row["symbol"] for row in declarations if row["span"][0] <= location[1] < row["span"][1]
                )
        if len(providers) == 1:
            sites[providers.pop()].add(tuple(error["expressionSpan"]))
    for symbol, spans in sites.items():
        if len(spans) > 1 and tuple(primary.get("expressionSpan", ())) in spans:
            diagnostic["sharedDeclaration"] = {"symbol": symbol, "callSpans": sorted(spans)}
    return key


def failure_key(version, diagnostic):
    primary = diagnostic["primary"]
    # Candidate text and changed line numbers cannot turn the same rejected
    # expression and compiler diagnostic into new evidence.
    return run_metrics.identity(
        [version, {k: primary.get(k) for k in ("definition", "reason", "message", "expression")}]
    )
