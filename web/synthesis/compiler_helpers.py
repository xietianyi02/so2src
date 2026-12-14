"""Schedule implicit exception-handling helpers from original C++ EH evidence."""

from collections import Counter, defaultdict

import source_batches


def candidates(graph, tus):
    """Restrict recognition to unambiguous compiler-local callees within one C++ unit."""
    nodes = graph["entities"]
    local = {
        k: v
        for k, v in nodes.items()
        if v["kind"] == "FuncNode" and not v.get("external") and v.get("key")
    }
    names = Counter(v["name"] for v in local.values())
    callers = defaultdict(set)
    for edge in graph["edges"]:
        if edge["from"] in local and edge["kind"] in ("call", "tail-jump", "function-address"):
            owner = local[edge["from"]].get("tu")
            caller = local.get(edge["to"], {})
            if (
                edge["kind"] == "call"
                and edge["confidence"] == "confirmed"
                and not edge["hard"]
                and owner == caller.get("tu")
                and edge["to"] != edge["from"]
            ):
                callers[edge["from"]].add(caller["key"])
            else:
                callers[edge["from"]].add(None)
    result = defaultdict(dict)
    for identifier, users in callers.items():
        node = local[identifier]
        file = node.get("tu")
        if (
            None not in users
            and file in tus
            and tus[file]["language"] == "c++"
            and node.get("local")
            and not node.get("signature")
            and not node.get("aliases")
            and names[node["name"]] == 1
            and not source_batches.compiler_init(node["name"])
        ):
            result[file][node["key"]] = sorted(users)
    return result


def classify(compiler, file, possible):
    """Defer a local catch-and-terminate landing pad to its original callers.

    These are Itanium exception runtime entry points. The hint never creates
    a source definition. Only actual TU emission and object comparison can
    discharge the dependency, and an explicit declaration disqualifies it.
    """
    nodes = compiler.graph["entities"]
    calls = defaultdict(set)
    for edge in compiler.graph["edges"]:
        if edge["kind"] in ("call", "tail-jump", "function-address"):
            calls[edge["to"]].add(edge["from"])
    runtime = {"import:__cxa_begin_catch", "import:_ZSt9terminatev"}
    return {
        key: callers for key, callers in possible.items()
        if calls["func:" + key] == runtime
        and callers and all(nodes["func:" + k].get("tu") == file
                            and (nodes["func:" + k].get("fde") or {}).get("lsda") is not None
                            for k in callers)
    }
