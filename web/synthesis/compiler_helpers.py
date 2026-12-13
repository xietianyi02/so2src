"""Recognize ABI helpers by compiling an isolated language construct, never by its spelling."""

from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import obj_verify
import run_metrics
import source_batches
from source_safety import safe_source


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
    """A positive match affects scheduling only. No bytes or proofs enter the candidate."""
    tu = compiler.tus[file]
    profile = compiler.profile
    flags = list(compiler.flags)
    if not profile.get("flagsKnown"):
        flags.extend(tu.get("flags", ()))
    if profile.get("layout"):
        return {}
    prefix = "so2src_probe_" + compiler.config[:16]
    if any(s.startswith(prefix) for s in compiler.names.values()):
        return {}
    text = safe_source(
        f'extern "C" void {prefix}_effect();\n'
        f'extern "C" void {prefix}_entry() noexcept {{ {prefix}_effect(); }}\n',
        language="c++",
    )
    with TemporaryDirectory(dir=compiler.work, prefix="eh-probe-") as tmp:
        folder = Path(tmp)
        (folder / "candidate.c").write_text(text)
        logs = compiler.runner.build_files(
            folder, compiler.info["soname"], "-O2", "c++", profile=profile, flags=flags,
            stage="object", metrics_dir=compiler.work, measurement_phase="interface",
        )
        if logs[-1]["code"]:
            return {}
        obj = folder / "candidate.o"
        found = obj_verify.probe(compiler.work / "original.so", obj, compiler.info["units"], set(possible))
        matches = {
            k: possible[k] for k, row in found.items()
            if k in possible and row["object_exact"] and row["relocations"]
            and all(r["equal"] for r in row["relocations"])
        }
        run_metrics.schedule(
            compiler.work, "compiler-helper-probe", file=file, functions=sorted(matches),
            configuration=compiler.config, probeSha256=sha256(text.encode()).hexdigest(),
            probeObjectSha256=sha256(obj.read_bytes()).hexdigest(),
            relocations={k: len(found[k]["relocations"]) for k in matches},
        )
        return matches
