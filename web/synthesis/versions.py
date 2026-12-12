"""Bind a graph proposal to its job, compiler evidence and actual include closure."""
from functools import lru_cache
from pathlib import Path
import shlex

import dependency_graph
from rebuild import digest
import run_metrics
from stage_runtime import read_json
import toolchains


@lru_cache(maxsize=4096)
def _file_hash(path, signature):
    return digest(path)


def version(path):
    stat = path.stat()
    return _file_hash(path, (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns))


def target_inputs(work, profile):
    paths = list((work / "dependencies").glob("*"))
    if profile["kind"] == "host":
        paths.append(Path(toolchains.host_clang()))
    elif profile["kind"] == "blink":
        paths.append(Path(profile["root"]) / profile["cc"])
    elif profile["kind"] != "oci" and profile.get("cc"):
        paths.append(Path(profile["cc"]))
    return {str(p.relative_to(work) if p.is_relative_to(work) else p): version(p) for p in paths if p.is_file()}


class Inputs:
    """Original tables are immutable. Only the live frontier and observations may advance."""

    def __init__(self, work, graph, profile):
        self.work, self.graph, self.profile = work, graph, profile
        self.tables = {work / "original.so": graph["originalSha256"]}
        for name, ref in graph["sources"].items():
            if name == "original":
                continue
            if name == "profile":
                value = profile
            else:
                if name not in {"evidence.json", "index.json", "init-evidence.json", "function-evidence.json",
                                "analysis-evidence.json", "provider-types.json", "declaration-plan.json"}:
                    raise ValueError("unknown evidence table")
                path = work / name
                self.tables[path] = version(path)
                value = read_json(path)
                if "member" in ref:
                    value = value[ref["member"]]
            if run_metrics.identity(value) != ref["contentSha256"]:
                raise ValueError("stale graph input " + name)
        self.target = target_inputs(work, profile)
        self.revision = self.receipt()

    def receipt(self):
        return version(self.work / "dependency-graph.json")

    def check(self, headers):
        if self.receipt() != self.revision:
            current = dependency_graph.read(self.work)
            if run_metrics.identity(current) != run_metrics.identity(self.graph):
                raise ValueError("obsolete graph revision")
            self.revision = self.receipt()
        if (any(version(path) != value for path, value in self.tables.items())
                or run_metrics.identity(self.profile) != self.graph["sources"]["profile"]["contentSha256"]
                or target_inputs(self.work, self.profile) != self.target):
            raise ValueError("stale evidence, compiler or dependency")
        for files in headers.values():
            if any(version(Path(path)) != value for path, value in files.items()):
                raise ValueError("stale target header")


def include_closure(directory, tu):
    """The target compiler owns the depfile. Local files already have snapshot hashes."""
    path = directory / Path(tu["object"]).with_suffix(".d")
    if not path.is_file():
        return {}
    deps = path.read_text().replace("\\\n", " ")
    _, colon, values = deps.partition(":")
    if not colon:
        raise ValueError("unreadable target include closure")
    result = {}
    for value in shlex.split(values):
        included = (directory / value).resolve(strict=True)
        if not included.is_relative_to(directory.resolve()):
            result[str(included)] = version(included)
    return result


def compiled(work, directory):
    """Read back the build inputs and outputs, independent of any prior proof index."""
    import project_layout
    from rebuild import project_units
    plan = project_units(directory)
    settings = read_json(directory / "toolchain.json")
    return dict(files=project_layout.versions(project_layout.draft(directory)),
                configuration=run_metrics.identity(settings), target=target_inputs(work, settings),
                objects={tu["source"]: version(directory / tu["object"]) for tu in plan},
                headers={tu["source"]: include_closure(directory, tu) for tu in plan},
                project=run_metrics.identity(plan), selected=sorted(read_json(directory / "units.json")),
                candidateSha256=version(directory / "candidate.so"))
