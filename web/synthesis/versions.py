"""Bind a graph proposal to its job, compiler evidence and actual include closure."""
from functools import lru_cache
from pathlib import Path
import shlex

import dependency_graph
from forensics import tables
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
        paths.extend([Path(toolchains.host_clang()), Path(toolchains.ZIG)])
    elif profile["kind"] == "blink":
        paths.extend(Path(profile["root"]) / profile[key] for key in ("cc", "ld") if key in profile)
        for scope, inputs in profile.get("lockedInputs", {}).items():
            root = Path(profile["root" if scope == "toolchain" else "sysroot"])
            paths.extend(root / name for name in inputs)
    elif profile["kind"] != "oci" and profile.get("cc"):
        paths.extend(Path(profile[key]) for key in ("cc", "ld", "linkerBinary") if key in profile)
        paths.extend(Path("/") / name for name in profile.get("nativeInputs", ()))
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
                # Canonically written ledgers already have precisely the bytes
                # covered by contentSha256. Older formats still require parsing.
                if ("member" not in ref and name in {"function-evidence.json", "analysis-evidence.json"}
                        and self.tables[path] == ref["contentSha256"]):
                    continue
                value = read_json(path)
                if name == "init-evidence.json" and any(
                    fn.get("sourceIncludes") for fn in value["initializers"].values()
                ):
                    raise ValueError("旧作业包含预制初始化定义，请从工作台用原始 ELF 新建作业")
                if "member" in ref:
                    value = value[ref["member"]]
            if tables.identity(value) != ref["contentSha256"]:
                raise ValueError("stale graph input " + name)
        self.target = target_inputs(work, profile)
        self.revision = self.receipt()

    def receipt(self):
        return version(self.work / "dependency-graph.json")

    def check(self, headers):
        if self.receipt() != self.revision:
            current = dependency_graph.read(self.work)
            if tables.identity(current) != tables.identity(self.graph):
                raise ValueError("obsolete graph revision")
            self.revision = self.receipt()
        if (any(version(path) != value for path, value in self.tables.items())
                or run_metrics.identity(self.profile) != self.graph["sources"]["profile"]["contentSha256"]
                or target_inputs(self.work, self.profile) != self.target):
            raise ValueError("stale evidence, compiler or dependency")
        for files in headers.values():
            if any(not path.startswith("oci:") and version(Path(path)) != value for path, value in files.items()):
                raise ValueError("stale target header")


def dependencies(directory, tu, profile):
    """Keep the .d byte digest, exact local read set and target-only header witnesses."""
    path = directory / Path(tu["object"]).with_suffix(".d")
    local, external = {}, {}
    if not path.is_file() or path.is_symlink():
        return dict(complete=False, local=local, external=external)
    deps = path.read_text().replace(chr(92) + "\n", " ")
    obj, colon, values = deps.partition(":")
    if not colon:
        raise ValueError("unreadable target include closure")
    complete = obj.strip() == tu["object"]
    base = directory.resolve()
    for value in shlex.split(values):
        if profile.get("kind") == "oci" and Path(value).is_absolute():
            from forensics.target_headers import image_index
            import posixpath
            _, files, _ = image_index(profile, tu["language"])
            normalized = posixpath.normpath(value)
            if normalized not in files:
                complete = False
            else:
                external["oci:" + profile["imageId"] + normalized] = files[normalized]
            continue
        included = (directory / value).resolve(strict=True)
        if included.is_relative_to(base):
            local[included.relative_to(base).as_posix()] = version(included)
        else:
            external[str(included)] = version(included)
    return dict(sha256=version(path), complete=complete and tu["source"] in local, local=local, external=external)


def include_closure(directory, tu, profile=None):
    return dependencies(directory, tu, profile or {})["external"]


def compiled(work, directory):
    """Read back the build inputs and outputs, independent of any prior proof index."""
    import project_layout
    import layout_align
    from rebuild import project_units
    plan = project_units(directory)
    settings = read_json(directory / "toolchain.json")
    deps = {t["source"]: dependencies(directory, t, settings) for t in plan}
    for tu in plan:
        # A separately compiled bitcode helper has no trustworthy .d of its own.
        name = layout_align.helper_name(tu["object"], tu["language"])
        if name in settings.get("layout", {}).get("helpers", {}):
            deps[tu["source"]]["complete"] = False
    return dict(files=project_layout.versions(project_layout.draft(directory)),
                configuration=run_metrics.identity(settings), target=target_inputs(work, settings),
                objects={tu["source"]: version(directory / tu["object"]) for tu in plan},
                headers={file: d["external"] for file, d in deps.items()}, dependencies=deps,
                auxiliary={name: version(directory / name) for name in
                           ("build.sh", "linked.json", *layout_align.auxiliary_files(directory))
                           if (directory / name).is_file()},
                project=run_metrics.identity(plan), selected=sorted(read_json(directory / "units.json")),
                candidateSha256=version(directory / "candidate.so"))
