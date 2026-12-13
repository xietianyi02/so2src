"""One-shot, metadata-only C++ holdout selection. Never print an input or open a sealed ELF."""

import argparse
import gzip
import json
import os
import platform
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from zipfile import ZipFile

from elftools.elf.elffile import ELFFile

sys.path[:0] = [str(p) for p in Path(__file__).resolve().parents[:2]]
import blink_toolchain
import stage_runtime
import target_paths
import toolchains
from receipts import WEB, digest, identity, read

REPO = WEB.parent
BLOCK = 1024 * 1024
HEX = re.compile(rb"[a-fA-F0-9]{64}")
SONAME = re.compile(rb"[\w+.-]{1,255}")
VERSIONS = (rb"\bclang version 10\.0\.0(?![\d.])", rb"\bLinker: LLD 10\.0\.0(?![\d.])")


def family(name):
    # Match the unversioned name as well as versioned files and harness directory suffixes.
    return re.split(r"(?<=\.so)(?=[.-])", Path(name).name, maxsplit=1)[0]


def sections(elf, wanted):
    # pyelftools 0.32 get_section_by_name constructs *all* sections (including notes).
    # Read the section directory, then instantiate only explicitly allowed section types.
    result = {}
    for i in range(elf.num_sections()):
        header = elf._get_section_header(i)
        name = elf._get_section_name(header)
        if name in wanted:
            if name in result or header.sh_type != wanted[name]:
                raise ValueError("invalid metadata section")
            result[name] = elf.get_section(i)
    return result


@dataclass(frozen=True)
class Metadata:
    soname: str
    needed: tuple
    cpp: bool


def metadata(stream, candidate=False):
    if stream.read(4) != b"\x7fELF":
        return None
    stream.seek(0)
    elf = ELFFile(stream)
    if (
        elf["e_machine"] != "EM_X86_64"
        or elf["e_type"] != "ET_DYN"
        or elf.elfclass != 64
        or not elf.little_endian
    ):
        return None
    wanted = {".dynamic": "SHT_DYNAMIC"}
    if candidate:
        wanted.update({".comment": "SHT_PROGBITS", ".dynsym": "SHT_DYNSYM", ".symtab": "SHT_SYMTAB"})
    tables = sections(elf, wanted)
    if ".dynamic" not in tables:
        return None
    dynamic = tables[".dynamic"]
    names = [tag.soname for tag in dynamic.iter_tags("DT_SONAME")]
    needed = tuple(sorted({tag.needed for tag in dynamic.iter_tags("DT_NEEDED")}))
    comment = tables[".comment"].data() if ".comment" in tables else b""
    cpp = all(re.search(v, comment) for v in VERSIONS) and any(
        sym["st_info"]["type"] == "STT_FUNC"
        and isinstance(sym["st_shndx"], int)
        and 0 < sym["st_shndx"] < elf.num_sections()
        and sym.name.startswith("_Z")
        for name in (".dynsym", ".symtab")
        if name in tables
        for sym in tables[name].iter_symbols()
    )
    if len(names) > 1:
        raise ValueError("ambiguous soname")
    return Metadata(names[0] if names else "", needed, cpp)


@dataclass
class History:
    names: set = field(default_factory=set)
    hashes: set = field(default_factory=set)
    counts: Counter = field(default_factory=Counter)
    scanned: set = field(default_factory=set)

    def name(self, name):
        self.names.add(family(name))

    def references(self, data):
        self.hashes.update(h.decode().lower() for h in HEX.findall(data))
        for match in re.finditer(rb"\.so\b", data):
            i = match.start()
            prefix = SONAME.match(data[max(0, i - 255) : i][::-1])
            if prefix:
                self.name(os.fsdecode(prefix[0][::-1] + b".so"))

    def scan(self, stream, size=None, depth=0):
        """Hash the bytes too: an ELF renamed to a non-library extension has no textual digest."""
        if depth > 8:
            raise ValueError("incomplete archive scan")
        h = sha256()
        with tempfile.SpooledTemporaryFile(max_size=4 * BLOCK) as copy:
            while size is None or size:
                block = stream.read(BLOCK if size is None else min(BLOCK, size))
                if not block:
                    if size:
                        raise ValueError("truncated history")
                    break
                h.update(block)
                copy.write(block)
                if size is not None:
                    size -= len(block)
            key = h.hexdigest()
            if key in self.scanned:
                return
            self.scanned.add(key)
            self.hashes.add(key)
            copy.seek(0)
            head = copy.read(512)
            copy.seek(0)
            tail = b""
            while block := copy.read(BLOCK):
                self.references(tail + block)
                tail = block[-512:]
            copy.seek(0)
            if head.startswith(b"\x7fELF"):
                info = metadata(copy)
                if info and info.soname:
                    self.name(info.soname)
            elif head.startswith(b"PK\x03\x04"):
                with ZipFile(copy) as archive:
                    for item in archive.infolist():
                        self.references(os.fsencode(item.filename))
                        self.name(item.filename)
                        if not item.is_dir():
                            with archive.open(item) as member:
                                self.scan(member, depth=depth + 1)
            elif head.startswith(b"\x1f\x8b\x08"):
                with gzip.GzipFile(fileobj=copy, mode="rb") as member:
                    self.scan(member, depth=depth + 1)
            elif head[257:262] == b"ustar":
                with tarfile.open(fileobj=copy) as archive:
                    for item in archive:
                        self.name(item.name)
                        self.references(os.fsencode(item.name))
                        if item.isfile():
                            with archive.extractfile(item) as member:
                                self.scan(member, depth=depth + 1)

    def git(self, repo):
        git = ["git", "-C", repo, "--no-replace-objects"]
        if subprocess.check_output([*git, "rev-parse", "--is-shallow-repository"]).strip() != b"false":
            raise ValueError("incomplete Git history")
        with subprocess.Popen([*git, "rev-list", "--objects", "--all"], stdout=subprocess.PIPE) as listing:
            for line in listing.stdout:
                self.counts["reachable"] += 1
                self.references(line)
            if listing.wait():
                raise ValueError("cannot list Git history")
        # Include raw trees (all paths even for reused blobs), reflogs and dangling objects.
        with subprocess.Popen(
            [*git, "cat-file", "--batch-all-objects", "--batch"], stdout=subprocess.PIPE
        ) as proc:
            while line := proc.stdout.readline():
                _, kind, size = line.split()
                self.counts[kind.decode()] += 1
                self.scan(proc.stdout, int(size))
                if proc.stdout.read(1) != b"\n":
                    raise ValueError("Git object framing")
            if (
                proc.wait()
                or sum(self.counts[k] for k in ("tree", "blob", "commit", "tag")) < self.counts["reachable"]
            ):
                raise ValueError("incomplete object history")

    def directory(self, root):
        if not root.is_dir():
            raise ValueError("missing historical inputs")

        def fail(error):
            raise error

        for base, dirs, files in os.walk(root, onerror=fail):
            for name in dirs + files:
                self.name(name)
                self.references(os.fsencode(name))
                p = Path(base) / name
                if p.is_symlink():
                    self.references(os.fsencode(os.readlink(p)))
                    self.name(os.readlink(p))
            for name in files:
                p = Path(base) / name
                if p.is_symlink():
                    continue
                self.counts["files"] += 1
                with p.open("rb") as fp:
                    self.scan(fp)


def history(repo, workspace, prior=()):
    seen = History()
    seen.git(repo)
    db = workspace / "workspace.sqlite"
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.execute("BEGIN")
        conn.row_factory = sqlite3.Row
        for table in ("jobs", "imports"):
            for row in conn.execute("SELECT * FROM " + table):
                seen.counts[table] += 1
                seen.name(row["name"])
                for value in row:
                    if isinstance(value, (str, bytes)):
                        seen.references(os.fsencode(value))
    roots = [
        repo / "results",
        repo / "web/evals",
        workspace / "inputs",
        workspace / "runs",
        workspace / "evals",
        *prior,
    ]
    for optional in (repo / "web/static/sample", workspace / "exports"):
        if optional.is_dir():
            roots.append(optional)
    for root in dict.fromkeys(p.resolve() for p in roots):
        seen.directory(root)
    return seen


@dataclass
class Candidate:
    source: Path
    direct: dict
    closure: set


def eligible(pool, allowed, seen):
    """Index by content before exclusions. A known alias disqualifies the whole identity."""
    pool = pool.resolve(strict=True)
    roots = {pool, *(p.resolve(strict=True) for p in allowed)}
    paths, aliases = defaultdict(set), defaultdict(set)
    hashes, info = {}, {}

    def load(path, candidate=False):
        if path not in hashes:
            key = hashes[path] = digest(path)
            if key not in info:
                with path.open("rb") as fp:
                    info[key] = metadata(fp, candidate)
        return hashes[path]

    for entry in sorted(pool.iterdir()):
        path = entry.resolve()
        if path.parent != pool or not path.is_file():
            continue
        key = load(path, candidate=True)
        paths[key].add(path)
        aliases[key].update((family(entry.name), family(path.name)))
        if info[key] and info[key].soname:
            aliases[key].add(family(info[key].soname))

    cache = {}

    def resolve(name):
        if name not in cache:
            if not name or name in (".", "..") or Path(name).name != name:
                return None
            files = {(r / name).resolve() for r in roots if (r / name).is_file()}
            if len(files) != 1:
                return None
            (path,) = files
            if path.parent not in roots or not info.get(load(path)):
                return None
            cache[name] = path
        return cache[name]

    candidates = {}
    for key, sources in paths.items():
        if not info[key] or not info[key].cpp or key in seen.hashes or aliases[key].intersection(seen.names):
            continue
        direct = {}
        closure = set()
        pending = [key]
        complete = True
        while pending and complete:
            node = pending.pop()
            for name in info[node].needed:
                path = resolve(name)
                if not path:
                    complete = False
                    break
                dep = hashes[path]
                if node == key:
                    direct[name] = (path, dep)
                if dep not in closure:
                    pending.append(dep)
                    closure.add(dep)
        if complete and key not in closure:
            candidates[key] = Candidate(min(sources), direct, closure)
    return candidates


def sample(pool, salt, count=3):
    chosen, forbidden = [], set()
    for key in sorted(pool, key=lambda x: (sha256(salt + bytes.fromhex(x)).digest(), x)):
        if key in forbidden or pool[key].closure.intersection(chosen):
            continue
        chosen.append(key)
        forbidden.update(pool[key].closure)
        if len(chosen) == count:
            return chosen
    raise ValueError("insufficient independent inputs")


def environment():
    profile = blink_toolchain.discover(
        {"producers": ["clang version 10.0.0"], "comments": ["Linker: LLD 10.0.0"], "usesCRT": True},
        toolchains.default_data(),
    )
    if not profile:
        raise ValueError("compiler unavailable")
    roots = {"toolchain": Path(profile["root"]), "sysroot": Path(profile["sysroot"])}
    files = {
        k: {name: digest(roots[k] / name) for name in paths} for k, paths in profile["lockedInputs"].items()
    }
    headers = {k: {} for k in roots}
    for scope, rel in profile["includes"] + profile["cxxIncludes"]:
        base = roots[scope]
        for path in sorted((base / rel).rglob("*")):
            if path.is_file():
                if not path.resolve().is_relative_to((base / rel).resolve()) and not any(
                    path.resolve().is_relative_to((base / r).resolve())
                    for k, r in profile["includes"]
                    if k == scope
                ):
                    raise ValueError("header outside include roots")
                headers[scope][str(path.relative_to(base))] = digest(path)
    for k, tree in headers.items():
        if not tree:
            raise ValueError("empty target header tree")
        files[k].update(tree)
    cli = Path(os.environ.get("SO2SRC_CODEX") or shutil.which("codex")).resolve()
    executables = {
        "compiler": roots["toolchain"] / profile["cc"],
        "linker": roots["toolchain"] / profile["ld"],
        "blink": roots["toolchain"] / "blink",
        "clang": toolchains.host_clang(),
        "zig": toolchains.ZIG,
        "kuna": stage_runtime.KUNA,
        "codex": cli,
    }
    if cli.suffix == ".js":
        binaries = list((cli.parents[1] / "node_modules/@openai").glob("*/vendor/*/*/codex"))
        (binary,) = [p for p in binaries if p.is_file()]
        executables.update(codexBinary=binary, node=shutil.which("node"))

    def lock(trees):
        return {k: {"count": len(v), "sha256": identity(v)} for k, v in trees.items()}

    return {
        "compiler": profile["compiler"],
        "linker": profile["linker"],
        "host": toolchains.host_versions(),
        "cli": toolchains.version([cli, "--version"]),
        "decompiler": toolchains.version([stage_runtime.KUNA, "--version"]),
        "python": platform.python_version(),
        "packages": {
            k: version(k)
            for k in (
                "pyelftools",
                "libclang",
                "iced-x86",
                "tree-sitter",
                "pypcode",
                "z3-solver",
                "ziglang",
                "langgraph",
            )
        },
        "executables": {k: digest(Path(v)) for k, v in executables.items()},
        "lockedInputs": lock(files),
        "headers": lock(headers),
    }


def write_new(path, payload):
    with path.open("x") as out:
        json.dump(payload, out, indent=2, ensure_ascii=False)
        out.write("\n")


def private(path):
    if path.is_symlink() or path.stat().st_mode & 0o077 or path.resolve().is_relative_to(REPO):
        raise ValueError("unsafe private storage")


def previous(vault, spec):
    """Only the committed manifest. Never stat, enumerate, hash or copy previously sealed samples."""
    parent = spec["priorSeal"]
    private(vault)
    manifest = vault / "manifest.json"
    private(manifest)
    if digest(manifest) != parent["manifestSha256"]:
        raise ValueError("invalid earlier commitment")
    prior = read(manifest)
    if (
        prior["protocolSha256"] != parent["protocolSha256"]
        or len(prior["eligible"]) != parent["eligible"]
        or len(prior["cases"]) != parent["count"]
    ):
        raise ValueError("invalid earlier protocol")
    return prior


def assignment(candidates, salt, count):
    keys = sample(candidates, salt, count)
    cases, files = [], {}
    for i, key in enumerate(keys, 1):
        case = f"case-{i:02}"
        entry = candidates[key]
        cases.append(
            {"id": case, "name": entry.source.name, "sha256": key, "dependencies": sorted(entry.direct)}
        )
        files[f"{case}/original.so"] = key
        for name, (_, dep) in entry.direct.items():
            files[f"{case}/dependencies/{name}"] = dep
    return cases, files


def seal(public, vault, workspace, prior, previous_vault=None):
    spec = read(public / "protocol.json")
    base = spec["referenceCommit"]
    if (
        os.path.lexists(public / "seal.json")
        or os.path.lexists(vault)
        or vault.resolve().is_relative_to(REPO)
        or bool(spec.get("priorSeal")) != bool(previous_vault)
        or subprocess.run(["git", "merge-base", "--is-ancestor", base, "HEAD"], check=False, cwd=REPO).returncode
        or spec["population"]["count"] != 3
    ):
        raise ValueError("seal requires the registered base and fresh destinations")
    prior_seal = previous(previous_vault, spec) if previous_vault else None
    env = environment()
    root = target_paths.sysroot()
    restricted = [root / "vast/lib", workspace / "sealed", vault]
    if previous_vault:
        restricted.append(previous_vault)
    for folder in prior:
        if any(
            folder.resolve().is_relative_to(p.resolve()) or p.resolve().is_relative_to(folder.resolve())
            for p in restricted
        ):
            raise ValueError("unsafe historical input directory")
    seen = history(REPO, workspace, prior)
    candidates = eligible(root / "vast/lib", [root / "usr/lib64", root / "lib64"], seen)
    vault.mkdir(parents=True, mode=0o700)
    private(vault)
    salt = bytes.fromhex(prior_seal["salt"]) if prior_seal else secrets.token_bytes(32)
    cases, files = assignment(candidates, salt, spec["population"]["count"])
    if prior_seal:
        if cases != prior_seal["cases"] or files != prior_seal["files"]:
            raise ValueError("assignment drift; do not redraw")
    else:
        for case in cases:
            entry = candidates[case["sha256"]]
            path = vault / case["id"]
            (path / "dependencies").mkdir(parents=True, mode=0o700)
            shutil.copyfile(entry.source, path / "original.so")
            for name, (source, _) in entry.direct.items():
                shutil.copyfile(source, path / "dependencies" / name)
        if any(digest(vault / rel) != h for rel, h in files.items()):
            raise ValueError("pool changed")
    protocol = digest(public / "protocol.json")
    manifest = vault / "manifest.json"
    write_new(
        manifest,
        {
            "protocolSha256": protocol,
            "salt": salt.hex(),
            "eligible": sorted(candidates),
            "reachability": {k: sorted(v.closure) for k, v in sorted(candidates.items())},
            "cases": cases,
            "files": files,
            "priorSeal": spec.get("priorSeal"),
        },
    )
    for path in vault.rglob("*"):
        path.chmod(0o500 if path.is_dir() else 0o400)
    vault.chmod(0o500)
    write_new(
        public / "seal.json",
        {
            "schema": 2,
            "createdAt": datetime.now(UTC).isoformat(),
            "base": base,
            "count": len(cases),
            "eligible": len(candidates),
            "protocolSha256": protocol,
            "manifestSha256": digest(manifest),
            "selectorSha256": digest(Path(__file__)),
            "sampleStorage": "priorSeal" if prior_seal else "vault",
            "priorSeal": spec.get("priorSeal"),
            "history": dict(seen.counts),
            "environment": env,
            "executed": False,
            "modelCalls": 0,
        },
    )


def check(public, vault, previous_vault=None):
    """Offline preflight verifies commitments and ranking only, never the ELF payloads."""
    lock = read(public / "seal.json")
    private(vault)
    path = vault / "manifest.json"
    private(path)
    if (
        digest(public / "protocol.json") != lock["protocolSha256"]
        or digest(path) != lock["manifestSha256"]
        or digest(Path(__file__)) != lock["selectorSha256"]
        or environment() != lock["environment"]
    ):
        raise ValueError("commitment drift")
    manifest, spec = read(path), read(public / "protocol.json")
    if spec.get("priorSeal"):
        old = previous(previous_vault, spec)
        if any(old[k] != manifest[k] for k in ("cases", "salt", "files")):
            raise ValueError("assignment drift")
    pool = {k: Candidate(None, {}, set(v)) for k, v in manifest["reachability"].items()}
    keys = sample(pool, bytes.fromhex(manifest["salt"]), spec["population"]["count"])
    if (
        keys != [c["sha256"] for c in manifest["cases"]]
        or sorted(pool) != manifest["eligible"]
        or lock["eligible"] != len(pool)
        or lock["count"] != len(keys)
        or lock["base"] != spec["referenceCommit"]
        or lock["priorSeal"] != spec.get("priorSeal")
        or lock["protocolSha256"] != manifest["protocolSha256"]
    ):
        raise ValueError("invalid inventory")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["seal", "check"])
    parser.add_argument("--vault", type=Path, required=True)
    parser.add_argument("--previous-vault", type=Path)
    parser.add_argument("--workspace", type=Path, default=toolchains.default_data())
    parser.add_argument("--prior", type=Path, action="append", default=[])
    args = parser.parse_args()
    destination = REPO / "results/m6-p3"
    try:
        if args.action == "seal":
            seal(destination, args.vault, args.workspace.resolve(), args.prior, args.previous_vault)
        check(destination, args.vault, args.previous_vault)
    except Exception as error:  # noqa: BLE001 - public error boundary must redact every exception
        # Paths, SONAMEs and symbols must not escape even on malformed inputs.
        sys.exit("holdout aborted: " + type(error).__name__)
    print(args.action, "OK", digest(destination / "seal.json"))
