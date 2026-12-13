"""Lock the target preprocessor output outside an interface transaction."""
from collections import defaultdict
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

import project_layout
from source_safety import LOCATIONS, tokens
import source_tokens
from synthesis.interface_policy import Refused


def check(old, new):
    # A directive does not acquire a local lifetime from the surrounding
    # braces. Check both sides, including deletion of an old directive.
    if source_tokens.has_directive(old) or source_tokens.has_directive(new):
        raise Refused("preprocessor-directive-in-edit")


def _expanded(path):
    """Keep token order and file of origin, ignoring only compiler line markers."""
    if not path.is_file() or path.is_symlink():
        raise Refused("missing-preprocessor-evidence")
    text = path.read_text()
    result, files = [], set()
    file, start = None, 0
    for match in LOCATIONS.finditer(text):
        if match["file"] is None:
            continue
        result.extend((file, t) for t in tokens(text[start:match.start()]))
        file = match["file"].removeprefix("./")
        files.add(file)
        start = match.end()
    result.extend((file, t) for t in tokens(text[start:]))
    return files, result


def preprocess(job, source):
    """Use the target and its actual include paths, even for reused TUs."""
    with TemporaryDirectory(dir=job.work, prefix="locked-") as tmp:
        folder = Path(tmp)
        project_layout.materialize(folder, source, job.project)
        logs = job.runner.build_files(folder, "", "-O2", profile=job.built, flags=job.config["flags"],
                                       frame_pointer=job.state.get("framePointer", False),
                                       stage="preprocess", project=job.project, metrics_dir=job.work,
                                       measurement_phase="interface")
        if not logs or logs[-1]["code"]:
            raise Refused("missing-preprocessor-evidence")
        return {name: _expanded(folder / name)
                for name in (Path(t["object"]).with_suffix(".i") for t in job.project)}


def transaction(raw, locked, record, locations, patches):
    """Project locked definition spans back through the sole preceding record edit."""
    owner, (lo, hi) = record["file"], record["span"]
    delta = len(locked[owner]) - len(raw[owner])
    changes = [(owner, lo, hi, locked[owner][lo:hi + delta])]
    versions = project_layout.versions(locked)
    for key, body in patches.items():
        ref = locations["functions"][key]
        file, (a, b) = ref["file"], ref["span"]
        if versions.get(file) != ref["sha256"] or not 0 <= a < b <= len(locked[file]):
            raise Refused("stale-definition-edit")
        if file == owner and b > lo:
            if a < hi + delta:
                raise Refused("overlapping-definition-edit")
            a, b = a - delta, b - delta
        changes.append((file, a, b, body))
    return changes


def _balanced(raw):
    depth = 0
    for token in source_tokens.words(raw):
        if token == "(":
            depth += 1
        elif token == ")":
            depth -= 1
            if depth < 0:
                return False
    return not depth


def _mark(before, after, changes):
    if not changes or before.keys() != after.keys():
        raise Refused("outside-source-edit")
    spans = defaultdict(list)
    for file, lo, hi, body in changes:
        if file not in before or not 0 <= lo < hi <= len(before[file]) or not body:
            raise Refused("invalid-source-span")
        check(before[file][lo:hi], body)
        spans[file].append((lo, hi, body))
    marked = [dict(before), dict(after)]
    markers = {}
    nonce = token_hex(16)
    for file, raw in before.items():
        cursor = 0
        parts = [[], []]
        revised = bytearray()
        for lo, hi, body in sorted(spans[file]):
            if lo < cursor:
                raise Refused("overlapping-definition-edit")
            prefix = raw[cursor:lo]
            revised.extend(prefix + body)
            # A whole declaration/definition may not be an argument of
            # an enclosing macro, even one which simply echoes that argument.
            if not _balanced(raw[:lo]):
                raise Refused("cross-boundary-expansion")
            key = len(markers)
            begin, end = (f"so2src_{nonce}_{key}_{i}" for i in range(2))
            markers[begin], markers[end] = (file, key, True), (file, key, False)
            for output, fragment in zip(parts, (raw[lo:hi], body), strict=True):
                if not _balanced(fragment):
                    raise Refused("cross-boundary-expansion")
                output.extend([prefix, b" typedef int ", begin.encode(), b"; ", fragment, b"; typedef int ", end.encode(), b"; "])
            cursor = hi
        if revised + raw[cursor:] != after[file]:
            raise Refused("outside-source-edit")
        for snapshot, chunks in zip(marked, parts, strict=True):
            snapshot[file] = b"".join(chunks) + raw[cursor:]
    return marked, markers


def _outside(plain, marked, markers):
    if plain.keys() != marked.keys():
        raise Refused("missing-preprocessor-evidence")
    result, located = {}, set()
    for tu, (files, expanded) in plain.items():
        current, stream = marked[tu]
        seen, active, stripped, outside = set(), None, [], []
        # Use complete declarations so that both compiler inputs also
        # pass the unmodified source-safety parser. Record spans omit ';'.
        boundaries = {}
        for pos, (origin, token) in enumerate(stream):
            if token not in markers:
                continue
            opening = markers[token][2]
            sequence = ([] if opening else [";"]) + ["typedef", "int", token, ";"]
            start = pos - len(sequence) + 2
            if start < 0 or stream[start:pos+2] != [(origin, word) for word in sequence]:
                raise Refused("marker-changed-preprocessing")
            boundaries[start] = (pos + 2, token)
        skip = 0
        for pos, (origin, token) in enumerate(stream):
            if pos < skip:
                continue
            if pos in boundaries:
                skip, token = boundaries[pos]
            marker = markers.get(token)
            if marker:
                file, key, opening = marker
                if (file != origin or token in seen or
                        (active is not None if opening else active != (file, key))):
                    raise Refused("ambiguous-preprocessed-edit")
                seen.add(token)
                active = (file, key) if opening else None
                outside.append(marker)
            else:
                stripped.append((origin, token))
                if active is None:
                    outside.append((origin, token))
                elif origin != active[0]:
                    raise Refused("cross-boundary-expansion")
        if active or seen != {k for k, (f, _, _) in markers.items() if f in files}:
            raise Refused("unlocated-preprocessed-edit")
        if current != files or stripped != expanded:
            raise Refused("marker-changed-preprocessing")
        located.update(seen)
        result[tu] = files, outside
    if located != markers.keys():
        raise Refused("unlocated-preprocessed-edit")
    return result


def confirm(job, original, source, changes):
    """Compare every TU from authenticated snapshots, including untouched neighbours."""
    (old, new), markers = _mark(job.raw, source, changes)
    before = _outside(original, preprocess(job, old), markers)
    after = _outside(preprocess(job, source), preprocess(job, new), markers)
    if before != after:
        raise Refused("outside-preprocessed-edit")
