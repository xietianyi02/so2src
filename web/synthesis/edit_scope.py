"""Lock the target preprocessor output outside an interface transaction."""
from pathlib import Path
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


def baseline(job):
    """Reproduce -E from sealed inputs. A previous sweep or reused TU may have no .i file."""
    with TemporaryDirectory(dir=job.work, prefix="locked-") as tmp:
        folder = Path(tmp)
        project_layout.materialize(folder, job.raw, job.project)
        logs = job.runner.build_files(folder, "", "-O2", profile=job.built, flags=job.config["flags"],
                                       frame_pointer=job.state.get("framePointer", False),
                                       stage="preprocess", project=job.project, metrics_dir=job.work,
                                       measurement_phase="interface")
        if logs[-1]["code"]:
            raise Refused("missing-preprocessor-evidence")
        return {name: _expanded(folder / name)
                for name in (Path(t["object"]).with_suffix(".i") for t in job.project)}


def _outside(stream, edits):
    """Only mask unique literal token runs. Never guess through macro expansions."""
    result = stream.copy()
    for key, (file, raw) in enumerate(edits):
        expected = [(file, t) for t in source_tokens.words(raw)]
        hits = [i for i, token in enumerate(result) if expected and token == expected[0]
                and result[i:i+len(expected)] == expected]
        if len(hits) != 1:
            raise Refused("ambiguous-preprocessed-edit")
        start, = hits
        result[start:start+len(expected)] = [(file, key)]
    return result


def confirm(original, folder, changes):
    """Check every including TU, also after dropping an unsuccessful adaptation."""
    seen = set()
    for name, (files, before) in original.items():
        edits = [(f, old, new) for f, old, new in changes if f in files]
        if not edits:
            continue
        current, after = _expanded(folder / name)
        if files != current or _outside(before, [(f, a) for f, a, _ in edits]) != _outside(
                after, [(f, b) for f, _, b in edits]):
            raise Refused("outside-preprocessed-edit")
        seen.update(f for f, _, _ in edits)
    if seen != {f for f, _, _ in changes}:
        raise Refused("unlocated-preprocessed-edit")
