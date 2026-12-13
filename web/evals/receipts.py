"""Collect external offline receipts from exported ZIPs. Never execute a verifier from the archive."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
from rebuild import digest, valid_input
import target_paths


def read(path):
    return json.loads(path.read_bytes())


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n")
    temp.replace(path)


def identity(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def pick(data, *keys):
    return {k: data[k] for k in keys if k in data}


def environment(dependencies):
    env = pick(os.environ, "PATH", "HOME", "ZIG", "CLANG", "SO2SRC_BLINK_ROOT", "SO2SRC_SYSROOT",
               "SO2SRC_LIBDIR", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG")
    env.setdefault("SO2SRC_SYSROOT", str(target_paths.sysroot()))
    if dependencies and dependencies.is_dir():
        env["SO2SRC_LIBDIR"] = str(dependencies)
    env.setdefault("SO2SRC_LIBDIR", str(Path(env["SO2SRC_SYSROOT"]) / "usr/lib64"))
    return env


def external(program, *args, env, codes=(0,)):
    proc = subprocess.run([sys.executable, "-I", WEB / program, *args], env=env, text=True,
                          capture_output=True, timeout=360)
    if proc.returncode not in codes:
        raise ValueError(program + " " + proc.stderr[-1200:])
    return json.loads(proc.stdout)


def compare(original, candidate, folder, env):
    log = folder / "independent-rows.jsonl"
    result = external("independent_verify.py", original, candidate, "--ledger", log, env=env, codes=(0, 1))
    if result["originalSha256"] != digest(original) or result["rebuiltSha256"] != digest(candidate):
        raise ValueError("independent verification used different binaries")
    return dict(result, ledgerSha256=digest(log))


def extract(path, folder):
    folder.mkdir()
    with ZipFile(path) as archive:
        if len(archive.namelist()) != len(set(archive.namelist())):
            raise ValueError("duplicate member")
        for name in archive.namelist():
            if name.endswith((".so", ".o")):
                continue
            rel = name.removeprefix("unrecovered/")
            if not valid_input(rel) or (rel != name and not rel.endswith((".c", ".cpp", ".h", ".hpp"))):
                raise ValueError("unsafe export path " + name)
            dest = folder / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(archive.read(name))


def audit(original, run, dependencies=None):
    """Audit project and candidate independently. Reference-only rejection is an explicit result."""
    env = environment(dependencies)
    result = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for package in ("project", "candidate"):
            path = run / (package + ".zip")
            if not path.is_file():
                continue
            src = root / package
            extract(path, src)
            buildable = (src / "build-manifest.json").is_file()
            if package == "candidate":
                verified = external("verify_candidate.py", original, src, env=env)
                if verified["originalSha256"] != digest(original):
                    raise ValueError("candidate original mismatch")
                result[package] = dict(verified, zipSha256=digest(path))
                continue
            try:
                verified = external("verify_boundaries.py", original, src, env=env)
            except ValueError as exc:
                if buildable:
                    raise
                result[package] = dict(accepted=False, zipSha256=digest(path),
                                       rejection=str(exc).replace(str(root), "<audit>"))
                continue
            if not buildable or verified["network"] is not False:
                raise ValueError("unverified package")
            rebuilt = root / "build"
            clean = external("rebuild.py", "--source", src, "--out", rebuilt, env=env)
            if clean["network"] is not False or clean["sha256"] != verified["sha256"]:
                raise ValueError("external rebuild did not reproduce the audited project")
            independent = compare(original, rebuilt / "candidate.so", root, env)
            result[package] = dict(verified, accepted=True, zipSha256=digest(path),
                                   manifestSha256=digest(src / "build-manifest.json"), independent=independent)
    return result


def metrics(folder):
    return pick(read(folder / "metrics.json"), "modelCalls", "atlasCalls", "pendingCalls", "unknownUsageCalls",
                "inputTokens", "outputTokens", "compileTrials", "headerChecks", "preprocessTrials", "compiledUnits",
                "linkOnlyTrials", "successfulLinks", "failedActions", "replayTrials", "localTrials", "localAccepted",
                "localOperators", "localOutcomes", "interfaceUnfrozen", "interfaceUnfrozenEvents",
                "frozenRegressionTrials", "anchorUses", "anchorRequests")


def artifacts(folder):
    return {p: digest(folder / p) for p in ("index.json", "report.json", "draft-input.json", "schedule.jsonl",
                "dependency-graph.json", "activity.jsonl", "model-calls.jsonl", "metrics.json", "cluster-ledger.jsonl",
                "abi-probes.jsonl", "instructions.jsonl", "project.zip", "candidate.zip") if (folder / p).is_file()}


def validate_action(event):
    required = ("ruleVersion", "actionKind", "targetScope", "diffDigest", "sourceAndInterfaceSha256",
                "toolchainSha256", "compileLinkFlagsSha256", "headersAndDepsSha256")
    payload = {k: event[k] for k in required}
    key = sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if key != event["actionKey"]:
        raise ValueError("schedule action key differs from its measured inputs")
    if (not {"triggerEvidence", "outcome", "rejectionReason"} <= event.keys()
            or not event["verificationScope"] or not event["estimatedCost"]
            or event["outcome"] in ("rejected", "blocked", "duplicate", "interrupted") and not event["rejectionReason"]):
        raise ValueError("incomplete schedule action")
    costs = event["actualCost"]
    if any(type(costs[k]) is not int or costs[k] < 0 for k in
           ("modelCalls", "inputTokens", "outputTokens", "compileTrials", "linkTrials")):
        raise ValueError("missing schedule costs")
    for row in event["readSet"] + event["writeSet"]:
        a, b = row["span"]
        if not row["file"] or not 0 <= a <= b or len(row["sha256"]) != 64:
            raise ValueError("invalid source range")


def events(folder):
    path = folder / "schedule.jsonl"
    if not path.exists():
        return []
    rows = []
    with path.open() as f:
        for i, line in enumerate(f, 1):
            event = json.loads(line)
            if event["event"] == "action":
                for k in ("ruleVersion", "actionKind", "actionKey", "targetScope", "diffDigest",
                          "sourceAndInterfaceSha256", "toolchainSha256", "compileLinkFlagsSha256", "headersAndDepsSha256",
                          "triggerEvidence", "readSet", "writeSet", "verificationScope", "estimatedCost", "actualCost",
                          "outcome", "rejectionReason"):
                    if k not in event:
                        raise ValueError(f"incomplete schedule row {i} missing {k}")
                validate_action(event)
            event.pop("time", None)
            if "line" in event:
                event["sourceLine"] = event.pop("line")
            rows.append(dict(line=i, **event))
    return rows
