"""Local files and process helpers shared by the execution stages."""

import json
from io import BytesIO
import os
import signal
import shlex
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path

import toolchains
from rebuild import diagnostic_start

ROOT = Path(__file__).resolve().parent
TOOLS = toolchains.default_data() / "tools"
KUNA = Path(
    os.environ.get(
        "SO2SRC_KUNA", shutil.which("kuna") or TOOLS / "kuna-v1.1017-macos-arm64/kuna"
    )
)
ZIG = toolchains.ZIG
LIMIT = max(1, int(os.environ.get("SO2SRC_MAX_TURNS", "8")))


def write(path, value):
    tmp = path.with_suffix(path.suffix + ".new")
    tmp.write_text(value)
    tmp.replace(path)


def write_json(path, value):
    tmp = path.with_suffix(path.suffix + ".new")
    with tmp.open("w", encoding="utf-8", buffering=256 * 1024) as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
    tmp.replace(path)


def read_json(path):
    return json.loads(path.read_text())


def execute(argv, cwd, stdin=None, timeout=60, env=None):
    argv = list(map(str, argv))
    child_env = dict(os.environ, HF_HUB_OFFLINE="1", TOKENIZERS_PARALLELISM="false")
    child_env.update(env or {})
    child_env.pop("SO2SRC_MODEL_API_KEY", None)
    child_env.pop("OPENAI_API_KEY", None)
    try:
        # Build scripts launch an emulator/driver and sometimes a linker.
        # Killing just /bin/sh on a deadline leaves a running compiler
        # writing into a rejected (or already removed) cluster directory.
        with subprocess.Popen(
            argv,
            cwd=cwd,
            stdin=subprocess.PIPE if stdin is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=os.name == "posix",
            env=child_env,
        ) as p:
            try:
                stdout, stderr = p.communicate(stdin, timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    if os.name == "posix":
                        os.killpg(p.pid, signal.SIGKILL)
                    else:
                        p.kill()
                except ProcessLookupError:
                    pass
                p.communicate()
                raise
        log = dict(
            command=shlex.join(argv),
            code=p.returncode,
            stdout=stdout,
            stderr=stderr[-8000:],
        )
        if p.returncode and len(stderr) > 8000:
            if text := diagnostic_start(BytesIO(stderr.encode())):
                log["diagnosticStart"] = text
        return log
    except subprocess.TimeoutExpired:
        return dict(
            command=shlex.join(argv),
            code=124,
            stdout="",
            stderr=f"超过 {timeout} 秒上限",
        )
    except OSError as exc:
        return dict(command=shlex.join(argv), code=127, stdout="", stderr=str(exc))


@lru_cache(maxsize=1)
def tool_versions():
    versions = {}
    for name, argv in (
        ("Clang", [toolchains.host_clang(), "--version"]),
        ("LLD", [ZIG, "ld.lld", "--version"]),
        ("Kuna", [KUNA, "--version"]),
    ):
        output = execute(argv, ROOT, timeout=10)
        versions[name] = (
            output["stdout"] or output["stderr"] or "无版本输出"
        ).splitlines()[0]
    return versions
