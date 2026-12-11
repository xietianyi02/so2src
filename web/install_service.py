"""Register the local workbench and worker at macOS login."""

import json
import os
from pathlib import Path
import plistlib
import subprocess
import time
from urllib.request import urlopen

web = Path(__file__).resolve().parent
python = web / ".venv/bin/python"
subprocess.run(
    [
        python,
        "-c",
        "import langgraph.graph, langgraph.checkpoint.sqlite, elftools, capstone, ziglang",
    ],
    check=True,
)
label = "local.so2src.workbench"
domain = f"gui/{os.getuid()}"
log = Path.home() / "Library/Logs/so2src-workbench"
plist = Path.home() / "Library/LaunchAgents" / (label + ".plist")
log.mkdir(exist_ok=True, parents=True)
plist.parent.mkdir(exist_ok=True, parents=True)
config = dict(
    Label=label,
    ProgramArguments=[str(python), "-B", str(web / "workbench.py")],
    WorkingDirectory=str(web),
    RunAtLoad=True,
    KeepAlive=True,
    StandardOutPath=str(log / "server.log"),
    StandardErrorPath=str(log / "server.err.log"),
)
stage = plist.with_suffix(".new")
stage.write_bytes(plistlib.dumps(config))
stage.replace(plist)
for old in ["local.so2src.workbench-preview", label]:
    target = f"{domain}/{old}"
    if (
        subprocess.run(["launchctl", "print", target], capture_output=True).returncode
        == 0
    ):
        subprocess.run(["launchctl", "bootout", target], check=True)
subprocess.run(["launchctl", "bootstrap", domain, str(plist)], check=True)
for _ in range(80):
    try:
        with urlopen("http://127.0.0.1:8780/api/workspace", timeout=1) as r:
            if json.load(r)["executor"] == "langgraph":
                print("http://127.0.0.1:8780/")
                break
    except OSError:
        pass
    time.sleep(0.25)
else:
    raise SystemExit(f"执行器未就绪，请查看 {log/'server.err.log'}")
