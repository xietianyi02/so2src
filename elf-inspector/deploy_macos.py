"""Install/update the local ELF Atlas launch agent for the current macOS login."""

import argparse
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import time
from urllib.request import urlopen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--library-dir", type=Path)
    opts = parser.parse_args()
    if sys.platform != "darwin" or not 1 <= opts.port <= 65535:
        parser.error("需要 macOS 和有效的 TCP 端口")
    root = Path(__file__).resolve().parent
    python = root / ".venv/bin/python"
    if not python.is_file():
        subprocess.run([sys.executable, "-m", "venv", str(root / ".venv")], check=True)
    subprocess.run(
        [
            str(python),
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "-r",
            str(root / "requirements.txt"),
        ],
        check=True,
    )
    label = "local.elf-atlas.inspector"
    domain = f"gui/{os.getuid()}"
    service = f"{domain}/{label}"
    args = [str(python), "-B", str(root / "serve.py"), "--port", str(opts.port)]
    if opts.library_dir:
        directory = opts.library_dir.resolve(strict=True)
        if not directory.is_dir():
            parser.error("--library-dir 需要目录")
        args.extend(["--library-dir", str(directory)])
    plist = Path.home() / "Library/LaunchAgents" / (label + ".plist")
    log = Path.home() / "Library/Logs/elf-atlas"
    log.mkdir(parents=True, exist_ok=True)
    plist.parent.mkdir(parents=True, exist_ok=True)
    config = dict(
        Label=label,
        ProgramArguments=args,
        WorkingDirectory=str(root),
        RunAtLoad=True,
        KeepAlive=True,
        StandardOutPath=str(log / "server.log"),
        StandardErrorPath=str(log / "server.err.log"),
    )
    listen = f"http://127.0.0.1:{opts.port}"
    loaded = subprocess.run(["launchctl", "print", service], capture_output=True).returncode == 0
    if loaded:
        subprocess.run(["launchctl", "bootout", service], check=True)
    stage = plist.with_suffix(".tmp")
    stage.write_bytes(plistlib.dumps(config))
    stage.replace(plist)
    subprocess.run(["launchctl", "bootstrap", domain, str(plist)], check=True)
    for _ in range(50):
        try:
            with urlopen(listen + "/api/libraries", timeout=1) as response:
                entries = json.load(response)
            if isinstance(entries, list):
                print(f"{listen}/native.html ({len(entries)} ELF)")
                return
        except OSError:
            pass
        time.sleep(0.2)
    raise SystemExit(f"服务没有响应，检查 {log/'server.err.log'}")


if __name__ == "__main__":
    main()
