"""Shared discovery for local target files. Never use the host filesystem as a sysroot."""

import os
from pathlib import Path

WEB = Path(__file__).resolve().parent


def sysroot():
    override = os.environ.get("SO2SRC_SYSROOT")
    if override:
        return Path(override).expanduser().resolve()
    default = WEB.parent / "sysroot"
    if default.is_dir():
        return default.resolve()
    roots = [p for p in WEB.parent.iterdir() if (p / "usr/lib64").is_dir() and (p / "vast/lib").is_dir()]
    if len(roots) > 1:
        raise ValueError("发现多个目标根目录，请设置 SO2SRC_SYSROOT")
    return roots[0].resolve() if roots else default


def library_dir():
    override = os.environ.get("SO2SRC_LIBRARY_DIR")
    if override:
        return Path(override).expanduser().resolve()
    folder = sysroot() / "vast/lib"
    return folder if folder.is_dir() else WEB / "static/sample"
