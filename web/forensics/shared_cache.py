"""One per-ELF evidence store, leased for the duration of extraction."""

from contextlib import contextmanager
import fcntl
import os
import re
import shutil
from uuid import uuid4

ROOT = "evidence-cache"
SHA = re.compile("[0-9a-f]{64}")
ID = re.compile("[0-9a-f]{32}")


@contextmanager
def _locked(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (root / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _busy(path):
    with (path / ".lease").open("a") as lease:
        try:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
    return False


def _entries(root):
    for folder in root.iterdir():
        if not SHA.fullmatch(folder.name) or folder.is_symlink() or not folder.is_dir():
            continue
        for path in folder.iterdir():
            if ID.fullmatch(path.name) and path.is_dir() and not path.is_symlink():
                yield path


def inventory(data):
    root = data / ROOT
    rows = []
    with _locked(root):
        for path in _entries(root):
            try:
                name = (path / "name").read_text()
            except (OSError, UnicodeError):
                name = "ELF"
            size = 0
            bundle = path / "bundle"
            complete = not bundle.is_symlink() and (bundle / "manifest.sha256").is_file()
            for f in path.rglob("*"):
                try:
                    if not f.is_symlink() and f.is_file() and not f.name.startswith("."):
                        size += f.stat().st_size
                except FileNotFoundError:
                    pass
            rows.append(dict(snapshot=path.parent.name, generation=path.name, name=name, bytes=size, bundle=complete,
                             active=_busy(path), pending=(path / ".discard").exists()))
    return sorted(rows, key=lambda row: row["name"])


def clear(data, generations):
    if not isinstance(generations, list) or not generations or not all(
            isinstance(key, str) and ID.fullmatch(key) for key in generations):
        raise ValueError("请选择要清除的取证缓存")
    root = data / ROOT
    removed = deferred = 0
    with _locked(root):
        for path in list(_entries(root)):
            if path.name not in generations:
                continue
            if _busy(path):
                (path / ".discard").touch()
                deferred += 1
            else:
                shutil.rmtree(path)
                removed += 1
    return dict(removed=removed, deferred=deferred)


def link_ledger(work, path):
    # The job must keep an immutable evidence artifact for independent review.
    # Atomic replacement of either name leaves the other generation intact.
    if path != work:
        tmp = path / ".ledger"
        tmp.unlink(missing_ok=True)
        os.link(work / "init-evidence.json", tmp)
        tmp.replace(path / "init-evidence.json")
        tmp.unlink(missing_ok=True)


@contextmanager
def acquire(work, snapshot, name):
    if not SHA.fullmatch(snapshot):
        raise ValueError("原始 ELF 摘要无效")
    root = work.parent.parent / ROOT
    with _locked(root):
        folder = root / snapshot
        if folder.is_symlink():
            raise ValueError("取证缓存路径无效")
        pin = work / "cache-generation"
        previous = pin.read_text() if pin.exists() else None
        path = next((p for p in _entries(root) if p.parent == folder), None)
        if path and (path / ".discard").exists() and path.name != previous:
            if _busy(path):
                raise RuntimeError("等待旧取证缓存释放")
            shutil.rmtree(path)
            path = None
        if path is None:
            path = folder / uuid4().hex
            path.mkdir(parents=True, mode=0o700)
        lease = (path / ".lease").open("a")
        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        (path / "name").write_text(name)
        pin.write_text(path.name)
    try:
        yield path
    finally:
        with _locked(root):
            lease.close()
            if (path / ".discard").exists():
                shutil.rmtree(path)
