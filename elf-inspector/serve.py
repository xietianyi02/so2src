"""Serve ELF Atlas and read-only native ELF field pages on loopback."""

from argparse import ArgumentParser
from hashlib import sha256
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import mmap
import os
from pathlib import Path
import tempfile
from threading import Lock
from time import monotonic
from urllib.parse import parse_qs, quote, urlsplit

from dwarf_fields import decode_file
from native_fields import Inspector


DIST = Path(__file__).resolve().parent / "dist"
MAX_BYTES = 128 * 1024 * 1024  # Compatibility endpoint returning a single JSON document.
UPLOAD_LIMIT = 4 * 1024**3
UPLOAD_IDLE_SECONDS = 3600


class Library:
    def __init__(self, directory=None):
        self.paths = {}
        self.entries = []
        self.uploads = {}
        self.lock = Lock()
        if directory is None:
            return
        directory = directory.resolve(strict=True)
        if not directory.is_dir():
            raise ValueError(f"不是目录: {directory}")
        for path in sorted(directory.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as file:
                if file.read(4) != b"\x7fELF":
                    continue
            name = path.relative_to(directory).as_posix()
            key = "lib-" + sha256(name.encode()).hexdigest()
            self.paths[key] = path
            self.entries.append(dict(id=key, name=name, size=path.stat().st_size))

    def prune(self):
        expired = [k for k, (_, t) in self.uploads.items() if monotonic() - t > UPLOAD_IDLE_SECONDS]
        for key in expired:
            self.uploads.pop(key)[0].close()

    def register(self, source, length):
        digest = sha256()
        file = tempfile.TemporaryFile()
        try:
            remaining = length
            while remaining:
                chunk = source.read(min(1024**2, remaining))
                if not chunk:
                    raise ValueError("上传的内容短于声明长度")
                if remaining == length and chunk[:4] != b"\x7fELF":
                    raise ValueError("文件缺少 ELF 签名")
                digest.update(chunk)
                file.write(chunk)
                remaining -= len(chunk)
            file.flush()
            key = "upload-" + digest.hexdigest()
            with self.lock:
                self.prune()
                previous = self.uploads.pop(key, None)
                if previous:
                    previous[0].close()
                self.uploads[key] = (file, monotonic())
                file = None
            return key
        finally:
            if file is not None:
                file.close()

    def open(self, key):
        if key in self.paths:
            return self.paths[key].open("rb")
        with self.lock:
            self.prune()
            file, _ = self.uploads[key]
            self.uploads[key] = (file, monotonic())
            return os.fdopen(os.dup(file.fileno()), "rb")


class AtlasHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DIST), **kwargs)

    def json_response(self, value, status=HTTPStatus.OK):
        payload = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def local_request(self, post=False):
        host = f"127.0.0.1:{self.server.server_port}"
        ok = self.headers.get("Host") == host
        if post:
            ok = ok and self.headers.get("Origin") == f"http://{host}"
            ok = ok and self.headers.get_content_type() == "application/octet-stream"
        if not ok:
            self.send_error(HTTPStatus.FORBIDDEN)
        return ok

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith("/api/"):
            return super().do_GET()
        if not self.local_request():
            return
        if url.path == "/api/initial":
            path = self.server.initial_file
            if path is None:
                self.send_response(HTTPStatus.NO_CONTENT)
                self.end_headers()
                return
            try:
                with path.open("rb") as file:
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("X-ELF-Filename", quote(path.name, safe=""))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.copyfile(file, self.wfile)
            except FileNotFoundError:
                self.send_error(HTTPStatus.NOT_FOUND)
            return
        library = self.server.library
        if url.path == "/api/libraries":
            return self.json_response(library.entries)
        if url.path != "/api/fields":
            return self.send_error(HTTPStatus.NOT_FOUND)
        query = {k: v[-1] for k, v in parse_qs(url.query).items()}
        try:
            file = library.open(query.get("id", ""))
        except (KeyError, FileNotFoundError):
            return self.json_response(
                {"error": "文件未登记或临时文件已过期，请重新打开"}, HTTPStatus.NOT_FOUND
            )
        try:
            with file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
                doc = Inspector(data)
                if "table" in query:
                    result = doc.page(
                        query["table"],
                        int(query.get("offset", "0"), 0),
                        int(query.get("limit", "32")),
                    )
                else:
                    result = doc.manifest()
        except Exception as error:
            return self.json_response(
                {"error": str(error) or type(error).__name__}, HTTPStatus.UNPROCESSABLE_ENTITY
            )
        self.json_response(result)

    def do_POST(self):
        if self.path not in ("/api/decode", "/api/files"):
            return self.send_error(HTTPStatus.NOT_FOUND)
        if not self.local_request(post=True):
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            limit = UPLOAD_LIMIT if self.path == "/api/files" else MAX_BYTES
            if not 0 < length <= limit:
                return self.json_response(
                    {"error": "上传长度超出接口范围"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE
                )
            if self.path == "/api/files":
                output = {"id": self.server.library.register(self.rfile, length)}
            else:
                data = self.rfile.read(length)
                if len(data) != length:
                    raise ValueError("文件传输不完整")
                output = decode_file(data)
        except Exception as error:
            return self.json_response(
                {"error": str(error) or type(error).__name__}, HTTPStatus.UNPROCESSABLE_ENTITY
            )
        self.json_response(output)


if __name__ == "__main__":
    arguments = ArgumentParser(description=__doc__)
    arguments.add_argument("--port", type=int, default=8765)
    arguments.add_argument("--file", type=Path, help="ELF file to open at launch")
    arguments.add_argument(
        "--library-dir", type=Path, help="directory of ELF files for paged inspection"
    )
    options = arguments.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", options.port), AtlasHandler) as server:
        server.initial_file = options.file
        server.library = Library(options.library_dir)
        print(f"ELF Atlas: http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()
