"""Local HTTP fixture with a pinned target profile. No calls to an outside provider."""
from hashlib import sha256
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_m6_p1_graph as p1
from stage_runtime import write_json
import toolchains


class Loopback:
    setUp = p1.Graph.setUp
    compile = p1.Graph.compile
    serve = p1.Graph.serve
    execute = p1.Graph.execute

    def pin(self, flags=("-O2", "-fPIC")):
        original = sha256(self.path.read_bytes()).hexdigest()
        catalog = self.root / "catalog.json"
        write_json(catalog, dict(inputs={original: dict(profile=toolchains.HOST["name"], cflags=list(flags))}))
        os.environ["SO2SRC_TOOLCHAINS"] = str(catalog)
