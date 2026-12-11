from argparse import Namespace
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
from executor import Runner, ZIG, safe_source
import harness
import independent_verify
from recovery.flash import recipe
import source_batches
import toolchains
from elf_verify import inspect


class SourceBatches(unittest.TestCase):
    def test_development_cross_call_survives_source_rebuild(self):
        if not shutil.which(toolchains.host_clang()):
            self.skipTest("需要宿主 Clang")
        fixture = (WEB / "evals/development/counters.c").read_text()
        tree = source_batches.parse(fixture, "c")
        functions = {source_batches.declarator_name(n): n.text.decode()
                     for n in source_batches.descendants(tree, "function_definition")}
        preamble = fixture[:fixture.index("uint32_t add_counter")]
        preamble += "uint32_t add_counter(struct Counter *counter, uint32_t value);\n"
        runner = Runner.__new__(Runner)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            ref = root / "original.so"
            args = [toolchains.host_clang(), "--target=x86_64-unknown-linux-gnu", "-nostdlibinc",
                    "-O2", "-fPIC", "-c", "-x", "c", "-", "-o", root / "input.o"]
            subprocess.run(args, input=fixture, text=True, check=True)
            subprocess.run([ZIG, "ld.lld", "-shared", root / "input.o", "-o", ref], check=True)
            units = [dict(u, address=hex(u["address"]), code=functions[u["name"]])
                     for u in inspect(ref)["units"]]
            def generate(req, lookup):
                if req["phase"] == "interface":
                    self.assertEqual(len(req["functions"]), 2)
                    return preamble, {}
                self.assertIn("clamp_counter", req["interface"])
                name = req["functions"][0]["name"]
                # Simulate a generator repeating the shared struct with different whitespace.
                fragment = "struct Counter {uint32_t value; uint32_t limit;};\n" + functions[name]
                return [dict(symbol=name, source=fragment)], {}
            with patch("source_batches.MAX_FUNCTIONS", 1), patch("model_agent.generate", side_effect=generate):
                output, call = runner.generate_source(root, units, "", "", {})
            self.assertEqual(call["batches"], 2)
            self.assertEqual(output.count("struct Counter {"), 1)
            for name, (lo, hi) in call["sourceMap"]["functions"].items():
                self.assertEqual(output.encode()[lo:hi].decode(), functions[name])
            build = root / "source-only"
            build.mkdir()
            (build / "candidate.c").write_text(output)
            log = runner.build_files(build, "", "-O2")
            self.assertEqual(log[-1]["code"], 0, log)
            report = independent_verify.verify(ref, build / "candidate.so", root / "ledger")
            self.assertTrue(report["exact"])

    def test_conflicts_and_missing_functions_rejected(self):
        interface = "struct A { int x; }; int f(struct A *a);"
        shared = source_batches.shared_declarations(interface, "c", ["f"])
        with self.assertRaises(ValueError):
            source_batches.definition("struct A { long x; }; int f(struct A *a) { return 1; }", "f", "c", shared)
        with self.assertRaises(ValueError):
            source_batches.definition("int g(void) {return 1;}", "f", "c", shared)
        with self.assertRaises(ValueError):
            source_batches.shared_declarations(interface, "c", ["g"])
        wrapped = 'extern "C" { int f(void) { return 1; } }'
        self.assertEqual(source_batches.definition(wrapped, "f", "c++", set()), wrapped)

    def test_batch_retry_preserves_address_order_and_complete_symbol_set(self):
        units = [dict(name=name, address=hex(i+32), code="", asm="")
                 for i, name in enumerate(("a", "b", "c"))]
        header = "int a(void); int b(void); int c(void);"
        def generate(req, lookup):
            if req["phase"] == "interface":
                return header, {}
            rows = [dict(symbol=u["name"], source="int "+u["name"]+"(void) { return 0; }")
                    for u in reversed(req["functions"])]
            if len(rows) > 1 and "validationError" not in req:
                return [rows[0], rows[0]], {}
            return rows, {}
        src, call = source_batches.assemble([units[:2], units[2:]], {"toolchain": {"language":"c"}},
                                             None, generate, safe_source)
        self.assertEqual(call["modelCalls"], 4)
        tree = source_batches.parse(src, "c")
        self.assertEqual([source_batches.declarator_name(n) for n in
                          source_batches.descendants(tree, "function_definition")], ["a","b","c"])

    def test_blind_suite_rejects_sample_specific_compiler_flags(self):
        with TemporaryDirectory() as tmp:
            manifest = WEB / "evals/medium.json"
            case = json.loads(manifest.read_text())["cases"][0]
            config = Path(tmp) / "catalog.json"
            config.write_text(json.dumps({"inputs": {case["sha256"]: {"cflags":["-O2"]}}}))
            with patch.dict("os.environ", {"SO2SRC_TOOLCHAINS":str(config)}):
                with self.assertRaisesRegex(ValueError, "预置构建记录"):
                    harness.cases_for(Namespace(input=None, suite=manifest))

    def test_flash_only_via_explicit_regression(self):
        case = dict(path="input.so", sha256=recipe.FINGERPRINT, group="holdout", tags=[])
        with TemporaryDirectory() as tmp, patch("harness.sha256", return_value=recipe.FINGERPRINT):
            suite = Path(tmp) / "cases.json"
            def read():
                suite.write_text(json.dumps(dict(schema=1, cases=[case])))
                return harness.cases_for(Namespace(input=None, suite=suite))
            with self.assertRaises(ValueError):
                read()
            case.update(group="development", recipe="flash")
            with self.assertRaises(ValueError):
                read()
            case.update(group="specialized")
            self.assertEqual(read()[0]["recipe"], "flash")
        # The same hash must reach generic toolchain discovery on a normal submission.
        runner = Runner.__new__(Runner)
        with TemporaryDirectory() as tmp, patch.object(runner, "folder", return_value=Path(tmp)), \
             patch("executor.inspect", return_value={"sha256":recipe.FINGERPRINT}), \
             patch("executor.toolchains.select", side_effect=ValueError("generic selection")):
            with self.assertRaisesRegex(ValueError, "generic selection"):
                runner.evidence({})
