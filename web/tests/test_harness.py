from argparse import Namespace
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import diagnostics
import model_agent
import harness
import independent_verify as oracle
import rebuild
from executor import KUNA, Runner, ZIG, execute


class HarnessRegression(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.original = WEB / "static/sample/original.so"

    def test_independent_oracle_rejects_changed_byte_and_unknown_opcode(self):
        with self.original.open("rb") as f:
            text = ELFFile(f).get_section_by_name(".text")
            offset = text["sh_offset"]
        copy = self.root / "changed.so"
        data = bytearray(self.original.read_bytes())
        data[offset + 4] ^= 1
        copy.write_bytes(data)
        ledger = self.root / "instructions.jsonl"
        report = oracle.verify(self.original, copy, ledger)
        self.assertFalse(report["exact"])
        self.assertEqual(report["matchedInstructions"], 3)
        self.assertFalse(
            all(r["equal"] for r in map(json.loads, ledger.read_text().splitlines()))
        )
        data[offset + text["sh_size"] - 1] = 0x0F
        copy.write_bytes(data)
        report = oracle.verify(copy, copy, ledger)
        self.assertFalse(report["exact"])
        self.assertGreater(report["undecoded"], 0)

    def test_blind_suite_rejects_changed_input(self):
        suite = self.root / "cases.json"
        suite.write_text(
            json.dumps(
                dict(
                    schema=1,
                    cases=[
                        dict(
                            path=str(self.original),
                            sha256="0" * 64,
                            group="holdout",
                            tags=["C"],
                        )
                    ],
                )
            )
        )
        with self.assertRaisesRegex(ValueError, "指纹"):
            harness.cases_for(Namespace(input=None, suite=suite))

    @unittest.skipUnless(
        sys.platform == "darwin" and KUNA.is_file(),
        "固定样本需要登记的 Apple 工具链和 Kuna",
    )
    def test_end_to_end_corpus_against_first_blind_run(self):
        output = self.root / "results"
        run = subprocess.run(
            [
                sys.executable,
                "-B",
                WEB / "harness.py",
                "--suite",
                WEB / "evals/holdout.json",
                "--baseline",
                WEB.parent / "results/holdout-01/summary.json",
                "--output",
                output,
            ],
            capture_output=True,
            text=True,
            timeout=600,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        summary = json.loads((output / "summary.json").read_text())
        self.assertFalse(summary["regressions"])
        self.assertEqual(summary["groups"]["holdout"]["passed"], 3)
        self.assertTrue(all(case.get("independentExact") for case in summary["cases"]))
        primary = next(c for c in summary["cases"] if c["name"] == "libquartz_word.so")
        self.assertTrue(primary["independentExact"])
        report = json.loads((output / primary["directory"] / "report.json").read_text())
        generated = next(
            e["payload"] for e in report["events"] if e["stage"] == "source"
        )
        self.assertEqual(generated["modelCall"]["auth"], "ChatGPT")
        self.assertTrue(generated["modelCall"]["accepted"])
        project = output / primary["directory"] / "src"
        units = json.loads((project / "project.json").read_text())["units"]
        self.assertTrue(all((project / u["source"]).is_file() for u in units))

    def test_codex_sol_high(self):
        def fake_run(command, **kwargs):
            if "exec" in command:
                self.assertEqual(command[command.index("--model") + 1], "gpt-6.2-sol")
                effort = command.index('model_reasoning_effort="high"')
                self.assertEqual(command[effort - 1], "-c")
                answer = Path(command[command.index("--output-last-message") + 1])
                answer.write_text(json.dumps({"source": "int x;"}))
            return subprocess.CompletedProcess(command, 0, "Logged in using ChatGPT", "")

        with patch.dict(os.environ, {"SO2SRC_CODEX_MODEL": ""}), patch(
            "model_agent.subprocess.run", side_effect=fake_run
        ):
            _, metadata = model_agent.generate({"functions": []})
        self.assertEqual(metadata["reasoningEffort"], "high")

    def test_codex_rejects_api_key_login_before_inference(self):
        login = subprocess.CompletedProcess([], 0, "Logged in using an API key", "")
        with patch.object(
            model_agent, "configuration", return_value=("codex", "gpt-test")
        ), patch("model_agent.subprocess.run", return_value=login) as run, patch.dict(
            os.environ, {"OPENAI_API_KEY": "test-only"}
        ):
            with self.assertRaisesRegex(model_agent.CodexUnavailable, "ChatGPT 登录"):
                model_agent.generate({"functions": []})
        self.assertEqual(run.call_count, 1)
        self.assertNotIn("OPENAI_API_KEY", run.call_args.kwargs["env"])

    def test_coverage_keeps_blocked_inputs_in_denominator(self):
        rows = [
            dict(status="passed", matchedBytes=10, originalBytes=10, seconds=1),
            dict(status="blocked", matchedBytes=0, originalBytes=90, seconds=2),
        ]
        self.assertEqual(harness.aggregate(rows)["byteCoverage"], 0.1)
        self.assertEqual(harness.aggregate(rows)["passRate"], 0.5)

    def test_cxx_repair_compiles_missing_namespace_declaration(self):
        unit = dict(
            name="_ZN3Foo4nextEi",
            code="int Foo::next(int x) { return x + 1; }",
            asm="",
            address="0x1",
        )
        planner = diagnostics.build_failure(
            [dict(stderr="error: scope", code=1)], unit["code"], "c", []
        )
        self.assertEqual(planner["action"], "check-cxx-declarations")
        runner = Runner.__new__(Runner)
        kept, omitted, _ = runner.compilable_units([unit], self.root, "c++")
        self.assertFalse(omitted)
        path = self.root / "candidate.c"
        path.write_text(kept[0]["code"])
        self.assertIsNotNone(
            diagnostics.function_span(execute, path, "c++", unit["name"])
        )

    def test_isolated_build_rejects_hidden_inputs_and_source_tampering(self):
        src = self.root / "src"
        src.mkdir()
        hidden = self.root / "private-input"
        hidden.write_text("unexpected input")
        (src / "build.sh").write_text(
            f'#!/bin/sh\nset -eu\nif /bin/cat "{hidden}" 2>/dev/null; then exit 3; fi\nprintf ok > candidate.so\n'
        )
        env = dict(os.environ, ZIG=str(ZIG))
        spec = rebuild.manifest(src, ["build.sh"], "generic", {}, env)
        (src / "build-manifest.json").write_text(json.dumps(spec))
        self.assertEqual(
            rebuild.rebuild(src, self.root / "clean", env)["verifiedInputs"], 1
        )
        (src / "build.sh").write_text("exit 0")
        with self.assertRaisesRegex(ValueError, "源码摘要"):
            rebuild.rebuild(src, self.root / "tampered", env)

    def test_dynamic_dependency_is_used_and_hash_pinned(self):
        runner = Runner.__new__(Runner)
        from unittest.mock import patch

        dep = self.root / "libbucket.so"
        shutil.copyfile(self.original, dep)
        src = self.root / "src"
        src.mkdir()
        (src / "candidate.c").write_text(
            "extern unsigned bucket(unsigned); unsigned entry(unsigned a){return bucket(a);}"
        )
        with patch.dict(os.environ, {"SO2SRC_LIBDIR": str(self.root)}):
            logs = runner.build_files(src, "", "-O2", linked=[dep.name])
            self.assertEqual(logs[-1]["code"], 0, logs)
            env = runner.package_inputs({}, src)
            rebuild.rebuild(src, self.root / "clean", env)
            dep.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "依赖摘要"):
                rebuild.rebuild(src, self.root / "tampered", env)
