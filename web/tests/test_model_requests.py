"""Offline regression tests for Codex timeouts, evidence paging and resumption."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import model_agent
import model_context
import source_batches
from source_safety import safe_source


class ModelRequests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "model-calls.jsonl"
        self.calls = []
        self.responses = []
        self.enterContext(patch.dict(os.environ, {}, clear=False))
        for key in ("SO2SRC_CODEX_TIMEOUT", "SO2SRC_CODEX_RETRIES"):
            os.environ.pop(key, None)
        self.enterContext(patch("model_agent.subprocess.run", side_effect=self.cli))

    def cli(self, command, **opts):
        if "exec" not in command:
            return subprocess.CompletedProcess(command, 0, "Logged in using ChatGPT", "")
        self.calls.append(opts)
        answer = Path(command[command.index("--output-last-message") + 1])
        self.assertFalse(answer.exists())
        data = self.responses.pop(0)
        if data is None:
            answer.write_text('{"source":"stale"}')
            raise subprocess.TimeoutExpired(
                command, opts["timeout"], output=b'{"type":"error","message":"connection lost"}\n{"type":'
            )
        if isinstance(data, str):
            return subprocess.CompletedProcess(command, 1, json.dumps(dict(type="error", message=data)), "")
        answer.write_text(json.dumps(data))
        return subprocess.CompletedProcess(command, 0, "", "")

    def test_retry_only_current_lookup_and_log_without_source(self):
        query = dict(table="s1", offset=0, limit=1)
        self.responses = [dict(queries=[query], source=""), None, dict(source="int x;")]
        request = dict(phase="interface", previous="先前源码", functions=[dict(address="0x40")])
        source, meta = model_agent.generate(request, lambda *args: "evidence", log_path=self.log)
        self.assertEqual(source, "int x;")
        self.assertEqual([c["timeout"] for c in self.calls], [1200] * 3)
        self.assertEqual(self.calls[1]["input"], self.calls[2]["input"])
        self.assertEqual(json.loads(self.calls[2]["input"])["atlasResults"][0]["result"], "evidence")
        rows = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(meta["requests"], rows)
        self.assertEqual([(r["lookupRound"], r["attempt"]) for r in rows], [(1,1), (2,1), (2,2)])
        self.assertEqual(rows[1]["error"], "TimeoutExpired")
        self.assertEqual(rows[1]["cliError"], "connection lost")
        self.assertEqual(rows[1]["inputBytes"], len(self.calls[1]["input"].encode()))
        self.assertNotIn("先前源码", self.log.read_text())

    def test_timeout_budget_and_error_detail(self):
        os.environ.update(SO2SRC_CODEX_TIMEOUT="17", SO2SRC_CODEX_RETRIES="2")
        self.responses = [None] * 3
        with self.assertRaisesRegex(model_agent.CodexUnavailable, "definitions.*17 秒.*3 次") as caught:
            model_agent.generate(dict(phase="definitions", functions=[]), log_path=self.log)
        self.assertEqual(len(caught.exception.requests), 3)
        self.assertEqual([c["timeout"] for c in self.calls], [17] * 3)
        self.assertNotIn("--", str(caught.exception))
        self.assertIn("connection lost", str(caught.exception))

    def test_no_retry_on_cli_failure_or_invalid_settings(self):
        self.responses = ["CLI failure"]
        with self.assertRaisesRegex(model_agent.CodexUnavailable, "CLI failure"):
            model_agent.generate({})
        for key, value in (("SO2SRC_CODEX_TIMEOUT", "0"), ("SO2SRC_CODEX_RETRIES", "-1"),
                           ("SO2SRC_CODEX_TIMEOUT", "invalid")):
            with patch.dict(os.environ, {key:value}), self.assertRaisesRegex(model_agent.CodexUnavailable, key):
                model_agent.generate({})
        self.assertEqual(len(self.calls), 1)

    def test_types_and_variables_are_addressable_without_mutating_build_inputs(self):
        def record(n, name, content):
            guard = f"SO2SRC_TYPE_{n:024x}"
            return (f"#ifndef {guard}\n#define {guard}\nnamespace NS {{\n"
                    f"struct {name} {{ {content} }};\n}}\n#endif\n")
        header = ("#pragma once\n" + record(1, "Other", "int x;" * 6000)
                  + record(2, "Base", "int value;") + record(3, "Owner", "Base member;"))
        unit = dict(name="_ZN2NS5Owner3runEv", address="0x10", variables=["v" * 5000])
        request = dict(phase="definitions", functions=[unit], translationUnit=dict(typeDeclarations=header),
                       instructionTargets={"0x10": [1], "0x11": [2]})
        reduced, lookup = model_context.prepare(request, lambda *args: "original")
        tu = reduced["translationUnit"]
        self.assertIn("struct Owner", tu["typeDeclarations"])
        self.assertIn("struct Base", tu["typeDeclarations"])
        self.assertNotIn("struct Other", tu["typeDeclarations"])
        self.assertEqual(request["translationUnit"]["typeDeclarations"], header)
        self.assertEqual(reduced["instructionTargets"], {"0x10": [1]})
        offset = tu["typeOffsets"]["NS::Other"][0]
        page = lookup("type-declarations", offset, 1)
        self.assertEqual(page["text"], header[offset:offset+512])
        self.assertEqual(page["next"], offset + 512)
        key = reduced["functions"][0]["variablesTable"]
        self.assertEqual(json.loads(lookup(key, 0, 12)["text"]), unit["variables"])
        self.assertEqual(lookup("s2", 0, 1), "original")
        with self.assertRaises(ValueError):
            lookup(key, -1, 1)

    def test_resume_validated_batches_and_invalidate_changed_header(self):
        groups = [[dict(name=n, address=hex(i), asm="", code="")] for i,n in enumerate("ab")]
        context = dict(toolchain={"language": "c"})
        header = "int a(void); int b(void);"
        def response(name):
            return dict(definitions=[dict(symbol=name, source=f"int {name}(void) {{ return 0; }}")])
        def run():
            return source_batches.assemble(groups, context, None, model_agent.generate,
                                           safe_source, self.root / "checkpoints")

        self.responses = [dict(source=header), response("a"), None, None]
        with self.assertRaises(model_agent.CodexUnavailable):
            run()
        self.responses = [response("b")]
        source, call = run()
        self.assertEqual(call["checkpointHits"], 2)
        self.assertEqual(call["modelCalls"], 1)
        self.assertEqual(len(call["requests"]), 1)
        self.assertIn("int b(void) {", source)
        groups[0][0]["code"] = "int a(void) { return 0; }"
        self.responses = [dict(source=header + " int c(void);"), response("a"), response("b")]
        _, call = run()
        self.assertEqual(call["checkpointHits"], 0)
        self.assertEqual(call["modelCalls"], 3)
