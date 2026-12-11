from pathlib import Path
import shutil
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest

from elftools.elf.elffile import ELFFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
from executor import safe_source
from elf_verify import compare, inspect, load_data_checks
from instruction_view import render as ledger_view
import json
from workbench import Workspace


class ExecutorRegression(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.original = WEB / "static/sample/original.so"
        self.copy = self.root / "candidate.so"
        shutil.copyfile(self.original, self.copy)

    def flip(self, section, index):
        with self.copy.open("r+b") as f:
            s = ELFFile(f).get_section_by_name(section)
            offset = s["sh_offset"] + index
            f.seek(offset)
            changed = bytes([f.read(1)[0] ^ 1])
            f.seek(offset)
            f.write(changed)
            return hex(s["sh_addr"] + index)

    def test_model_standard_integer_header(self):
        valid = "#include <stdint.h>\nuint32_t f(uint32_t x) {return x;}\n"
        self.assertEqual(safe_source(valid), valid)
        with self.assertRaises(ValueError):
            safe_source(valid.replace("stdint.h", "custom.h"))

    def test_one_immediate_byte_is_a_failure(self):
        address = self.flip(".text", 4)
        report = compare(self.original, self.copy)
        self.assertFalse(report["exact"])
        self.assertFalse(report["instructionExact"])
        self.assertEqual(report["ranges"][0]["firstDifference"], address)

    def test_mismatch_does_not_hide_later_instruction_rows(self):
        self.flip(".text", 4)
        ledger = self.root / "instructions.jsonl"
        report = compare(self.original, self.copy, ledger)
        rows = [json.loads(line) for line in ledger.read_text().splitlines()]
        different = next(i for i, r in enumerate(rows) if not r["equal"])
        self.assertTrue(any(r["equal"] for r in rows[different + 1 :]))
        self.assertEqual(sum(r["equal"] for r in rows), report["instructions"])
        html = ledger_view(
            ledger, dict(id="unit", name="tiny.so"), 1, dict(mode=["diff"])
        )
        self.assertIn(rows[different]["address"], html)
        self.assertNotIn(">" + rows[-1]["address"] + "<", html)

    def test_real_cxx_index_includes_named_startup(self):
        target = (
            WEB.parent
            / "935553.probe.files/vast/lib/liborion_cpp_flash_modules_address_agent.so"
        )
        if not target.exists():
            self.skipTest("真实库未安装")
        info = inspect(target)
        self.assertEqual(len(info["units"]), info["eligible"])
        self.assertGreater(info["eligible"], 8)
        init = next(u for u in info["units"] if u["name"].startswith("_GLOBAL__sub_I"))
        self.assertEqual(init["size"], 11901)
        self.assertIn("0x6627", init["asm"])

    def test_nonallocated_comment_has_separate_file_verdict(self):
        self.flip(".comment", 1)
        report = compare(self.original, self.copy)
        self.assertTrue(report["exact"])
        self.assertNotEqual(report["originalSha"], report["candidateSha"])

    def test_duplicate_submission_is_idempotent(self):
        ws = Workspace(WEB / "static/sample", self.root / "workspace")
        ids = [e["id"] for e in ws.library.entries]
        fields = dict(name="批次", libs=ids, start=True, requestId="1" * 32)
        batch = ws.create_batch(fields)
        self.assertEqual(ws.create_batch(fields)["id"], batch["id"])
        with sqlite3.connect(ws.db) as db:
            ws.enqueue(db, batch["id"])
        self.assertEqual(len(ws.store.summaries()), len(ids))
        with self.assertRaises(ValueError):
            ws.create_batch(dict(fields, name="另一个批次"))
