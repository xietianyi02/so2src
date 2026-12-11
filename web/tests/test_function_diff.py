from pathlib import Path
import json
import sys
import unittest

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
from function_diff import diagnose


class FunctionDiffRegression(unittest.TestCase):
    def test_medium_branches_and_moved_bodies_from_objdump(self):
        ledger = WEB.parent / "results/medium-01/replay/sections.jsonl"
        rows = [json.loads(line) for line in ledger.read_text().splitlines()]

        def body(side, start, size):
            data = b"".join(
                bytes.fromhex(row[side]["encoding"]) for row in rows
                if row[side] and start <= int(row["address"], 16) < start + size
            )
            self.assertEqual(len(data), size)
            return data

        cases = (
            (0x12b0, 73, 0x12b0, 81, "body-difference"),
            (0x1300, 33, 0x1310, 21, "body-difference"),
            (0x1360, 61, 0x1350, 61, "moved"),
            (0x1400, 103, 0x13f0, 103, "pc-relative-only"),
        )
        for start, size, rebuilt, length, expected in cases:
            with self.subTest(start=hex(start)):
                result = diagnose(body("original", start, size), start,
                                  body("rebuilt", rebuilt, length), rebuilt)
                self.assertEqual(result["classification"], expected)
                if start == 0x12b0:
                    branch = next(e for e in result["evidence"] if e["kind"] == "branch-condition")
                    self.assertEqual(branch["offset"], "0x1c")
                    self.assertEqual(branch["original"]["block"], "0x12c9")
                    self.assertEqual(branch["original"]["targetInstruction"],
                                     branch["candidate"]["fallthroughInstruction"])
                    self.assertEqual(branch["original"]["fallthroughInstruction"],
                                     branch["candidate"]["targetInstruction"])
                if expected == "pc-relative-only":
                    self.assertEqual(result["differences"], {"pc-displacement": 7})

    def test_moved_bytes_do_not_prove_an_external_reference(self):
        code = bytes.fromhex("48 8d 05 34 12 00 00 c3")
        result = diagnose(code, 0x1000, code, 0x1010)
        self.assertEqual(result["classification"], "reference-unresolved")
        change = result["evidence"][0]
        self.assertNotEqual(change["original"]["target"], change["candidate"]["target"])

    def test_displacement_does_not_hide_a_changed_register(self):
        old = bytes.fromhex("48 8d 05 34 12 00 00 c3")
        new = bytes.fromhex("48 8d 0d 24 12 00 00 c3")
        self.assertEqual(diagnose(old, 0x1000, new, 0x1010)["classification"], "body-difference")

    def test_missing_or_truncated_instructions(self):
        self.assertEqual(diagnose(b"\xc3", 0, None, None)["classification"], "unpaired")
        self.assertEqual(diagnose(b"\xc3", 0, b"\x0f", 0)["classification"], "undecoded")
