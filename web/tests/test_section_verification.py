import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest

from elftools.elf.elffile import ELFFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import elf_verify
import independent_verify


class SectionVerification(unittest.TestCase):
    sample = WEB / "evals/inputs/libstream_io.so"

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.changed = self.root / "changed.so"

    def verify_both(self, original, rebuilt, *, exact):
        for verify in (elf_verify.compare, independent_verify.verify):
            with self.subTest(verifier=verify.__module__):
                ledger = self.root / "ledger.jsonl"
                result = verify(original, rebuilt, ledger)
                self.assertIs(result["exact"], exact)
                self.assertIs(result["boundariesConfirmed"], exact)
                rows = [json.loads(line) for line in ledger.read_text().splitlines()]
                yield result, {int(row["address"], 16): row for row in rows}

    def replace_section_fields(self, updates):
        raw = bytearray(self.sample.read_bytes())
        with self.sample.open("rb") as file:
            elf = ELFFile(file)
            for name, fields in updates.items():
                pos = elf["e_shoff"] + elf.get_section_index(name) * elf["e_shentsize"]
                for offset, value in fields.items():
                    struct.pack_into("<Q", raw, pos + offset, value)
        self.changed.write_bytes(raw)

    def test_medium_reflexivity_and_complete_ledger(self):
        for report, rows in self.verify_both(self.sample, self.sample, exact=True):
            self.assertEqual(report["originalBytes"], 1249)
            self.assertEqual(report["matchedBytes"], 1249)
            self.assertEqual(report["originalInstructions"], 287)
            self.assertEqual(report["undecoded"], 0)
            cursor = 0x1000
            gaps = {}
            for pc, row in rows.items():
                self.assertEqual(pc, cursor)
                size = len(bytes.fromhex(row["original"]))
                cursor += size
                self.assertTrue(row["equal"])
                if row["kind"] == "padding":
                    gaps[pc] = size
            self.assertEqual(cursor, 0x14e1)
            self.assertEqual(gaps, {0x1017: 9, 0x10d8: 8, 0x14d7: 1})
            self.assertEqual(bytes.fromhex(rows[0x14d8]["original"]), bytes.fromhex("48 83 ec 08"))

    def test_legal_padding_must_match_every_byte(self):
        raw = bytearray(self.sample.read_bytes())
        raw[0x14d7] = 0xcc
        self.changed.write_bytes(raw)
        for report, rows in self.verify_both(self.sample, self.changed, exact=False):
            self.assertEqual(report["matchedBytes"], 1248)
            self.assertEqual(report["undecoded"], 0)
            self.assertFalse(rows[0x14d7]["equal"])

    def test_only_complete_linker_padding_can_match_itself(self):
        raw = bytearray(self.sample.read_bytes())
        cases = [
            (b"\xcc" * 9, True),
            (bytes.fromhex("0f 1f 84 00 00 00 00 00 90"), True),
            (bytes.fromhex("c4 08 c3") + bytes(6), False),
            (b"\xc3" + bytes(8), False),
            (b"\xcc" + bytes(8), False),
            (b"\x90" * 8 + b"\x0f", False),
        ]
        for padding, valid in cases:
            with self.subTest(padding=padding.hex()):
                raw[0x1017:0x1020] = padding
                self.changed.write_bytes(raw)
                for report, rows in self.verify_both(self.changed, self.changed, exact=valid):
                    self.assertEqual(rows[0x1017]["kind"], "padding")
                    self.assertEqual(rows[0x1017]["equal"], valid)
                    self.assertEqual(report["matchedBytes"], 1249 if valid else 1240)
                    self.assertEqual(report["undecoded"] > 0, not valid)

    def test_padding_extent_must_match(self):
        # Move two zero bytes from the gap into .init; both sides still decode.
        self.replace_section_fields({".init": {32: 0x19}})
        for report, rows in self.verify_both(self.sample, self.changed, exact=False):
            self.assertTrue(report["executableMappingsEqual"])
            self.assertFalse(report["sectionBoundariesEqual"])
            self.assertEqual(report["undecoded"], 0)
            self.assertEqual(report["matchedBytes"], 1240)
            self.assertFalse(rows[0x1017]["equal"])

    def test_adjacent_executable_sections_must_agree_on_their_boundary(self):
        # Reassign one complete PLT slot to .plt.got without changing a single instruction.
        self.replace_section_fields({".plt": {32: 0xa0}, ".plt.got": {16: 0x10c0, 24: 0x10c0, 32: 0x18}})
        for report, _ in self.verify_both(self.sample, self.changed, exact=False):
            self.assertEqual(report["matchedBytes"], 1249)
            self.assertEqual(report["undecoded"], 0)
            self.assertFalse(report["sectionBoundariesEqual"])

    def test_overlapping_or_mislocated_sections_fail_even_on_self_comparison(self):
        for fields in ({32: 0x3f9}, {24: 0x10e1}):
            with self.subTest(fields=fields):
                self.replace_section_fields({".text": fields})
                for report, _ in self.verify_both(self.changed, self.changed, exact=False):
                    self.assertFalse(report["sectionBoundariesEqual"])
                    self.assertGreater(report["undecoded"], 0)

    def test_non_executable_allocated_section_inside_rx_counts_as_data(self):
        self.replace_section_fields({".plt.got": {8: 2}})
        for report, rows in self.verify_both(self.changed, self.changed, exact=True):
            self.assertEqual(report["matchedBytes"], 1249)
            self.assertEqual(rows[0x10d0]["kind"], "data")
            self.assertEqual(len(bytes.fromhex(rows[0x10d0]["original"])), 8)

    def test_segment_with_no_corresponding_executable_sections_uses_linear_decode(self):
        self.replace_section_fields({name: {8: 0} for name in (".init", ".plt", ".plt.got", ".text", ".fini")})
        for report, rows in self.verify_both(self.changed, self.changed, exact=False):
            self.assertEqual({row["kind"] for row in rows.values()}, {"instruction"})
            self.assertGreater(report["undecoded"], 0)

    def test_unsectioned_edge_cannot_impersonate_an_adjacent_executable_section(self):
        # End the mapping at .plt.got, then remove that section from the candidate.
        self.replace_section_fields({".text": {8: 0}, ".fini": {8: 0}})
        raw = bytearray(self.changed.read_bytes())
        with self.sample.open("rb") as file:
            elf = ELFFile(file)
            idx = next(i for i, seg in enumerate(elf.iter_segments())
                       if seg["p_type"] == "PT_LOAD" and seg["p_flags"] & 1)
            header = elf["e_phoff"] + idx * elf["e_phentsize"]
            got = elf["e_shoff"] + elf.get_section_index(".plt.got") * elf["e_shentsize"]
        struct.pack_into("<QQ", raw, header + 32, 0xd8, 0xd8)
        original = self.root / "with-plt-got.so"
        original.write_bytes(raw)
        struct.pack_into("<Q", raw, got + 8, 0)
        self.changed.write_bytes(raw)
        for report, _ in self.verify_both(original, self.changed, exact=False):
            self.assertTrue(report["executableMappingsEqual"])
            self.assertEqual(report["undecoded"], 0)
            self.assertFalse(report["sectionBoundariesEqual"])

    def test_sectionless_input_uses_the_entire_executable_segment(self):
        for sample, exact in ((WEB / "evals/inputs/libquartz_word.so", True), (self.sample, False)):
            with self.subTest(sample=sample.name):
                raw = bytearray(sample.read_bytes())
                struct.pack_into("<Q", raw, 40, 0)
                struct.pack_into("<HH", raw, 60, 0, 0)
                self.changed.write_bytes(raw)
                for report, rows in self.verify_both(self.changed, self.changed, exact=exact):
                    self.assertEqual({row["kind"] for row in rows.values()}, {"instruction"})
                    self.assertEqual(report["undecoded"] > 0, not exact)
