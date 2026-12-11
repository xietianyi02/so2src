"""Regression tests for physical coordinates and stateless decoding across pages."""

from base64 import b64decode
from pathlib import Path
import json
import struct
import unittest
from io import BytesIO

from native_fields import Inspector


class Buffer(BytesIO):
    def __init__(self, blob):
        super().__init__(blob)
        self.blob = blob

    def __len__(self):
        return len(self.blob)

    def __getitem__(self, key):
        return self.blob[key]

    def find(self, *args):
        return self.blob.find(*args)


def fixture(sections, width=64, order="<"):
    wide = width == 64
    header_size, sh_size = (64, 64) if wide else (52, 40)
    word = "Q" if wide else "I"
    names = b"\0.shstrtab\0" + b"".join(s[0].encode() + b"\0" for s in sections)
    sections = [("", 0, b"", 0), (".shstrtab", 3, names, 0), *sections]
    ident = bytes([127, 69, 76, 70, 2 if wide else 1, 1 if order == "<" else 2, 1]) + bytes(9)
    header = ident + struct.pack(
        order + "HHI" + word * 3 + "IHHHHHH",
        3,
        62 if wide else 3,
        1,
        0,
        0,
        header_size,
        0,
        header_size,
        0,
        0,
        sh_size,
        len(sections),
        1,
    )
    contents = bytearray()
    heads = bytearray()
    for name, t, data, stride in sections:
        offset = header_size + len(sections) * sh_size + len(contents)
        heads.extend(
            struct.pack(
                order + "II" + word * 4 + "II" + word * 2,
                names.index(name.encode() + b"\0"),
                t,
                0,
                0,
                offset,
                len(data),
                0,
                0,
                1,
                stride,
            )
        )
        if t != 8:
            contents.extend(data)
    return header + heads + contents


def demo():
    source = (Path(__file__).resolve().parents[1] / "dist/demo.js").read_text()
    return b64decode(
        json.loads(source.split("globalThis.ELF_DEMO = ", 1)[1].strip().rstrip(";"))["base64"]
    )


class Pages(unittest.TestCase):
    def test_demo_fields_and_fresh_cursor(self):
        blob = demo()
        for table in (
            "header",
            "programs",
            "sections",
            ".dynsym",
            ".rela.dyn",
            ".text",
            ".gnu.version_d",
        ):
            first = Inspector(Buffer(blob)).page(table, limit=1)
            full = Inspector(Buffer(blob)).page(table, limit=2)
            rows = first["rows"]
            if first["next"] is not None:
                rows += Inspector(Buffer(blob)).page(table, first["next"], 1)["rows"]
            self.assertEqual(rows, full["rows"])
            for row in rows:
                for f in row["fields"]:
                    at = f["offset"]
                    self.assertEqual(f["raw"], blob[at : at + min(f["size"], 64)].hex(" "))

    def test_elf32_big_endian_relocation_halves(self):
        blob = fixture([(".rel.test", 9, bytes.fromhex("000000a0 12345602"), 8)], 32, ">")
        doc = Inspector(Buffer(blob))
        self.assertEqual(doc.manifest()["bits"], 32)
        fields = {f["name"]: f for f in doc.page(".rel.test")["rows"][0]["fields"]}
        self.assertEqual(fields["R_SYM"]["value"], str(0x123456))
        self.assertEqual(fields["R_SYM"]["raw"], "12 34 56")
        self.assertEqual(fields["R_TYPE"]["raw"], "02")

    def test_relr_bitmap_after_seek_and_nobits(self):
        blob = fixture(
            [(".relr.dyn", 19, struct.pack("<QQQ", 0x1000, 3, 11), 8), (".bss", 8, bytes(4000), 0)]
        )
        doc = Inspector(Buffer(blob))
        self.assertEqual(
            doc.page(".relr.dyn", 16, 1)["rows"][0]["fields"][-1]["value"], "0x1200, 0x1210"
        )
        self.assertEqual(doc.page(".bss")["rows"], [])
        self.assertEqual(
            next(t for t in doc.manifest()["tables"] if t["name"] == ".bss")["sectionSize"], 4000
        )

    def test_dwarf5_lists_and_truncated_operand(self):
        data = struct.pack("<HBBI", 5, 8, 0, 1) + struct.pack("<I", 4) + bytes([4, 2, 9, 0])
        blob = fixture([(".debug_rnglists", 1, struct.pack("<I", len(data)) + data, 0)])
        doc = Inspector(Buffer(blob))
        rows = doc.page(".debug_rnglists", 16)["rows"]
        self.assertEqual(rows[0]["title"], "DW_RLE_offset_pair")
        self.assertEqual([f["raw"] for f in rows[0]["fields"]], ["04", "02", "09"])
        self.assertEqual(rows[1]["title"], "DW_RLE_end_of_list")
        malformed = bytearray(blob)
        malformed[-1] = 7
        with self.assertRaises(ValueError):
            Inspector(Buffer(malformed)).page(".debug_rnglists", 19)

    def test_packed_versions_with_auxiliaries_after_all_headers(self):
        one = struct.pack("<HHIII", 1, 1, 0, 32, 16)
        two = struct.pack("<HHIII", 1, 1, 0, 32, 0)
        aux = struct.pack("<IHHII", 0, 0, 2, 0, 0)
        doc = Inspector(Buffer(fixture([(".gnu.version_r", 0x6FFFFFFE, one + two + aux * 2, 0)])))
        rows = doc.page(".gnu.version_r")["rows"]
        self.assertEqual(
            [r["fields"][0]["name"] for r in rows], ["vn_version"] * 2 + ["vna_hash"] * 2
        )

    def test_unaligned_and_invalid_requests(self):
        doc = Inspector(Buffer(demo()))
        for table, offset, limit in (
            (".dynsym", 1, 2),
            ("file", -1, 1),
            ("file", 0, 0),
            ("file", 0, 257),
        ):
            with self.assertRaises(ValueError):
                doc.page(table, offset, limit)

    def test_sparse_header_and_truncation(self):
        blob = bytearray(demo())
        blob[40:48] = bytes(8)
        blob[60:64] = bytes(4)
        doc = Inspector(Buffer(blob))
        self.assertTrue(any(t["name"].startswith("PT_DYNAMIC") for t in doc.manifest()["tables"]))
        with self.assertRaises(Exception):
            Inspector(Buffer(demo()[:120]))


if __name__ == "__main__":
    unittest.main()
