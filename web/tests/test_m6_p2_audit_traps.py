"""Rebuild two independent TUs with equal-length local startup barriers."""
from copy import deepcopy
import shutil
import struct
import unittest
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

import test_boundaries as fixture
import elf_verify
import project_layout
from stage_runtime import write_json
import toolchains
from verifier import load_barriers


class LocalBarriers(unittest.TestCase):
    setUp = fixture.Delivery.setUp
    publish = fixture.Delivery.publish
    external_proof = fixture.Delivery.external_proof

    def build(self, *, same=True, priorities=(101, 102)):
        self.state["language"] = "c++"
        plan = [dict(source=f"src/{c}.cpp", header=f"include/{c}.h", headerText="#pragma once\n",
                     language="c++", flags=[], object=f"unit_{i:02d}.o", addresses=[])
                for i, c in enumerate("ab")]

        def body(i, c, value):
            name = "setup" if same else "setup" + c
            return f"""
extern "C" int choose(int);
__attribute__((constructor({priorities[i]}))) static void {name}() {{ choose({value+i}); }}
int global_{c}=choose({value+i+3});
extern "C" int stable_{c}(int v) {{return v+{6+i};}}
"""

        for folder, value in ((self.work / "truth", 7), (self.source, 9)):
            folder.mkdir(parents=True)
            project_layout.materialize(folder, project_layout.snapshot(
                plan, [body(i, c, value) for i, c in enumerate("ab")]), plan)
            logs = self.runner.build_files(folder, "", "-O2", "c++",
                                           profile=dict(toolchains.HOST, allowUndefined=True), project=plan)
            self.assertEqual(logs[-1]["code"], 0, logs[-1])
            if folder != self.source:
                shutil.copyfile(folder / "candidate.so", self.original)
                self.info = elf_verify.inspect(self.original)
                # The fixture links the two objects in input order. Each has
                # one constructor, one stable export and one dynamic initializer.
                setups = sorted(u["address"] for u in self.info["units"] if "setup" in u["name"])
                self.assertEqual(len(setups), 2)
                for u in self.info["units"]:
                    owner = (setups.index(u["address"]) if "setup" in u["name"]
                             else int(u["name"] == "stable_b" or u["name"].endswith("_b.cpp")))
                    plan[owner]["addresses"].append(u["address"])
                self.info["translationUnits"] = plan
        self.report = elf_verify.compare_with_functions(self.original, self.source / "candidate.so",
                            self.info["units"], object_path=self.source / "candidate.o")
        self.env = self.runner.package_inputs(self.state, self.source)
        write_json(self.source / "verify.json", self.report)
        write_json(self.work / "index.json", self.info)

    def check(self, **kwargs):
        self.build(**kwargs)
        ledger = self.publish()
        self.assertEqual((ledger["candidateObjects"], ledger["exact"]), (2, 2), ledger.get("error"))
        first, second = ledger["isolationRounds"]
        self.assertEqual(first["selected"], second["proved"])
        proofs = second["reusedBarriers"]
        self.assertEqual(set(proofs), {"unit_00.o", "unit_01.o"})
        self.assertEqual(len({p["key"] for p in proofs.values()}), 2)
        entries = [p["linkedEntry"] for p in proofs.values()]
        self.assertEqual({e["owner"] for e in entries}, {"a.cpp", "b.cpp"})
        for field in ("slot", "address"):
            self.assertEqual(len({e[field] for e in entries}), 2)
        self.external_proof(2)
        return entries

    def test_local_names_distinct(self):
        self.check(same=False)

    def test_same_local_name_reversed_priorities(self):
        entries = self.check(priorities=(102, 101))
        self.assertEqual([e["owner"] for e in sorted(entries, key=lambda e: e["slot"])], ["b.cpp", "a.cpp"])

    def test_same_local_name_equal_priorities_with_unique_file_owners(self):
        self.check(priorities=(101, 101))

    def test_actual_dynamic_slots_must_be_unique_ordered_and_owned(self):
        confirm = load_barriers.confirm

        def corruptions(folder, proofs):
            path = folder / "candidate.so"
            raw = path.read_bytes()
            with path.open("rb") as f:
                elf = ELFFile(f)
                symbols = elf.get_section_by_name(".symtab")
                files = [(symbols["sh_offset"] + i * symbols["sh_entsize"], s["st_name"])
                         for i, s in enumerate(symbols.iter_symbols()) if s["st_info"]["type"] == "STT_FILE"]
                rela = elf.get_section_by_name(".rela.dyn")
                sites = sorted((r["r_offset"], rela["sh_offset"] + i * rela["sh_entsize"] + 16, r["r_addend"])
                               for i, r in enumerate(rela.iter_relocations()))
                (_, left, a), (_, right, b) = sites
                code, = elf.address_offsets(a, 1)
            for kind in ("file", "missing", "repeated", "swapped", "code"):
                with self.subTest(kind=kind):
                    changed = bytearray(raw)
                    if kind == "file":
                        struct.pack_into("<I", changed, files[1][0], files[0][1])
                    elif kind == "code":
                        changed[code] ^= 1
                    else:
                        struct.pack_into("<q", changed, right, 0 if kind == "missing" else a)
                        if kind == "swapped":
                            struct.pack_into("<q", changed, left, b)
                    path.write_bytes(changed)
                    trial = deepcopy(proofs)
                    with self.assertRaises(ValueError):
                        confirm(folder, trial)
                    self.assertEqual(trial, proofs)
            path.write_bytes(raw)
            confirm(folder, proofs)

        with patch.object(load_barriers, "confirm", side_effect=corruptions) as probe:
            self.check()
        probe.assert_called_once()
