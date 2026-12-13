"""Shared-ABI transactions. Every accepted fixture is independently rebuilt and verified."""
from copy import deepcopy
import unittest

from graph_fixture import InterfaceFixture
import dependency_graph
import project_layout
import run_metrics
from stage_runtime import read_json
from synthesis import interface_policy as policy


class Cooperation(InterfaceFixture, unittest.TestCase):
    def test_unfreeze_then_requeue(self):
        work, events = self.interface_job()
        event, = [e for e in events if e["event"] == "interfaceUnfrozen"]
        self.assertEqual(event["functions"], ["first"])
        self.assertEqual(event["deltaFunctions"], 1)
        self.assertGreater(event["deltaBytes"], 0)
        self.assertEqual([r["action"] for r in self.sent][-3:],
                         ["repair-interface", "co-repair", "repair-functions"])
        self.assertEqual(self.sent[-1]["functions"][0]["name"], "first")
        actions = [e for e in events if e.get("actionKind") == "repair-interface"]
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["verdict"]["lost"], ["first"])
        self.assertTrue(actions[0]["probes"][0]["ok"])
        self.assertEqual(actions[0]["coRepairRounds"], 1)
        self.assertIn("first", actions[0]["triggerEvidence"]["closure"])
        self.assertTrue(any(e["event"] == "repair-ready" and ["first"] in e["clusters"] for e in events))
        for turn, field in ((1, "beforeSha256"), (2, "afterSha256")):
            prior = work / f"attempt-{turn}"
            self.assertEqual(project_layout.fingerprint(project_layout.draft(prior)), event[field])
            self.assertEqual("first" in read_json(prior / "source-map.json")["frozen"], turn == 1)
        self.assertTrue(any(o["kind"] == "interface-commit" and o["ready"] == ["first"]
                            for o in dependency_graph.read(work)["observations"]))
        stats = run_metrics.read(work)
        self.assertEqual(stats["interfaceUnfrozen"], 1)
        self.assertEqual(stats["interfaceUnfrozenEvents"][0]["functions"], ["first"])
        self.assertEqual(stats["frozenRegressionTrials"], 0)
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 3)

    def test_discard_unproved_change_on_same_locked_interface_before_requeue(self):
        work, events = self.interface_job(adapt="ineffective")
        action, = [e for e in events if e.get("actionKind") == "repair-interface"]
        self.assertEqual(sum(s["action"] == "co-repair" for s in self.sent), 1)
        self.assertEqual(action["discardedAdaptations"], ["first"])
        self.assertEqual(action["adapted"], [])
        self.assertEqual(action["verdict"]["reason"], "strict-dual-gain")
        self.assertEqual(action["verdict"]["lost"], ["first"])
        self.assertNotEqual(action["adaptationCandidateSha256"], action["candidateSha256"])
        self.assertEqual(action["initialCandidateSha256"], action["candidateSha256"])
        selected = project_layout.draft(work / "attempt-2")
        self.assertNotIn(b"head + 59", b"".join(selected.values()))
        self.assertEqual(run_metrics.read(work)["interfaceUnfrozen"], 1)
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 3)

    def test_one_pass_restores_all(self):
        work, events = self.interface_job(adapt=True)
        self.assertEqual(sum(s["action"] == "co-repair" for s in self.sent), 1)
        action, = [e for e in events if e.get("actionKind") == "repair-interface"]
        self.assertEqual(action["initialLosses"], ["first"])
        self.assertEqual(action["verdict"]["reason"], "restored-and-improved")
        self.assertEqual(action["adapted"], ["first"])
        self.assertFalse((work / "attempt-3").exists())
        self.assertEqual(run_metrics.read(work)["interfaceUnfrozen"], 0)

    def test_failed_target_layout_probe_rolls_back_without_co_repair(self):
        work, events = self.interface_job(invalid=True)
        action, = [e for e in events if e.get("actionKind") == "repair-interface"]
        self.assertEqual(action["outcome"], "rejected")
        self.assertEqual(action["rejectionReason"], "target-abi-probe")
        self.assertFalse(action["probes"][0]["ok"])
        self.assertFalse(any(r["action"] == "co-repair" for r in self.sent))
        self.assertFalse((work / "attempt-2").exists())
        self.assertEqual(read_json(work / "report.json")["selectedAttempt"], 1)

    def rejected(self, reason):
        work, events = self.interface_job(reject=reason)
        actions = [e for e in events if e.get("actionKind") == "repair-interface"]
        self.assertEqual(len(actions), 1, [r["action"] for r in self.sent])
        action, = actions
        self.assertEqual(action["outcome"], "rejected")
        self.assertFalse((work / "attempt-2").exists())
        self.assertFalse(any(e["event"] == "interfaceUnfrozen" for e in events))
        self.assertEqual(read_json(work / "report.json")["selectedAttempt"], 1)
        self.assertEqual(run_metrics.read(work)["frozenRegressionTrials"], 1)
        return action

    def test_bytes_only_cannot_unfreeze(self):
        action = self.rejected("bytes-only")
        self.assertEqual(action["rejectionReason"], "strict-dual-gain-required")
        self.assertGreater(action["verdict"]["deltaBytes"], 0)
        self.assertEqual(action["verdict"]["deltaFunctions"], 0)

    def test_functions_only_cannot_unfreeze(self):
        action = self.rejected("functions-only")
        self.assertEqual(action["rejectionReason"], "strict-dual-gain-required")
        self.assertLessEqual(action["verdict"]["deltaBytes"], 0)
        self.assertGreater(action["verdict"]["deltaFunctions"], 0)

    def test_outside_closure_fails_before_adaptation(self):
        action = self.rejected("outside")
        self.assertEqual(action["rejectionReason"], "outside-consumer-closure")
        self.assertIn("unrelated", action["buildError"]["brokenFrozen"])
        self.assertNotIn("unrelated", action["triggerEvidence"]["closure"])
        self.assertFalse(any(r["action"] == "co-repair" for r in self.sent))

    def test_a_new_rodata_difference_overrides_dual_gain(self):
        action = self.rejected("storage")
        self.assertEqual(action["rejectionReason"], "loaded-data")
        self.assertGreater(action["verdict"]["deltaFunctions"], 0)
        self.assertGreater(action["verdict"]["deltaBytes"], 0)

    def test_rejects_missing_proofs_contract_reference_addend_and_boundary_changes(self):
        work, events = self.interface_job()
        item, = [e for e in events if e.get("actionKind") == "repair-interface"]
        group = item["triggerEvidence"]
        units = read_json(work / "index.json")["units"]
        baseline = read_json(work / "attempt-1/verify.json")
        final = dict(read_json(work / "attempt-2/verify.json"), trial=item["initialTrial"])
        def check(report):
            return policy.decide(units, baseline, report, closure=set(group["closure"]), targets=group["targets"],
                                 attempted={"first"}, probe_ok=True)
        self.assertTrue(check(final)["accepted"])
        for field in ("abiEqual", "dataChecks", "trial", "units"):
            bad = deepcopy(final)
            del bad[field]
            self.assertFalse(check(bad)["accepted"])
        for field in ("abiEqual", "abiDifferences", "originalBytes", "address", "key", "matchedBytes",
                      "objectBytes", "matchedInstructions", "relocationsEqual", "safetyChecked"):
            with self.subTest(field=field):
                bad = deepcopy(final)
                row = next(r for r in bad["units"] if r["key"] == "second")
                part = next(p for p in (row, row["object"], bad["dataChecks"], bad["trial"], bad) if field in p)
                part[field] = {"abiDifferences": {"imports": "changed"}, "address": "0x0",
                               "key": "third"}.get(field, False if type(part[field]) is bool else 0)
                self.assertFalse(check(bad)["accepted"])
        before = policy.rows(units, baseline)
        alias = dict(before["first"], key="another")
        self.assertEqual(policy.coverage(dict(before, another=alias))["instructionBytes"],
                         policy.coverage(before)["instructionBytes"])
        for field in ("candidate", "symbol", "addend", "type"):
            with self.subTest(field=field):
                bad = deepcopy(final)
                rel = dict(symbol="external", equal=True, original=["plt", "external"], candidate=["plt", "external"],
                           addend=-4, type=4, offset="0x2")
                for table in (baseline, bad):
                    next(r for r in table["units"] if r["key"] == "first")["object"]["relocations"] = [rel.copy()]
                new = next(r for r in bad["units"] if r["key"] == "first")["object"]
                new["relocations"][0][field] = 7
                self.assertFalse(check(bad)["accepted"])

    def test_typedef_does_not_change_repair(self):
        self.interface_job(adapt=True, variation="alias")

    def test_renaming_does_not_change_repair(self):
        self.interface_job(adapt=True, variation="rename")

    def test_irrelevant_declaration_does_not_change_repair(self):
        self.interface_job(adapt=True, variation="declaration")


class RealObjectIntegrity(InterfaceFixture, unittest.TestCase):
    def test_object_and_link_tampering_never_retain_the_original_proof(self):
        import struct
        from elftools.elf.elffile import ELFFile
        from elftools.elf.relocation import RelocationSection
        import elf_verify
        import obj_verify
        from synthesis import linked_checks

        self.compile("extern int ext(int); extern int other(int);"
                     "int use(int x) { return ext(x + 5) + 3; } int another(int x){return other(x);}",
                     language="c", debug="lines")
        path = self.root / "unit.o"
        units = elf_verify.inspect(self.path)["units"]
        raw = path.read_bytes()
        def check():
            return obj_verify.probe(self.path, path, units, {"use"})["use"]
        self.assertTrue(check()["object_exact"])
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            tab = elf.get_section_by_name(".symtab")
            symbols = {v.name: (i, v) for i, v in enumerate(tab.iter_symbols())}
            idx, fn = symbols["use"]
            section = elf.get_section(fn["st_shndx"])
            code = section["sh_offset"] + fn["st_value"]
            length = tab["sh_offset"] + idx * tab["sh_entsize"] + 16
            sites = [(s["sh_offset"] + n * s["sh_entsize"], r) for s in elf.iter_sections()
                     if isinstance(s, RelocationSection) and s["sh_info"] == fn["st_shndx"]
                     for n, r in enumerate(s.iter_relocations()) if r["r_info_sym"] == symbols["ext"][0]]
            (pos, rel), = sites
            fields = {"encoding": (code, "B", raw[code] ^ 1), "size": (length, "Q", fn["st_size"] - 1),
                      "addend": (pos + 16, "q", rel["r_addend"] + 1),
                      "target": (pos + 8, "Q", symbols["other"][0] << 32 | rel["r_info_type"])}
        for kind, (offset, fmt, value) in fields.items():
            with self.subTest(kind=kind):
                changed = bytearray(raw)
                struct.pack_into("<" + fmt, changed, offset, value)
                path.write_bytes(changed)
                observed = check()
                self.assertFalse(observed["object_exact"])
                if kind in ("addend", "target"):
                    self.assertTrue(any(not r["equal"] for r in observed["relocations"]))
        path.write_bytes(raw)
        linked = self.root / "relocated.so"
        with self.path.open("rb") as stream:
            elf = ELFFile(stream)
            unit = next(v for v in units if v["name"] == "use")
            start = next(elf.address_offsets(unit["address"], unit["size"]))
        for offset in (0, rel["r_offset"] - fn["st_value"]):
            changed = bytearray(self.path.read_bytes())
            changed[start + offset] ^= 1
            linked.write_bytes(changed)
            actual = elf_verify.compare_with_functions(self.path, linked, units, object_path=path)
            self.assertTrue(next(r for r in actual["units"] if r["key"] == "use")["object_exact"])
            self.assertIn("use", linked_checks.failures(self.path, linked, units, actual))
