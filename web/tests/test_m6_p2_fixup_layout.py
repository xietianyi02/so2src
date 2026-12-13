"""Compare real ET_REL groups while the body queue is still nonempty."""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

from graph_fixture import Loopback
import elf_verify
from evals import refine
from forensics import emission_units
import layout_align
import project_layout
from stage_runtime import read_json, write_json
from synthesis import joint_repair


class Placement(Loopback, unittest.TestCase):
    def replay(self, variation="", *, separate=True, pin=False):
        typ = "Index" if variation == "alias" else "unsigned"
        var = "idx" if variation == "rename" else "x"
        header = "typedef unsigned Number; using Index=Number;\n" if variation == "alias" else ""
        spare = "int unrelated;" if variation == "local" else ""
        values = [("increase", "+5u"), ("multiply", "*13u"), ("mask", "^41u"), ("unfinished", "*91u")]
        def body(name, expression):
            return f'extern "C" {typ} {name}({typ} {var}) {{ {spare} return {var}{expression}; }}\n'
        truth = header + "".join(body(*v) for v in values)
        self.compile(truth, cflags=["-ffunction-sections"] if separate else [])
        if pin:
            self.pin()
        info = elf_verify.inspect(self.path)
        tu, = plan = info["translationUnits"]
        tu.update(headerText="#pragma once\n" + header)
        text = "".join(body(*v) for v in [values[2], values[0], values[1], ("unfinished", "*93u")])
        draft = self.root / "draft"
        draft.mkdir()
        project_layout.materialize(draft, project_layout.snapshot(plan, [text]), plan)
        write_json(draft / "units.json", [u.get("key", u["name"]) for u in info["units"]])
        result = refine._run(draft, self.root / "output", self.path)
        work = Path(result["directory"])
        self.assertEqual(result["state"], "partial", result["reason"])
        events = [json.loads(l) for l in (work / "schedule.jsonl").read_text().splitlines()]
        return work, [e for e in events if e.get("actionKind") == "plan-placement"], events

    def check(self, variation=""):
        work, proposals, events = self.replay(variation)
        proposal, = proposals
        proof, = proposal["triggerEvidence"]["witnesses"].values()
        self.assertTrue(proof["orderInversion"])
        self.assertGreater(len(proof["independent"]), 1)
        trial, = [e for e in events if e["event"] == "joint-comparison"]
        self.assertEqual([r["axis"] for r in trial["arms"]], ["continuous", "independent"])
        control, split = trial["arms"]
        self.assertEqual(control["base"], split["base"])
        self.assertEqual(control["snapshotSha256"], split["snapshotSha256"])
        self.assertEqual(control["objects"], 3)
        self.assertEqual(split["objects"], 3)
        self.assertGreater(split["instructions"], control["instructions"])
        self.assertEqual(trial["selected"], split["actionKey"])
        self.assertEqual(len(control["orders"]["emission"]["unit_00.o"]["sections"]), 1)
        self.assertEqual(len(split["orders"]["emission"]["unit_00.o"]["sections"]), 4)
        self.assertIn("-ffunction-sections", read_json(work / "attempt-2/repair-build.json")["flags"])
        self.assertEqual(read_json(work / "attempt-2/verify.json")["candidateSha"], split["candidateSha256"])
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 3)
        return work, proof

    def test_real_partial_queue_only_measured_separation_restores_order(self):
        work, proof = self.check()
        early = work / "attempt-1"
        with self.assertRaisesRegex(ValueError, "unconfirmed-independent"):
            emission_units.confirm_placement(early, {"unit_00.o": proof})
        emission_units.confirm_placement(work / "attempt-2", {"unit_00.o": proof})

    def test_alias(self):
        self.check("alias")

    def test_rename(self):
        self.check("rename")

    def test_unrelated_declaration(self):
        self.check("local")

    def test_continuous_line_run_prohibits_blind_split(self):
        work, proposals, _ = self.replay(separate=False)
        self.assertEqual(proposals, [])
        self.assertNotIn("-ffunction-sections", (work / "attempt-1/toolchain.json").read_text())

    def test_pinned_compiler_recipe_is_respected(self):
        work, proposals, _ = self.replay(pin=True)
        self.assertEqual(proposals, [])
        self.assertTrue(read_json(work / "attempt-1/toolchain.json")["flagsKnown"])

    def test_only_witnessed_tus_get_new_flags(self):
        old = dict(flags=["-O2"], ldflags=[], layout={})
        trial = dict(old, flags=[*old["flags"], "-ffunction-sections", "-fdata-sections"])
        tus = [dict(object="one.o"), dict(object="two.o"), dict(object="three.o", flags=["-fno-function-sections"])]
        original = deepcopy(trial)
        control, proposal = layout_align.placement_options(old, trial, tus, {"one.o": {}, "three.o": {}})
        self.assertTrue(layout_align.preserves_contiguous(old, control[1], tus))
        self.assertEqual(proposal[1]["layout"]["unitFlags"], {"one.o": ["-ffunction-sections"]})
        self.assertEqual(trial, original)
        self.assertEqual(list(layout_align.placement_options(old, trial, tus, {})), [control])

    def test_early_binding_requires_distinct_unresolved_consumers_of_the_same_import(self):
        rel = dict(symbol="runtime", equal=False)
        queue = [["left", "right"], ["third"]]
        job = SimpleNamespace(config=dict(layout={}), placement_proofs={"unit.o": {}},
                              previous=dict(abiEqual=False, bindingDifferences={"runtime": {}}),
                              rows={k: dict(object=dict(relocations=[])) for k in ("left", "right", "third")})
        job.rows["left"]["object"]["relocations"] = [rel, rel]
        job.rows["right"]["object"]["relocations"] = [dict(rel, equal=True), dict(rel, symbol="unrelated")]
        self.assertFalse(joint_repair.shared_bindings(job, queue))
        job.rows["third"]["object"]["relocations"] = [rel]
        self.assertEqual(joint_repair.shared_bindings(job, queue), {"runtime": ["left", "third"]})
        self.assertFalse(joint_repair.shared_bindings(job, queue[:1]))
        job.previous["abiEqual"] = True
        self.assertFalse(joint_repair.shared_bindings(job, queue))
        job.previous["abiEqual"] = False
        job.placement_proofs = {}
        self.assertFalse(joint_repair.shared_bindings(job, queue))

    def test_resolved_direct_call_is_positive_evidence_only_on_a_bad_body(self):
        from elftools.elf.elffile import ELFFile
        from obj_verify import Image
        self.compile("""
static __attribute__((noinline)) int worker(int v) { return v + 11; }
extern "C" int consume(int v) { return worker(v) ^ 7; }
""", debug=False)
        with (self.root / "unit.o").open("rb") as f:
            obj = ELFFile(f)
            image = Image(obj)
            (index, spans), = emission_units._groups(obj).items()
            rows = [dict(key=k, name=k, candidateAddress=hex(start), address=hex(start), originalBytes=size,
                         object_exact=k != "consume") for (start, size), names in spans.items() for k in names]
            witness = emission_units._placement_witness(image, index, spans, rows, [], [])
            site, = witness["resolvedLocalCalls"]
            self.assertEqual(site["caller"], "consume")
            self.assertNotIn(site["field"], image.relocations[index])
            for r in rows:
                r["object_exact"] = True
            self.assertIsNone(emission_units._placement_witness(image, index, spans, rows, [], []))

    def test_control_cannot_override_explicit_flags_or_a_foreign_tu(self):
        cfg = dict(flags=["-O2", "-fno-function-sections"], layout={})
        tu = dict(source="src/one.cpp", object="unit_00.o", addresses=[])
        self.compile('extern "C" int adjust(int n) {return n + 19;}')
        job = SimpleNamespace(original=self.path, built=dict(kind="host"), project=[tu], config=cfg, rows={})
        self.assertFalse(emission_units.placement_evidence(job))
        options = dict(layout_align.placement_options(
            cfg, dict(cfg, flags=[*cfg["flags"], "-ffunction-sections"]), [tu], {tu["object"]: {}}))
        self.assertEqual(options, {"continuous": cfg})
