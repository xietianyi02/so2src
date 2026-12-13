"""A proven separate emission policy and a C++ ABI name must have independent witnesses."""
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
from permuter import nested_linkage
import project_layout
from stage_runtime import read_json, write_json
from synthesis import trial_build
from verifier import consumers


class Boundaries(Loopback, unittest.TestCase):
    def build(self, *, separate=True, debug=True, alias=False, rename=False, extra=False):
        signatures = {}
        bodies = {}
        prefix, typ = ("typedef unsigned Count;\n", "Count") if alias else ("", "unsigned")
        arg = "value" if rename else "n"
        for name, expr in (("twice", "*2u"), ("half", "/2u"), ("offset_value", "+7u"), ("scale", "*9u")):
            signatures[name] = f"{typ} {name}({typ} {arg})"
            local = "int unused;" if extra else ""
            bodies[name] = signatures[name] + " {" + local + f"return {arg}{expr};" + "}"
        self.compile(prefix + "\n".join(bodies.values()), language="c",
                     cflags=["-ffunction-sections"] if separate else [], debug=debug)

        def reply(r):
            if r["action"] == "interface":
                return dict(source=prefix + ";\n".join(signatures.values()) + ";")
            if r["action"] == "definitions":
                return dict(definitions=[dict(symbol=f["name"], source=bodies[f["name"]]) for f in r["functions"]])
            raise ValueError(r["action"])

        self.serve(reply)
        work, events = self.execute(passed=debug)
        return work, [e for e in events if e.get("actionKind") == "probe-emission-boundaries"]

    def test_already_proven_addresses_and_gaps_require_two_debug_witnesses(self):
        work, actions = self.build()
        action, = actions
        self.assertEqual(action["outcome"], "committed")
        self.assertTrue(action["confirmed"])
        self.assertEqual(action["writeSet"], [])
        proof = action["triggerEvidence"]
        self.assertGreater(len(proof["gaps"]), 1)
        self.assertTrue(all(r["cuRange"] == r["lineSequence"] for r in proof["bodies"]))
        initial, selected = work / "attempt-1", work / "attempt-2"
        before, after = [read_json(d / "verify.json") for d in (initial, selected)]
        self.assertLess(before["instructions"], after["instructions"])
        self.assertTrue(all(r["object_exact"] and r["encodingEqual"] for r in before["units"]))
        self.assertEqual([r["candidateAddress"] for r in before["units"]],
                         [r["candidateAddress"] for r in after["units"]])
        self.assertEqual(project_layout.draft(initial), project_layout.draft(selected))
        with self.assertRaisesRegex(ValueError, "emission-boundary"):
            emission_units.confirm(initial, before, proof)
        altered = deepcopy(proof)
        altered["gaps"][0]["originalSha256"] = "stale"
        with self.assertRaisesRegex(ValueError, "padding-mismatch"):
            emission_units.confirm(selected, after, altered)

        info = read_json(work / "index.json")
        rows = {r["key"]: r for r in before["units"]}
        built = read_json(initial / "toolchain.json")
        job = SimpleNamespace(project=info["translationUnits"], original=work / "original.so", prior=initial,
                              config=trial_build.configuration(built), built=built, previous=before, rows=rows,
                              frozen=set(rows))
        self.assertEqual(len(list(emission_units.hypotheses(job))), 1)
        job.built["flagsKnown"] = True
        self.assertEqual(list(emission_units.hypotheses(job)), [])
        job.built["flagsKnown"] = False
        job.config["flags"].append("-fno-function-sections")
        self.assertEqual(list(emission_units.hypotheses(job)), [])
        job.config["flags"].pop()
        rows["half"]["candidateAddress"] = rows["scale"]["address"]
        self.assertEqual(list(emission_units.hypotheses(job)), [])

    def test_invariant_to_type_spelling_names_and_local_declarations(self):
        _, actions = self.build(alias=True, rename=True, extra=True)
        self.assertEqual([e["outcome"] for e in actions], ["committed"])

    def test_continuous_tu_retained(self):
        work, actions = self.build(separate=False)
        self.assertEqual(actions, [])
        self.assertNotIn("-ffunction-sections", (work / "attempt-1/toolchain.json").read_text())

    def test_without_debug_evidence_cannot_force_independent_sections(self):
        work, actions = self.build(debug=False)
        self.assertEqual(actions, [])
        self.assertEqual(read_json(work / "report.json")["status"], "partial")


class Linkage(Loopback, unittest.TestCase):
    def replay(self, *, variant="", debug=True):
        self.compile("""
            struct Owner { struct Token; };
            struct Reader { virtual int read(Owner::Token*); };
            int Reader::read(Owner::Token* data) { return !!data; }
        """, cflags=["-fno-rtti"], debug=debug)
        self.pin(("-O2", "-fPIC", "-fno-rtti"))
        info = elf_verify.inspect(self.path)
        plan = info["translationUnits"]
        tu, = plan
        tu["headerText"] = "struct Owner {};\n"
        alias = "using Value = Opaque;\n" if variant == "alias" else ""
        typ = "Value" if alias else "Opaque"
        arg = "node" if variant == "rename" else "data"
        extra = "int unused;" if variant == "local" else ""
        source = f"""
struct Opaque;
{alias}
struct Reader {{ virtual __attribute__((visibility("hidden"))) int read({typ}*); }};
__attribute__((visibility("hidden"))) int Reader::read({typ}* {arg}) {{ {extra} return !!{arg}; }}
extern "C" __attribute__((alias("_ZN6Reader4readEP6Opaque"), visibility("default")))
int _ZN6Reader4readEPN5Owner5TokenE(Reader*, {typ}*);
"""
        draft = self.root / "saved"
        draft.mkdir()
        project_layout.materialize(draft, project_layout.snapshot(plan, [source]), plan)
        write_json(draft / "units.json", [r.get("key", r["name"]) for r in info["units"]])
        result = refine._run(draft, self.root / "loaded", self.path)
        work = Path(result["directory"])
        events = [json.loads(line) for line in (work / "schedule.jsonl").read_text().splitlines()]
        actions = [e for e in events if e.get("actionKind") == "repair-linkage"]
        if debug == "lines":
            self.assertEqual(result["state"], "partial")
            self.assertEqual(actions, [])
            return
        self.assertEqual(result["state"], "passed", result["reason"])
        self.assertTrue(read_json(work / "clean/independent.json")["exact"])
        prior = work / "attempt-1"
        self.assertFalse(read_json(prior / "verify.json")["dataChecks"]["relocationsEqual"])
        self.assertTrue(read_json(work / "attempt-2/verify.json")["dataChecks"]["compatible"])
        action, = actions
        self.assertEqual(action["outcome"], "committed")
        self.assertTrue(action["triggerEvidence"]["slots"])
        self.assertTrue(action["probe"]["ok"])
        self.assertEqual({r["file"] for r in action["writeSet"]}, {tu["source"], tu["header"]})
        return work

    def test_nested_declaration_and_dynamic_slot(self):
        work = self.replay()
        prior = work / "attempt-1"
        info, built = read_json(work / "index.json"), read_json(prior / "toolchain.json")
        project, raw = info["translationUnits"], project_layout.draft(prior)
        facts = consumers.scan(prior, raw, built, info["units"], project)
        job = SimpleNamespace(graph=read_json(work / "dependency-graph.json"), facts=facts, project=project,
                              original=work / "original.so", prior=prior, built=built, raw=raw,
                              previous=read_json(prior / "verify.json"))
        old, new = layout_align.evidence(job.original), layout_align.evidence(prior / "candidate.so")
        self.assertEqual(len(list(nested_linkage.proposals(job, old, new))), 1)
        owner = next(v for v in facts["records"].values() if v["qualified"] == "Owner")
        owner["file"] = "external/readonly.hpp"
        self.assertEqual(list(nested_linkage.proposals(job, old, new)), [])

    def test_type_alias(self):
        self.replay(variant="alias")

    def test_rename(self):
        self.replay(variant="rename")

    def test_unrelated_local(self):
        self.replay(variant="local")

    def test_without_dwarf_pedigree_cannot_recover_nested_type(self):
        self.replay(debug="lines")
