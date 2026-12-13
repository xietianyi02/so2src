"""Compiler-generated C++ entries must reappear in the recovered TU, never in a source fragment."""

import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import graph_fixture
from evals import s3_codex
from stage_runtime import read_json
from synthesis import compiler_helpers


class ImplicitEntries(graph_fixture.Loopback, unittest.TestCase):
    def exercise(self, *, alias="", typ="int", name="i", extra="", omit=False):
        head = f'{alias}extern "C" int maybe(int); extern "C" int run(int) noexcept;'
        sig = f'extern "C" {typ} run({typ} {name}) noexcept'
        body = sig + f" {{ {extra} return maybe({name}); }}"
        self.compile(head + body, debug="lines")
        self.pin()

        def reply(req):
            if req["phase"] == "interface":
                return {"source": head}
            if req["phase"] == "definitions":
                text = sig + " {return 0;}" if omit else body
                return {"definitions": [{"symbol": "run", "source": text}]}
            return {"source": body, "hypothesis": "use the original expression", "alternatives": []}

        self.serve(reply)
        work, events = self.execute(passed=False)
        probes = [e for e in events if e["event"] == "compiler-helper-probe"]
        self.assertTrue(probes, [e["event"] for e in events])
        (probe,) = probes
        (helper,) = probe["functions"]
        self.assertGreater(probe["relocations"][helper], 0)
        for request in self.sent:
            self.assertNotIn(helper, [r["name"] for r in request.get("functions", ())])
            if request["phase"] in ("interface", "definitions"):
                self.assertIn(helper, request["compilerGeneratedCalls"])
        checked = [e for e in events if e["event"] == "object-check" and helper in e["proven"]]
        (done,) = [e for e in events if e["event"] == "generation-complete"]
        units = read_json(work / "index.json")["units"]
        baseline = {"functions": [{"id": f"F{i}"} for i in range(len(units))]}
        diagnosis = s3_codex.helper_diagnostics(events, units, baseline)
        (entry,) = diagnosis.values()
        self.assertIs(entry["confirmedInProject"], not omit)
        self.assertNotIn(helper, str(diagnosis))
        if omit:
            self.assertFalse(checked)
            self.assertIn(helper, done["missing"])
            self.assertFalse(any(e.get("name") == "firstFullTU" for e in events))
            fake = dict(done, functions=[*done["functions"], helper])
            with self.assertRaisesRegex(ValueError, "without a real object"):
                s3_codex.helper_diagnostics([probe, fake], units, baseline)
        else:
            (verified,) = checked
            self.assertEqual(verified["action"], "compiler-helper-recheck")
            self.assertIn("run", verified["proven"])
            self.assertNotIn(probe["probeObjectSha256"], verified["objects"].values())
            self.assertFalse(done["missing"])
            fake = dict(verified, objects={"unit": probe["probeObjectSha256"]})
            with self.assertRaisesRegex(ValueError, "unsubstantiated"):
                s3_codex.helper_diagnostics([probe, fake], units, baseline)
        return work, helper

    def test_target_generated_eh_is_not_an_authored_function(self):
        work, helper = self.exercise()
        facts = read_json(work / "dependency-graph.json")
        (tu,) = read_json(work / "index.json")["translationUnits"]
        for attr, fault in (("local", False), ("aliases", ["ambiguous"]), ("signature", {"role": "function"})):
            wrong = deepcopy(facts)
            wrong["entities"]["func:" + helper][attr] = fault
            self.assertFalse(compiler_helpers.candidates(wrong, {tu["source"]: tu}))
        for attr, fault in (("confidence", "unresolved"), ("hard", True), ("kind", "function-address")):
            wrong = deepcopy(facts)
            for edge in wrong["edges"]:
                if edge["from"] == "func:" + helper and edge["kind"] == "call":
                    edge[attr] = fault
            self.assertFalse(compiler_helpers.candidates(wrong, {tu["source"]: tu}))
        wrong = deepcopy(facts)
        wrong["entities"]["func:run"]["tu"] = "other.cpp"
        self.assertFalse(compiler_helpers.candidates(wrong, {tu["source"]: tu}))

    def test_type_alias_local_name_and_declaration_position_are_independent(self):
        for variation in (
            {"alias": "using Value = int; ", "typ": "Value"},
            {"name": "changed"},
            {"extra": "int unrelated;"},
        ):
            with self.subTest(variation=variation):
                job = ImplicitEntries()
                job.setUp()
                self.addCleanup(job.doCleanups)
                job.exercise(**variation)

    def test_a_probe_cannot_replace_a_missing_real_entry(self):
        self.exercise(omit=True)
