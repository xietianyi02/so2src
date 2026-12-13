"""The default replay may repair a diagnosed project typedef once. Explicit inputs stay strict."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from graph_fixture import Loopback
import elf_verify
from evals import refine
from forensics import draft_aliases
import project_layout
from stage_runtime import read_json, write_json


class DraftHeaders(Loopback, unittest.TestCase):
    def draft(self, variation="", *, target="Value", extra=""):
        parameter = "identifier" if variation == "rename" else "n"
        local = "int spare;" if variation == "local" else ""
        typedef = ("typedef unsigned short Word; using Value=Word;" if variation == "alias"
                   else "typedef unsigned short Value;")
        header = "#pragma once\nnamespace Example { struct Node; }\n"
        body = (f'extern "C" Example::Value take(Example::Value {parameter})'
                f'{{ {local} return {parameter}+3; }}\n')
        self.compile("namespace Example {" + typedef + "}\n" + body)
        self.pin()
        info = elf_verify.inspect(self.path)
        tu, = plan = info["translationUnits"]
        tu.update(headerText=header + extra)
        draft = self.root / "draft"
        draft.mkdir()
        self.snapshot = project_layout.snapshot(plan, [body.replace("Value", target)])
        project_layout.materialize(draft, self.snapshot, plan)
        write_json(draft / "units.json", [r.get("key", r["name"]) for r in info["units"]])
        self.file, self.header = tu["source"], tu["header"]
        return draft

    def replay(self, draft, *, mode=None, accepted=True):
        result = refine._run(draft, self.root / "replay", self.path, headers=mode)
        work = Path(result["directory"])
        info = read_json(work / "draft-input.json")
        contract = info["headerContract"]
        self.assertEqual(contract["built"], accepted, result["reason"])
        self.assertEqual(project_layout.draft(draft), self.snapshot)
        self.assertEqual(info["draftFiles"], project_layout.versions(self.snapshot))
        self.assertEqual(read_json(work / "metrics.json")["modelCalls"], 0)
        first = project_layout.draft(work / "attempt-1")
        self.assertEqual(info["compiledFiles"], project_layout.versions(first))
        if not accepted:
            self.assertEqual(result["state"], "partial")
            self.assertEqual(first, self.snapshot)
            self.assertFalse((work / "draft-original").exists())
            self.assertNotIn("comparison", read_json(work / "report.json"))
            return contract
        self.assertEqual(result["state"], "passed")
        self.assertEqual(project_layout.draft(work / "draft-original"), self.snapshot)
        self.assertEqual(first[self.file], self.snapshot[self.file])
        self.assertTrue(first[self.header].startswith(self.snapshot[self.header]))
        self.assertEqual(contract["changed"], [self.header])
        repair = contract["repair"]
        self.assertTrue(repair["accepted"] and repair["probes"][0]["ok"])
        self.assertEqual(repair["failure"]["kind"], "missing-declaration")
        self.assertEqual(repair["beforeSha256"], info["draftSha256"])
        self.assertEqual(repair["proposedSha256"], info["compiledSha256"])
        self.assertEqual(repair["firstBuiltElfSha256"], read_json(work / "attempt-1/verify.json")["candidateSha"])
        proof, = repair["evidence"]
        self.assertEqual((proof["qualified"], proof["size"], proof["alignment"]), ("Example::Value", 2, 2))
        events = [json.loads(l) for l in (work / "schedule.jsonl").read_text().splitlines()]
        action, = [e for e in events if e.get("actionKind") == "repair-draft-header"]
        self.assertEqual(action["outcome"], "committed")
        self.assertEqual([w["file"] for w in action["writeSet"]], [self.header])
        self.assertTrue(read_json(work / "clean/independent.json")["exact"])

    def test_missing_typedef_first_failure_and_final_result(self):
        self.replay(self.draft())

    def test_alias_chain(self):
        self.replay(self.draft("alias"))

    def test_rename(self):
        self.replay(self.draft("rename"))

    def test_local(self):
        self.replay(self.draft("local"))

    def test_explicit_snapshot_never_falls_back(self):
        contract = self.replay(self.draft(), mode="snapshot", accepted=False)
        self.assertNotIn("repair", contract)
        self.assertEqual(contract["failure"]["kind"], "missing-declaration")

    def test_other_namespace_or_similar_name_not_inferred(self):
        contract = self.replay(self.draft(target="Valued"), accepted=False)
        self.assertEqual(contract["repair"]["reason"], "missing-or-ambiguous-type")

    def test_redeclaration_conflict_never_replaces_header(self):
        draft = self.draft(extra="namespace Example { struct Value {}; struct Value {}; }\n")
        contract = self.replay(draft, accepted=False)
        self.assertNotIn("repair", contract)
        self.assertEqual(contract["failure"]["kind"], "header-redeclaration-conflict")

    def test_typedef_and_tag_conflict_cannot_trigger_a_missing_type_retry(self):
        draft = self.draft(extra="namespace Example { typedef unsigned short Value; struct Value {}; }\n")
        contract = self.replay(draft, accepted=False)
        self.assertNotIn("repair", contract)
        self.assertEqual(contract["failure"]["kind"], "header-redeclaration-conflict")

    def test_target_probe_failure_keeps_every_original_byte(self):
        draft = self.draft()
        with patch("forensics.draft_aliases.header_probe.check", return_value=([], {"missing": "bad"})):
            contract = self.replay(draft, accepted=False)
        self.assertEqual(contract["repair"]["reason"], "target-alias-probe")

    def test_probe_alone_cannot_commit_a_redeclaration(self):
        draft = self.draft()
        recover = draft_aliases.recover

        def conflicting_trial(*args):
            trial, proof = recover(*args)
            trial[self.header] += b"namespace Example { typedef double Value; }\n"
            return trial, proof

        with patch.object(draft_aliases, "recover", conflicting_trial):
            repair = self.replay(draft, accepted=False)["repair"]
        self.assertTrue(repair["probes"][0]["ok"])
        self.assertEqual(repair["reason"], "unsuccessful-or-stale-rebuild")
        self.assertEqual(repair["retryDiagnostic"]["kind"], "header-redeclaration-conflict")

    def test_stale_trial_header_after_successful_link_is_discarded(self):
        draft = self.draft()
        build = refine.Runner.compile_attempt
        linked = []

        def changed_after_build(runner, state, folder, *args):
            logs, trials = build(runner, state, folder, *args)
            if not logs[-1]["code"] and (folder / "candidate.so").is_file():
                linked.append(folder)
                with (folder / self.header).open("ab") as output:
                    output.write(b"\n")
            return logs, trials

        with patch.object(refine.Runner, "compile_attempt", changed_after_build):
            repair = self.replay(draft, accepted=False)["repair"]
        self.assertEqual(len(linked), 1)
        self.assertFalse(linked[0].exists())
        self.assertEqual(repair["reason"], "unsuccessful-or-stale-rebuild")

    def test_gcc_diagnostic_and_unowned_input(self):
        plan = [dict(source="src/example.cpp", language="c++", cuOffset=0)]
        def request(name):
            return draft_aliases.missing(dict(diagnostics=[
                f"{name}:17:2: error: ‘Word’ in namespace ‘Outer::Inner’ does not name a type"]), plan)
        self.assertEqual(request(plan[0]["source"]), {"src/example.cpp": ["Outer::Inner::Word"]})
        self.assertFalse(request("/usr/include/outsider.hpp"))
