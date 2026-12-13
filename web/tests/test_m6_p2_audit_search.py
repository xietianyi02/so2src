"""Check the search boundary on real mixed CUs and equivalent C++ drafts."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import unittest

from elftools.elf.elffile import ELFFile

import graph_fixture
import elf_verify
from evals import refine
from forensics import emission_units
from obj_verify import Image
from permuter import ast_edits, scalars
import project_layout
import run_metrics
from stage_runtime import read_json, write_json


class Search(graph_fixture.Loopback, unittest.TestCase):
    def replay(self, text, name):
        info = elf_verify.inspect(self.path)
        tu, = plan = info["translationUnits"]
        tu.update(headerText="#pragma once\n")
        draft = self.root / name
        draft.mkdir()
        project_layout.materialize(draft, project_layout.snapshot(plan, [text]), plan)
        write_json(draft / "units.json", [u.get("key", u["name"]) for u in info["units"]])
        result = refine._run(draft, self.root / (name + "-out"), self.path)
        return result, Path(result["directory"])

    def test_declaration_invariance_with_identical_machine_inputs(self):
        def body(insertion, reverse=False):
            lines = ["Word left = x / (y|1u);", "Word right = y / (x|1u);"]
            if reverse:
                lines.reverse()
            condition = "t!=0" if reverse else "__builtin_expect((t!=0) ? 1L : 0L, 0)"
            return ("using Word=unsigned; unsigned f(unsigned x, unsigned y, unsigned s, unsigned t){\n"
                    + ("\n" + insertion + "\n").join(lines)
                    + f"\nif(left==s)return left;\nif({condition})"
                    + "{return 123/(left|1u);}return right+5;\n}")

        def digest(path):
            with path.open("rb") as f:
                return sha256(ELFFile(f).get_section_by_name(".text").data()).digest()

        pairs = set()
        for i, extra in enumerate(("", "int spare;", "using Extra = unsigned;", "typedef unsigned Extra;",
                                   "double spare;", "// # note")):
            with self.subTest(insertion=extra):
                self.compile(body(extra))
                self.pin()
                result, work = self.replay(body(extra, True), f"variant{i}")
                pairs.add((digest(self.path), digest(work / "attempt-1/candidate.so")))
                self.assertEqual(result["state"], "passed", result["reason"])
                stats = run_metrics.read(work)
                self.assertEqual((stats["localTrials"], stats["localAccepted"]), (2, 2))
                self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 1)
        self.assertEqual(len(pairs), 1)

    def test_swap_preserves_type_lookup_and_value_dependencies(self):
        def swaps(text, language="c++"):
            raw = text.encode()
            roots = ast_edits.standalone(raw, language)
            self.assertTrue(roots, text)
            return [ast_edits.apply(raw, edits).decode() for b in ast_edits.nodes(roots)
                    if b.get("kind") == "CompoundStmt" for _, edits in scalars.declarations(b, raw, 0)]

        for text in (
            "void f(int x){int a=x; using Word=unsigned; Word b=x;}",
            "using Word=int; void f(int x){Word a=x; using Word=short; int b=x;}",
            "void f(int x){int a=x; using Word=short; int b=static_cast<Word>(x);}",
            "void f(int x){int a=x; int b=a;}",
            "int b; void f(int x){int a=b; int b=x;}",
            "void f(int x){int a=x; double unused=x++; int b=x;}",
            "struct X {~X();}; void f(int x){int a=x; X guard; int b=x;}",
            "void f(int x){int a=x;\n#define P 8\nint b=x;}",
            "#define P 8\nvoid f(int x){int a=P; int b=x;}",
        ):
            with self.subTest(text=text):
                self.assertFalse(swaps(text))
        self.assertFalse(swaps("void f(int x){int a=x; typedef int T[x++]; int b=x;}", "c"))
        for gap in ("/* # comment */", "double value=0.;", "double unused, spare;", "using Other = Word;"):
            with self.subTest(gap=gap):
                source = "using Word=int; void f(int x){Word a=x; " + gap + " Word b=x+2;}"
                expected = "using Word=int; void f(int x){Word b=x+2; " + gap + " Word a=x;}"
                self.assertEqual(swaps(source), [expected])

    def test_unrelated_boundary_does_not_authorize_splitting_a_continuous_call(self):
        pair = ("ATTR __attribute__((noinline)) static int step(int x){return x*3+9;}\n"
                "ATTR int apply(int x){return step(x)^7;}\n")
        third = "int unrelated(int x){return x+11;}\n"
        truth = pair.replace("ATTR", '__attribute__((section(".text")))') + third
        draft = pair.replace("ATTR", "").replace("^7;", "^9;") + third
        starts = set()
        for mixed in (False, True):
            self.compile(truth, language="c", cflags=["-ffunction-sections"] if mixed else [])
            result, work = self.replay(draft, f"mixed{mixed}")
            self.assertEqual(result["state"], "partial")
            events = [json.loads(line) for line in (work / "schedule.jsonl").read_text().splitlines()]
            self.assertFalse(any(e.get("actionKind") == "plan-placement" for e in events))
            first = work / "attempt-1"
            report = read_json(first / "verify.json")
            starts.add(report["candidateSha"])
            with (self.root / "unit.o").open("rb") as file:
                self.assertEqual(len(emission_units._groups(ELFFile(file))), 2 if mixed else 1)
        self.assertEqual(len(starts), 1)

        # Without positive evidence of continuity the actual unresolved
        # relationship is eligible. Confirm it on fresh compiler outputs.
        obj = "unit_00.o"
        with (first / obj).open("rb") as file:
            image = Image(ELFFile(file))
            (index, spans), = emission_units._groups(image.elf).items()
            witness = emission_units._placement_witness(image, index, spans, report["units"], [], [])
        call, = witness["relations"]
        self.assertEqual((call["kind"], call["keys"]), ("resolved-call", ["apply", "step"]))
        cases = {
            "same": (draft, False), "third-only": (truth, True),
            "inlined": (draft.replace("__attribute__((noinline))", "inline"), True),
            "removed-edge": (draft.replace("return step(x)^9;", "return x+9;")
                             .replace("noinline", "noinline,used"), True),
            "split": (draft, True),
        }
        for name, (code, split) in cases.items():
            with self.subTest(name=name):
                self.compile(code, language="c", cflags=["-ffunction-sections"] if split else [])
                shutil.copyfile(self.root / "unit.o", self.root / obj)
                details = {}
                if name == "split":
                    emission_units.confirm_placement(self.root, {obj: witness}, details=details)
                    self.assertEqual(details[obj]["confirmedRelations"], [call])
                else:
                    with self.assertRaisesRegex(ValueError, "unconfirmed-independent-placement"):
                        emission_units.confirm_placement(self.root, {obj: witness}, details=details)
                    self.assertEqual(details[obj]["confirmedRelations"], [])
                self.assertEqual(details[obj]["groupSplit"], split)

    def test_order_and_drift_evidence_only_counts_the_constrained_pair(self):
        code = ("int up(int x){return x+2;} int down(int x){return x-3;} "
                "int idle(int x){return x^4;}")
        self.compile(code, language="c")
        with (self.root / "unit.o").open("rb") as file:
            image = Image(ELFFile(file))
            (index, spans), = emission_units._groups(image.elf).items()
            rows = {name: dict(key=name, name=name, address=hex(pos), candidateAddress=hex(pos),
                               originalBytes=size, object_exact=True)
                    for (pos, size), names in spans.items() for name in names}
            bounds = [(pos, pos+size) for pos, size in sorted(spans)]
            def witness(ranges):
                return emission_units._placement_witness(image, index, spans, rows.values(), ranges, ranges)
            rows["idle"]["candidateAddress"] = hex(int(rows["idle"]["address"], 16)+1)
            # Only the continuous run moved against the independent part.
            self.assertIsNone(witness([*bounds[:2], (bounds[2][0], bounds[2][1]+1)]))
            rows["idle"]["candidateAddress"] = rows["idle"]["address"]
            rows["up"]["candidateAddress"] = hex(int(rows["up"]["address"], 16)+1)
            drift = witness(bounds)
            self.assertEqual([r["kind"] for r in drift["relations"]], ["address-drift"])
            a, b = rows["up"], rows["down"]
            a["address"], b["address"] = b["address"], a["address"]
            self.assertIsNone(witness([(bounds[0][0], bounds[1][1]), bounds[2]]))
            inversion = witness([])
            self.assertEqual([r["kind"] for r in inversion["relations"]], ["order-inversion"])
        for split_pair in (False, True):
            same_section = '__attribute__((section(".text"))) '
            text = code if split_pair else same_section + code.replace("int down", same_section + "int down")
            self.compile(text, language="c", cflags=["-ffunction-sections"])
            for proof in (drift, inversion):
                if split_pair:
                    emission_units.confirm_placement(self.root, {"unit.o": proof})
                else:
                    with self.assertRaisesRegex(ValueError, "unconfirmed-independent-placement"):
                        emission_units.confirm_placement(self.root, {"unit.o": proof})
