"""Fresh C++ ELF fixtures with target compilation, localhost replies and external replay."""

import os
import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dependency_graph
import elf_verify
import function_evidence
import graph_fixture
import init_evidence
import run_metrics
import toolchains
from evals import s3_codex
from stage_runtime import read_json, write_json
from synthesis import declarations


class Progress(graph_fixture.Loopback, unittest.TestCase):
    def test_startup_requires_real_elf_events_and_not_just_a_name(self):
        self.compile("""
        extern "C" int read_value(int);
        static inline int offset(int k) { return read_value(k) + 3; }
        int current = offset(7);
        extern "C" int query() { return current; }
        """)
        info = elf_verify.inspect(self.path)
        evidence = function_evidence.collect(self.path, info["units"])
        ledger = init_evidence.collect(self.path, info["units"])

        def relations(proof, init):
            graph = dependency_graph.build(
                self.path, info, evidence=proof, initialization=init, analysis={"functions": {}}
            )
            return [e for e in graph["edges"] if e["kind"] in ("inline", "initializer-effect")]

        edges = relations(evidence, ledger)
        (effect,) = [e for e in edges if e["kind"] == "initializer-effect"]
        (authored,) = [e for e in edges if e["kind"] == "inline"]
        self.assertTrue(authored["hard"])
        for fault in ("missing-effects", "nested", "separate-linkage", "foreign-scope", "unowned"):
            changed = deepcopy(evidence)
            init = deepcopy(ledger)
            instance = changed["inlineInstances"][effect["evidenceRef"]["instance"]]
            definition = changed["inlineDefinitions"][instance["definition"]]
            if fault == "missing-effects":
                for record in init["initializers"].values():
                    record["events"].clear()
            elif fault == "nested":
                instance["callChain"].append("inner")
            elif fault == "separate-linkage":
                definition["linkage"] = "external"
            elif fault == "foreign-scope":
                definition.pop("abstractLocalProcedure")
            else:
                instance["ranges"] = [[0, 1]]
            with self.subTest(fault=fault):
                fallback = relations(changed, init)
                self.assertIn(authored, fallback)
                (unconfirmed,) = [e for e in fallback if e["from"] == effect["from"]]
                self.assertEqual(unconfirmed["kind"], "inline")
                self.assertEqual(unconfirmed["confidence"], "unresolved")
                self.assertNotIn("eventPcs", unconfirmed["evidenceRef"])

    def test_virtual_destructor_one_source_multiple_target_entries(self):
        self.compile("struct Item { int n; virtual ~Item(); }; Item::~Item() {n=0;}")
        self.pin()

        def reply(req):
            if req["phase"] == "interface":
                return {"source": "struct Item { int n; virtual ~Item(); };"}
            self.assertEqual(req["action"], "definitions")
            definitions = []
            for row in req["functions"]:
                symbol = row["name"]
                body = "/* compiler-emitted */" if "D0E" in symbol else "Item::~Item() {n=0;}"
                definitions.append({"symbol": symbol, "source": body})
            return {"definitions": definitions}

        self.serve(reply)
        work, events = self.execute()
        facts = dependency_graph.read(work)
        self.assertTrue(any(e["kind"] == "lifetime-variants" for e in facts["generationEdges"]))
        self.assertTrue(any(e["event"] == "object-check" and len(e["proven"]) > 1 for e in events))

    def test_deleting_destructor_requires_virtual_declaration_and_emission(self):
        from elftools.elf.elffile import ELFFile

        for virtual in (True, False):
            qualifier = "virtual" if virtual else ""
            header = f"struct Base {{ {qualifier} ~Base(); }};"
            text = header + " Base::~Base() {}"
            self.compile(text)
            tu = {"source": "unit.cpp", "language": "c++"}
            index = declarations.index(self.root, {"unit.cpp": text.encode()}, tu, toolchains.HOST)
            (self.root / "unit.cpp").write_text(header)
            decl = declarations.index(self.root, {"unit.cpp": header.encode()}, tu, toolchains.HOST)
            with (self.root / "unit.o").open("rb") as stream:
                table = ELFFile(stream).get_section_by_name(".symtab")
                emitted = {
                    s.name
                    for s in table.iter_symbols()
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"
                }
            deleting = "_ZN4BaseD0Ev"
            self.assertEqual(deleting in emitted, virtual)
            graph = {"edges": [], "entities": {"func:k": {"name": deleting}}}
            if virtual:
                declarations.check_interface(decl, graph, ["k"], language="c++")
                declarations.check_bodies(index, graph, ["k"])
            else:
                with self.assertRaises(declarations.MissingDeclarations):
                    declarations.check_interface(decl, graph, ["k"], language="c++")
                with self.assertRaises(declarations.DefinitionMismatch):
                    declarations.check_bodies(index, graph, ["k"])
            with self.assertRaisesRegex(ValueError, "unrequested implementation"):
                declarations.check_interface(index, graph, ["k"], language="c++")

    def test_startup_after_ordinary_definitions(self):
        for typ, arg, noise in [
            ("int", "v", ""),
            ("Count", "v", ""),
            ("int", "n", ""),
            ("int", "v", "int unused;"),
        ]:
            with self.subTest(typ=typ, arg=arg, noise=noise):
                job = Progress()
                job.setUp()
                self.addCleanup(job.doCleanups)
                job.startup(typ, arg, noise)

    def startup(self, typ="int", arg="v", noise="", cutoff=False):
        preamble = 'using Count=int; extern "C" int read_value(int); extern "C" int leaf(int);'
        init = f"{typ} a=read_value(1); {typ} b=read_value(2); {typ} c=read_value(3);"
        body = f'extern "C" int leaf({typ} {arg}) {{ {noise} return {arg} + 9; }}'
        self.compile(preamble + init + body)
        self.pin()
        if cutoff:
            os.environ["SO2SRC_MAX_MODEL_CALLS"] = "2"

        def reply(req):
            if req["action"] == "interface":
                self.assertTrue(req["deferInitializers"])
                self.assertNotIn("globalInitializers", req)
                return {"source": preamble}
            if req["action"] == "initializers":
                self.assertIn("initializationLedger", req)
                self.assertFalse(req["sharedInlineDefinitions"])
                self.assertIn("leaf", req["lockedInterface"])
                return {"source": init}
            self.assertEqual(req["phase"], "definitions")
            return {"definitions": [{"symbol": "leaf", "source": body}]}

        self.serve(reply)
        work, events = self.execute(passed=not cutoff)
        facts = dependency_graph.read(work)
        effects = [e for e in facts["edges"] if e["kind"] == "initializer-effect"]
        self.assertEqual(len(effects), 3)
        self.assertTrue(all(e["evidenceRef"]["eventPcs"] and e["evidenceRef"]["ranges"] for e in effects))
        stages = run_metrics.read(work)["milestones"]
        self.assertEqual(stages["firstObjectProven"]["modelCalls"], 2)
        if cutoff:
            self.assertNotIn("firstFullTU", stages)
            self.assertNotIn("firstNonPlaceholderLink", stages)
            self.assertEqual(read_json(work / "report.json")["cutoffReplay"]["exactObjects"], 1)
        else:
            self.assertEqual(stages["firstNonPlaceholderLink"]["modelCalls"], 3)
            self.assertTrue(any(e["event"] == "initializers-committed" for e in events))
        units = read_json(work / "index.json")["units"]
        baseline = {"functions": [{"id": str(i)} for i in range(len(units))]}
        audit = s3_codex.progress_summary(work, events, units, baseline)
        checked = s3_codex.measured_objects(work, events)
        self.assertEqual(checked["leaf"]["status"], "OBJECT_PROVEN")
        tampered = deepcopy(events)
        next(e for e in tampered if e["event"] == "object-check")["evidenceRef"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "object ledger"):
            s3_codex.measured_objects(work, tampered)
        self.assertEqual(list(audit["initializerEffects"].values()), [3])
        self.assertEqual(audit["definitionRequests"], 1)
        self.assertEqual(audit["committed"], [] if cutoff else audit["deferred"])
        if not cutoff:
            inconsistent = deepcopy(events)
            next(e for e in inconsistent if e["event"] == "initializers-committed")["inputVersion"] = "stale"
            with self.assertRaisesRegex(ValueError, "unmeasured startup"):
                s3_codex.progress_summary(work, inconsistent, units, baseline)
        effects[0]["evidenceRef"]["eventPcs"] = ["0x0"]
        write_json(work / "dependency-graph.json", facts)
        with self.assertRaisesRegex(ValueError, "unsubstantiated"):
            s3_codex.progress_summary(work, events, units, baseline)

    def test_cutoff_cannot_count_unfinished_startup(self):
        self.startup(cutoff=True)

    def test_missing_method_does_not_retire_unrelated_function(self):
        leaf = 'extern "C" int leaf(int v)'
        body = leaf + " {return v*5;}"
        self.compile("struct Missing {int value();}; int Missing::value(){return 42;} " + body, debug="lines")
        self.pin()

        def reply(req):
            if req["phase"] == "interface":
                return {"source": leaf + ";"}
            self.assertEqual([row["name"] for row in req["functions"]], ["leaf"])
            return {"definitions": [{"symbol": "leaf", "source": body}]}

        self.serve(reply)
        work, events = self.execute(passed=False)
        self.assertTrue(any(e.get("actionKind") == "reduced-interface" for e in events))
        self.assertEqual(read_json(work / "report.json")["boundaries"]["exact"], 1)
        self.assertNotIn("firstNonPlaceholderLink", run_metrics.read(work)["milestones"])

    def test_validation_diagnostic_survives_cutoff(self):
        self.compile('extern "C" int readback(){return 0;}', debug="lines")
        self.pin()
        os.environ["SO2SRC_MAX_MODEL_CALLS"] = "1"
        self.serve(lambda req: {"source": 'asm("nop");'})
        work, events = self.execute(passed=False)
        (rejection,) = [e for e in events if e["event"] == "response-rejected"]
        self.assertTrue(rejection["diagnostic"]["message"])
        self.assertEqual(rejection["action"], "interface")
        self.assertEqual(len(rejection["proposalSha256"]), 64)
        self.assertEqual(read_json(work / "report.json")["modelBudget"]["stop"], "maxModelCalls")
