"""Real x86-64 objects, local HTTP replies, and unchanged package checks."""

import sys
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import blink_toolchain
import clang_frontend
import dependency_graph
import elf_verify
import graph_fixture
import project_layout
import toolchains
from stage_runtime import read_json
from synthesis import cluster, cold_start, declarations
from synthesis.graph_requests import Requests


class CodeGeneration(graph_fixture.Loopback, unittest.TestCase):
    def test_reprobe_local_cut_when_one_parsable_draft_has_the_wrong_linkage(self):
        leaf = 'extern "C" int standalone(int n) { return n+42; }'
        wrong = 'extern "C" int reverse(int n) { return -n; }'
        self.compile(
            leaf + wrong + "struct NotReady {int read();}; int NotReady::read(){return 99;}", debug="lines"
        )
        self.pin()

        def drafts(work, plan, groups, graph):
            local = cluster.OfflineInterface()
            local.add("standalone", 'extern "C" int standalone(int);', leaf)
            local.add("reverse", 'extern "C" int unrelated(int);', wrong)
            return {plan[0]["source"]: local}

        self.serve(lambda req: {"source": 'extern "C" int conflict(int); extern "C" void conflict(int);'})
        with patch.object(cluster, "evidence_interfaces", drafts):
            work, events = self.execute(passed=False)
        (failed,) = [e for e in events if e["event"] == "reduced-interface-rejected"]
        self.assertEqual(failed["diagnostic"]["missingDeclarations"], ["reverse"])
        self.assertEqual([q["action"] for q in self.sent], ["interface", "repair-interface"])
        delivered = read_json(work / "delivery/boundaries.json")["functions"]
        self.assertEqual(
            [entry["key"] for entry in delivered if entry["status"] == "EXACT_OBJECT"], ["standalone"]
        )

    def test_frontend_uses_matching_resource_headers_without_replacing_target_roots(self):
        root = self.root / "compiler"
        builtin = blink_toolchain.builtin_headers(root, "17.1.2")
        builtin.mkdir(parents=True)
        (builtin / "stddef.h").write_text("#error incompatible frontend resource\n")
        api = self.root / "sdk"
        api.mkdir()
        header = api / "public_api.h"
        header.write_text("#include <stddef.h>\ntypedef size_t api_size;\n")
        profile = {
            "kind": "blink",
            "root": str(root),
            "sysroot": str(self.root),
            "compiler": "clang 17.1.2",
            "includes": [["toolchain", str(builtin.relative_to(root))], ["sysroot", "sdk"]],
            "targetIncludeRoots": [str(builtin), str(api)],
        }
        original = deepcopy(profile)
        tu = {"source": "unit.cpp", "language": "c++"}
        text = b"#include <public_api.h>\napi_size length(void);\n"
        (self.root / tu["source"]).write_bytes(text)
        args = clang_frontend.arguments(self.root, tu, profile)
        self.assertNotIn(str(builtin), args)
        self.assertIn("-nostdinc", args)
        self.assertIn(str(api), args)
        self.assertIsNotNone(declarations.index(self.root, {tu["source"]: text}, tu, profile))
        self.assertEqual(profile, original)
        self.assertIn(str(builtin.relative_to(root)), blink_toolchain.shell(dict(profile, loader="guest")))
        header.write_text("#error invalid target declaration\n")
        failure = {}
        self.assertIsNone(declarations.index(self.root, {tu["source"]: text}, tu, profile, failure=failure))
        self.assertIn("invalid target declaration", failure["stderr"])
        with (
            patch("clang_frontend.subprocess.check_output", return_value=""),
            self.assertRaisesRegex(ValueError, "resource headers"),
        ):
            clang_frontend.arguments(self.root, tu, profile)

    def test_missing_host_ast_preserves_real_diagnostic_and_fails_closed(self):
        text = b"int inconsistent(int); void inconsistent(int);"
        tu = {"source": "trial.cpp", "language": "c++"}
        (self.root / tu["source"]).write_bytes(text)
        failure = {}
        self.assertIsNone(
            declarations.index(self.root, {tu["source"]: text}, tu, toolchains.HOST, failure=failure)
        )
        self.assertNotEqual(failure["code"], 0)
        self.assertIn("trial.cpp:", failure["stderr"])
        self.assertIn("error:", failure["stderr"])

    def test_defer_only_headers_exclusively_owned_by_registered_effects(self):
        include = self.root / "public"
        include.mkdir()
        (include / "register.h").write_text(
            'extern "C" int wake(int);\n'
            "static inline int plus(int x) {return x+7;}\n"
            "static int metric = wake(9);\n"
        )
        self.compile(
            '#include <register.h>\nextern "C" int leaf(int x){return plus(x);}',
            cflags=["-isystem", str(include)],
        )
        info = elf_verify.inspect(self.path)
        profile = dict(toolchains.HOST, targetIncludeRoots=[str(include)], language="c++")
        pending = {}
        plan = info["translationUnits"]
        (tu,) = plan
        file = tu["source"]
        manifests = project_layout.target_layout(plan, self.path, profile, pending=pending)
        graph = dependency_graph.build(self.path, info, profile=profile)
        (effect,) = [e for e in graph["edges"] if e["kind"] == "initializer-effect"]
        key = graph["entities"][effect["to"]]["key"]
        self.assertTrue(pending[file]["includes"]["register.h"])
        # Some producers omit decl_file on the synthetic initialization procedure.
        # Model a witnessed public include bound to its real ELF instance.
        pending[file]["includes"].update(
            {
                "startup.h": [effect["from"]],
                "shared.h": [effect["from"], *pending[file]["includes"]["register.h"]],
                "type-provider.h": [],
                "unknown.h": ["unresolved-provider"],
            }
        )
        project_layout.complete_headers(plan, pending, manifests, graph)
        self.assertEqual(manifests[file]["startupHeaders"], {key: ["startup.h"]})
        for name in ("register.h", "shared.h", "type-provider.h", "unknown.h"):
            self.assertIn(f"#include <{name}>", tu["headerText"])
        self.assertNotIn("startup.h", tu["headerText"])
        service = SimpleNamespace(compiler=SimpleNamespace(manifest=manifests))
        snapshot = SimpleNamespace(interfaces={file: 'extern "C" int leaf(int);'})
        self.assertNotIn("startup.h", Requests.startup_preamble(service, snapshot, file, ["leaf"]))
        self.assertIn("#include <startup.h>", Requests.startup_preamble(service, snapshot, file, [key]))

    def test_explicit_flags_and_unknowns_take_precedence(self):
        observed = {"compilerHints": {"framePointers": 1, "gotCalls": 1}}
        self.assertEqual(toolchains.graph_flags({}), ["-O2"])
        self.assertEqual(toolchains.graph_flags(dict(observed, flagsKnown=True)), [])
        fixed = ["-O3", "-fomit-frame-pointer", "-fplt"]
        self.assertEqual(toolchains.graph_flags(dict(observed, cflags=fixed)), fixed)
        self.assertEqual(toolchains.graph_flags(dict(observed, cflags=fixed, flagsKnown=True)), fixed)
        self.assertEqual(toolchains.graph_flags(observed), ["-O2", "-fno-omit-frame-pointer", "-fno-plt"])
        self.assertEqual(
            toolchains.graph_flags({"compilerHints": {"framePointers": 1}}),
            ["-O2", "-fno-omit-frame-pointer"],
        )
        self.assertEqual(toolchains.graph_flags({"compilerHints": {"gotCalls": 1}}), ["-O2", "-fno-plt"])

    def test_measured_partial_rebuild_uses_original_flag_evidence(self):
        header = 'extern "C" int upstream(int); extern "C" int leaf(int);'
        body = 'extern "C" int leaf(int x) {return upstream(x+4);}'
        flags = ["-fno-omit-frame-pointer", "-fno-plt"]
        self.compile(
            "struct Missing { int key(); }; int Missing::key(){return 2;}" + header + body,
            cflags=flags,
            debug="lines",
        )

        def reply(req):
            if req["phase"] == "interface":
                return {"source": header}
            return {"definitions": [{"symbol": "leaf", "source": body}]}

        self.serve(reply)
        work, events = self.execute(passed=False)
        config = next(e for e in events if e["event"] == "configuration")
        self.assertTrue(set(flags) <= set(config["flags"]))
        self.assertTrue(any(e["event"] == "object-check" and e["proven"] == ["leaf"] for e in events))
        ledger = read_json(work / "delivery/boundaries.json")
        self.assertEqual(ledger["exact"], 1)
        self.assertFalse(ledger["wholeLibrary"])
        self.assertIs(ledger["replay"]["network"], False)
        self.assertEqual([r["key"] for r in ledger["functions"] if r["status"] == "EXACT_OBJECT"], ["leaf"])

    def test_mixed_emission_does_not_depend_on_spelling_or_local_position(self):
        for name, typ, variable, extra in [
            ("Table", "int", "n", ""),
            ("Transform", "Value", "n", ""),
            ("Matrix", "int", "amount", ""),
            ("Series", "int", "n", "int untouched;"),
        ]:
            with self.subTest(name=name, typ=typ, variable=variable, extra=extra):
                job = CodeGeneration()
                job.setUp()
                self.addCleanup(job.doCleanups)
                job.dual_role(name, typ, variable, extra)

    def dual_role(self, name, typ, variable, extra):
        header = f"using Value = int; struct {name} {{ int v; int adjusted(int) const; }};"
        declaration = f'extern "C" int query(const {name}*,int);'
        body = f"{typ} {name}::adjusted({typ} {variable}) const {{ {extra} return v * 3 + {variable}; }}"
        caller = f'extern "C" int query(const {name}* item, int k) {{return item->adjusted(k)+5;}}'
        self.compile(header + declaration + body + caller)
        self.pin()

        def reply(req):
            if req["phase"] == "interface":
                self.assertFalse(req["sharedInlineDefinitions"])
                self.assertEqual(len(req["outOfLineProviders"]), 1)
                return {"source": "using Value = int; " + declaration}
            self.assertEqual(req["action"], "definitions")
            (row,) = req["functions"]
            return {
                "definitions": [{"symbol": row["name"], "source": caller if row["name"] == "query" else body}]
            }

        self.serve(reply)
        work, events = self.execute()
        graph = dependency_graph.read(work)
        (binding,) = cold_start.emitted_inlines(graph).items()
        inline, key = binding
        self.assertEqual(
            [e["functions"] for e in events if e["event"] == "cluster-start"], [[key], ["query"]]
        )
        self.assertTrue(any(e["kind"] == "emitted-inline" and e["hard"] for e in graph["generationEdges"]))
        for fault in ("ambiguous", "cross-tu", "different-declaration", "different-linkage", "unresolved"):
            bad = deepcopy(graph)
            nodes = bad["entities"]
            if fault == "ambiguous":
                nodes["func:duplicate"] = dict(nodes["func:" + key], id="func:duplicate", key="duplicate")
            elif fault == "cross-tu":
                nodes["func:query"]["tu"] = "second.cpp"
            elif fault == "different-declaration":
                nodes[inline]["declaration"] = {"cu": 5, "die": 8}
            elif fault == "different-linkage":
                nodes[inline]["linkage"] = "unrelated"
            else:
                for edge in bad["edges"]:
                    if edge["from"] == inline:
                        edge.update(hard=False, confidence="unresolved")
            self.assertFalse(cold_start.emitted_inlines(bad), fault)

    def test_marker_without_backing_definition_needs_one_body(self):
        header = "struct Sample { int n; virtual ~Sample(); };"
        body = "Sample::~Sample() { n=0; }"
        self.compile(header + body)
        self.pin()

        def reply(req):
            if req["phase"] == "interface":
                return {"source": header}
            return {
                "definitions": [
                    {
                        "symbol": row["name"],
                        "source": "/* compiler-emitted */" if req["compilerEmittable"] else body,
                    }
                    for row in req["functions"]
                ]
            }

        self.serve(reply)
        _, events = self.execute()
        (retry,) = [e for e in events if e["event"] == "retry-definition"]
        self.assertEqual(len(retry["functions"]), 1)
        self.assertTrue(retry["locked"])
        self.assertTrue(any(e["event"] == "object-check" and len(e["proven"]) > 1 for e in events))

    def test_valid_source_that_has_no_emitted_entry_gets_compiler_feedback(self):
        header = 'extern "C" int standalone(int);'
        body = 'extern "C" int standalone(int n) { return n+42; }'
        discarded = 'extern "C" inline int standalone(int n) { return n+42; }'
        self.compile(header + body)
        self.pin()

        def reply(req):
            if req["phase"] == "interface":
                return {"source": header}
            candidate = body if req.get("correction") else discarded
            return {"definitions": [{"symbol": "standalone", "source": candidate}]}

        self.serve(reply)
        _, events = self.execute()
        (error,) = [e for e in events if e["event"] == "cluster-rejected"]
        self.assertEqual(error["diagnostic"]["primary"]["reason"], "definition-emission")
        self.assertEqual(self.sent[-1]["previous"].strip(), discarded)
