"""M6 graph mode, real Linux objects and exclusively loopback fixture replies."""
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import dependency_graph
import elf_verify
from executor import Runner
from forensics import target_headers
import model_context
import project_layout
from rebuild import digest
import run_metrics
from stage_runtime import read_json
from synthesis import abi_machine, abi_probe, graph_objects
import toolchains
from workbench import Workspace


def lines(path):
    return [json.loads(row) for row in path.read_text().splitlines()]


class Graph(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, SO2SRC_TOOL_FIRST="1", SO2SRC_SCHEDULER="graph",
            SO2SRC_SOURCE_MODE="evidence", SO2SRC_TOOLCHAINS="", SO2SRC_LOCAL_TRIALS="4",
            SO2SRC_TOOLCHAIN_DIR=str(self.root / "profiles")))
        self.path = self.root / "inputs" / "test.so"
        self.path.parent.mkdir()

    def compile(self, source, *, language="c++", debug=True, cflags=(), ldflags=()):
        name = "unit.cpp" if language == "c++" else "unit.c"
        (self.root / name).write_text(source)
        flags = ["-g", "-gdwarf-5", "-fstandalone-debug"] if debug else []
        if debug == "lines":
            flags = ["-gline-tables-only"]
        subprocess.run([toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2", *flags, *cflags,
                        "-c", name, "-o", "unit.o"], cwd=self.root, check=True)
        subprocess.run([toolchains.ZIG, "ld.lld", "-shared", *ldflags, "unit.o", "-o", self.path],
                       cwd=self.root, check=True)

    def serve(self, callback):
        sent = self.sent = []
        errors = self.errors = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                request = json.loads(body["messages"][1]["content"])
                sent.append(request)
                try:
                    reply = callback(request)
                except Exception as error:
                    errors.append(str(error))
                    self.send_error(503, "no fixture")
                    return
                answer = dict(choices=[dict(message=dict(content=json.dumps({"queries": [], **reply})))],
                              usage=dict(prompt_tokens=100, completion_tokens=7,
                                         prompt_tokens_details=dict(cached_tokens=20)))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(answer).encode())

        server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        os.environ.update(SO2SRC_MODEL_PROVIDER="http", SO2SRC_MODEL_NAME="offline-fixture",
                          SO2SRC_MODEL_BASE_URL=f"http://127.0.0.1:{server.server_port}/v1",
                          SO2SRC_MODEL_API_KEY="test-only", SO2SRC_SOURCE_MODE="")

    def execute(self, *, passed=True, evidence=None):
        ws = Workspace(self.path.parent, self.root / "job")
        runner = Runner(ws)
        self.addCleanup(runner.lock.close)
        ws.create_batch(dict(name="original", start=True, libs=list(ws.library.paths)))
        if evidence is None:
            with patch("forensics.stages.KUNA", self.root / "no-decompiler"):
                runner.work(until_empty=True)
        else:
            units = {u["address"]: u["name"] for u in elf_verify.inspect(self.path)["units"]}

            def recover(args, *unused, **kwargs):
                address = int(args[args.index("--addr") - 1], 16)
                code = evidence.get(units[address])
                if not code:
                    return dict(code=1, stderr="no offline source")
                return dict(code=0, stdout=json.dumps(dict(functions=[dict(address=address, code=code)])))

            self.errors = []
            with patch("forensics.stages.KUNA", Path(sys.executable)), patch("forensics.stages.execute", recover):
                runner.work(until_empty=True)
        job, = ws.store.summaries()
        self.assertFalse(self.errors)
        work = runner.root / job["id"]
        schedule = lines(work / "schedule.jsonl")
        if passed:
            detail = [e.get("diagnostic") or e.get("reason") for e in schedule
                      if e["event"] in ("blocked", "rollback", "stage")]
            self.assertEqual(job["state"], "passed", job["reason"] + str(detail)[:1400])
            self.assertTrue(read_json(work / "clean/independent.json")["exact"])
            self.assertEqual(read_json(work / "delivery/boundaries.json")["replay"]["network"], False)
        return work, schedule

    def test_caller_receives_only_a_measured_leaf_and_folded_inline_constraints(self):
        helper = "static inline int bump(int x) { return x + 9; }\n"
        signature = 'extern "C" __attribute__((noinline, visibility("hidden"))) int leaf(const Cell *p)'
        upper = 'extern "C" int total(const Cell *p)'
        definitions = {"leaf": signature + " {return bump(p->value);}",
                       "total": upper + " {return leaf(p) + p->extra;}"}
        # Emission order intentionally opposes dependency order.
        self.compile("struct Cell { int value, extra; };\n" + helper + signature + ";\n" +
                     definitions["total"] + "\n" + definitions["leaf"])
        header = helper + signature + ";\n" + upper + ";\n"

        def reply(request):
            if request["phase"] == "interface":
                return dict(source=header)
            self.assertEqual(request["phase"], "definitions")
            unit, = request["functions"]
            return dict(definitions=[dict(symbol=unit["name"], source=definitions[unit["name"]])])

        self.serve(reply)
        work, events = self.execute()
        self.assertEqual([r["phase"] for r in self.sent], ["interface", "definitions", "definitions"])
        _, first, second = self.sent
        self.assertEqual(first["functions"][0]["name"], "leaf")
        self.assertEqual(first["provenIdiomAnchors"], [])
        self.assertTrue(any(v["origin"] == "project" and v["instances"] for v in first["inlineConstraints"]))
        anchor, = second["provenIdiomAnchors"]
        self.assertEqual((anchor["key"], anchor["status"], anchor["readOnly"]), ("leaf", "OBJECT_PROVEN", True))
        self.assertEqual(anchor["originalSha256"], digest(self.path))
        self.assertIn("return bump", anchor["source"])
        self.assertEqual(anchor["inputVersion"], second["inputVersion"])
        self.assertLessEqual(second["budget"]["estimatedInputTokens"], 5000)
        facts = dependency_graph.read(work)
        self.assertEqual(facts["originalSha256"], digest(self.path))
        self.assertGreater(facts["revision"], 1)
        checks = [r for r in lines(work / "cluster-ledger.jsonl") if r["action"] == "definitions"]
        self.assertEqual([r["functions"] for r in checks], [["leaf"], ["total"]])
        self.assertEqual(checks[0]["proven"], ["leaf"])
        self.assertEqual(anchor["objectSha256"], checks[0]["objectSha256"])
        self.assertEqual(checks[1]["proven"], ["leaf", "total"])
        requests = [i for i, r in enumerate(events) if r["event"] == "request"]
        proof = next(i for i, r in enumerate(events) if r["event"] == "object-check" and r["proven"] == ["leaf"])
        self.assertLess(requests[1], proof)
        self.assertLess(proof, requests[2])
        self.assertTrue({"skeleton-passed", "anchors-used", "anchors-invalidated", "delivery", "freeze"} <=
                        {r["event"] for r in events})
        metrics = run_metrics.read(work)
        self.assertEqual((metrics["anchorUses"], metrics["W"], metrics["modelCalls"]), (1, 324, 3))
        self.assertEqual(metrics["byPhase"]["interface"]["modelCalls"], 1)
        self.assertEqual(metrics["byPhase"]["definitions"]["modelCalls"], 2)
        self.assertEqual(set(metrics["milestones"]), {"skeletonPassed", "firstObjectProven",
                                                     "firstFullTU", "firstNonPlaceholderLink"})
        self.assertEqual(metrics["milestones"]["firstObjectProven"]["modelCalls"], 2)
        self.assertEqual(metrics["milestones"]["firstFullTU"]["modelCalls"], 3)
        receipt, = lines(work / "abi-probes.jsonl")
        self.assertTrue(receipt["checks"] and receipt["ok"])
        self.assertFalse(receipt["placeholders"])
        raw, = (work / "attempt-1/src").rglob("*.cpp")
        self.assertLess(raw.read_text().index("return leaf"), raw.read_text().index("return bump"))
        self.assertNotIn("so2src_abi_", raw.read_text())

    def test_interface_repair_before_definitions_rechecks_linkage(self):
        self.compile('extern "C" int read_it(int x){return x*5;}')

        def reply(request):
            if request["action"] == "interface":
                return dict(source="int read_it(int);")
            if request["action"] == "repair-interface":
                self.assertTrue(request["feedback"]["primary"]["message"])
                return dict(source='extern "C" int read_it(int);')
            return dict(definitions=[dict(symbol="read_it", source='extern "C" int read_it(int x){return x*5;}')])

        self.serve(reply)
        work, events = self.execute()
        self.assertEqual([r["action"] for r in self.sent], ["interface", "repair-interface", "definitions"])
        self.assertTrue(any(e["event"] == "blocked" and e["temporary"] for e in events))
        self.assertTrue(any(e["event"] == "resumed" for e in events))
        self.assertIn("firstBlocker", run_metrics.read(work)["milestones"])

    def shared_offset(self, *, correct=True, stripped=False):
        template = "struct Box { %s }; typedef struct Box View;\n"
        fixed = template % "int prefix, value;"
        wrong = template % "int value, prefix;"
        private = '__attribute__((noinline, visibility("hidden"))) '
        signatures = {"get_a": private + "int get_a(const View *a)",
                      "get_b": private + "int get_b(const View *b)",
                      "parent": "int parent(const View *input)"}
        header = ";\n".join(signatures.values()) + ";\n"
        bodies = {"get_a": "return a->value+1;", "get_b": "return b->value*7;",
                  "parent": "return get_a(input)+get_b(input);"}
        impl = {k: v + " {" + bodies[k] + "}" for k, v in signatures.items()}
        self.compile(fixed + header + "\n".join(impl.values()), language="c", debug=False if stripped else "lines")

        def reply(request):
            if request["action"] == "interface":
                return dict(source=wrong + header)
            if request["action"] == "repair-interface":
                self.assertEqual(request["feedback"]["primary"]["reason"], "shared-member-offset")
                return dict(source=(fixed if correct else wrong) + header)
            key = request["functions"][0]["name"]
            return dict(definitions=[dict(symbol=key, source=impl[key])])

        self.serve(reply)
        return self.execute(passed=correct and not stripped)

    def test_two_shared_offsets_block_and_reprove_before_parent(self):
        work, events = self.shared_offset()
        self.assertEqual([r["action"] for r in self.sent],
                         ["interface", "definitions", "definitions", "repair-interface", "definitions"])
        last = self.sent[-1]
        self.assertEqual(last["functions"][0]["name"], "parent")
        self.assertEqual({a["key"] for a in last["provenIdiomAnchors"]}, {"get_a", "get_b"})
        block = next(r for r in events if r["event"] == "blocked")
        self.assertIn("parent", block["functions"])
        fixed = next(r for r in events if r["event"] == "object-check" and r["action"] == "repair-interface")
        self.assertEqual(fixed["proven"], ["get_a", "get_b"])
        self.assertTrue(all(r["inputVersion"] == fixed["inputVersion"] for r in last["provenIdiomAnchors"]))
        self.assertTrue(any(e["event"] == "resumed" for e in events))
        metric = run_metrics.read(work)["milestones"]["firstInterfaceDeviation"]
        self.assertEqual(metric["generatedConsumers"], 2)
        conflict, = [v for v in dependency_graph.read(work)["conflicts"] if v["reason"] == "shared-member-offset"]
        self.assertEqual(len(conflict["evidenceRefs"]), 2)

    def test_rejected_correction_never_requests_dependent_or_publishes_probe(self):
        work, events = self.shared_offset(correct=False)
        self.assertEqual(self.sent[-1]["action"], "repair-interface")
        self.assertTrue(any(e["event"] == "rollback" for e in events))
        self.assertFalse((work / "clean").exists())
        self.assertFalse((work / "project.zip").exists())
        self.assertEqual(read_json(work / "report.json")["status"], "blocked")

    def test_without_dwarf_no_anchor_crosses_inferred_translation_unit(self):
        work, events = self.shared_offset(stripped=True)
        self.assertEqual(self.sent[-1]["functions"][0]["name"], "parent")
        self.assertEqual(self.sent[-1]["provenIdiomAnchors"], [])
        self.assertEqual(len({r["file"] for r in events if r["event"] == "cluster-start"}), 2)
        last = [r for r in events if r["event"] == "object-check"][-1]
        self.assertEqual(last["proven"], ["get_a", "get_b", "parent"])
        verified = read_json(work / "delivery/boundaries.json")
        self.assertEqual(verified["candidateObjects"], 3)
        if not verified["wholeLibrary"]:
            # Link padding differs on targets that align the two input objects differently.
            self.assertEqual(verified["exact"], 1)
            self.assertEqual({r["key"] for r in verified["demotions"]}, {"get_a", "get_b"})
            self.assertTrue(all(r["blocker"] == "UNPROVEN_RECORD_LAYOUT" for r in verified["demotions"]))
        self.assertFalse(verified["replay"]["network"])

    def probe(self):
        info = elf_verify.inspect(self.path)
        plan = info["translationUnits"]
        profile = target_headers.with_roots(toolchains.select(info), plan)
        declarations = project_layout.target_layout(plan, self.path, profile)
        graph = dependency_graph.build(self.path, info, profile=profile)
        tu, = plan
        tu["initializersOnly"] = True
        files = project_layout.snapshot(plan, [""])
        manifest = declarations[tu["source"]]

        def check(value=graph, source=files):
            return abi_probe.measure(Runner.__new__(Runner), self.root, source, tu, plan, profile,
                                     profile.get("cflags") or ["-O2"], value, manifest["types"])
        return check, graph, files, tu, manifest

    def test_abi_probe_limits_are_local_and_preserve_only_complete_measurements(self):
        self.compile("""
        struct Word { unsigned flag : 2; Word(const Word &); ~Word(); };
        Word copy(Word input) { return input; }
        """)
        check, *_ = self.probe()
        for parameter, cap, kind in (("MAX_INSTRUCTIONS", 1, "instructions"), ("MAX_BLOCKS", 1, "blocks"),
                                    ("MAX_OPERATIONS", 0, "operations"), ("MAX_QUERIES", 0, "queries"),
                                    ("MAX_BYTES", 1, "bytes")):
            with self.subTest(resource=kind), patch.object(abi_machine, parameter, cap):
                row = check()
                self.assertFalse(row["ok"])
                self.assertTrue(any(r["ok"] and r["kind"] == "sizeof" for r in row["checks"]))
                limited = [r for r in row["errors"] if r.get("status") == "budget-exceeded"]
                self.assertIn(kind, {r["budget"]["resource"] for r in limited})
                for r in limited:
                    self.assertFalse(r["ok"])
                    self.assertTrue(r["budget"]["function"] in row["helpers"])
                    self.assertFalse({"actual", "writeMask", "invisibleReference", "callerTemporary"} & r.keys())
        self.assertTrue(check()["ok"])

    def test_abi_unknown_cannot_supply_a_model_or_an_equality_proof(self):
        z3 = abi_machine.z3
        x, y = z3.BitVecs("x y", 64)
        with patch.object(z3, "Solver") as factory:
            solver = factory.return_value
            solver.check.return_value = z3.unknown
            solver.reason_unknown.return_value = "timeout"
            for test in (abi_machine.constant_delta, abi_machine.equal):
                with self.assertRaisesRegex(abi_machine.BudgetExceeded, "timeout"):
                    test(x, y)
            solver.set.assert_called_with(timeout=abi_machine.TIMEOUT_MS, rlimit=abi_machine.RESOURCE_LIMIT)
            self.assertEqual(solver.set.call_count, 2)
            solver.model.assert_not_called()

    def test_nested_bits_base_and_nontrivial_transfers_are_measured_in_target_objects(self):
        source = """
        namespace transfer {
        using Word = unsigned;
        struct Parent {int base;};
        struct Message : Parent {
            struct Nested { short value; Word flags:3; signed delta:5; };
            Nested state;
            Message(const Message&);
            Message(Message&&);
            ~Message();
        };
        Message forward(Message a) {a.base += a.state.flags; return a;}
        int inspect(Message b) {return b.state.delta + b.base;}
        }
        """
        for before, after in (("", ""), ("using Word = unsigned;", "typedef unsigned U; using Word = U;"),
                              ("Message b) {return b.state.delta + b.base;",
                               "Message data) {int unused; return data.state.delta + data.base;")):
            self.compile(source.replace(before, after))
            check, graph, files, tu, _ = self.probe()
            header = files[tu["header"]].decode()
            self.assertIn("struct Message : public transfer::Parent", header)
            self.assertIn("~Message();", header)
            self.assertNotIn("~Message() {", header)
            result = check()
            self.assertTrue(result["ok"], str(result["errors"])[:1200])
            fields = {c["field"]: c for c in result["checks"] if c["kind"] == "bitfield"}
            self.assertEqual((fields["flags"]["writeMask"], fields["delta"]["readShift"]), ("0x7", 3))
            self.assertTrue(fields["delta"]["signed"] and fields["delta"]["preservedSurroundingBits"])
            transfers = [c for c in result["checks"] if c["kind"] == "by-value-abi"]
            self.assertEqual({c["operation"] for c in transfers}, {"copy", "move"})
            self.assertTrue(all(c["invisibleReference"] and c["implicitReturnSlot"] for c in transfers))
            self.assertTrue(all(c["callerTemporary"] and len(c["temporaryCalls"]) == 3 for c in transfers))
        # The size stays identical in all counterexamples.
        altered = deepcopy(graph)
        nested = altered["entities"][fields["delta"]["type"]]
        delta, = [m for m in nested["members"] if m["name"] == "delta"]
        delta["bitOffset"] -= 1
        result = check(altered)
        self.assertTrue(any("read shift" in r["error"] for r in result["errors"]))
        altered = deepcopy(graph)
        members = altered["entities"][transfers[0]["type"]]["specialMembers"]
        for member in members:
            if member["transferKind"] == "copy":
                member["linkage"] = "_Z_missing_copy_overload"
        self.assertTrue(any("constructor" in r["error"] for r in check(altered)["errors"]))
        without = dict(files)
        without[tu["header"]] = b"\n".join(line for line in without[tu["header"]].splitlines()
                                           if b"Message(" not in line) + b"\n"
        self.assertTrue(any("invisible reference" in r["error"] for r in check(source=without)["errors"]))
        self.assertFalse(list(self.root.rglob("*.probe.o")))

    def test_explicit_direct_calling_convention_cannot_be_substituted_by_sret(self):
        self.compile("""
        struct __attribute__((trivial_abi)) Direct {
            int x;
            Direct(const Direct&);
            Direct(Direct&&);
            ~Direct();
        };
        Direct copy(Direct a) { ++a.x; return a; }
        """)
        check, _, original, tu, _ = self.probe()
        result = check()
        self.assertTrue(result["ok"], str(result["errors"])[:1200])
        rows = [c for c in result["checks"] if c["kind"] == "by-value-abi"]
        self.assertEqual({c["operation"] for c in rows}, {"copy", "move"})
        self.assertTrue(all(c["directInteger"] and not c["implicitReturnSlot"] for c in rows))
        altered = dict(original)
        altered[tu["header"]] = altered[tu["header"]].replace(b"__attribute__((trivial_abi))", b"")
        self.assertTrue(any("direct integer" in r["error"] for r in check(source=altered)["errors"]))

    def test_repair_reprobes_current_objects_and_folds_inline_instances(self):
        signature = '__attribute__((visibility("hidden"), noinline)) int leaf(int x)'
        leaf = signature + " { return x*3; }"
        helper = "static inline int plus(int v) {return v+7;}"
        total = "int total(int a) {return plus(leaf(a));}"
        header = signature + ";\nint total(int a);\n" + helper
        self.compile(header + "\n" + leaf + "\n" + total, language="c")

        def reply(request):
            if request["phase"] == "interface":
                return dict(source=header)
            if request["phase"] == "repair":
                return dict(source=total, hypothesis="use the recovered inline function", alternatives=[])
            symbol = request["functions"][0]["name"]
            body = leaf if symbol == "leaf" else "int total(int x) { return leaf(x)+33; }"
            return dict(definitions=[dict(symbol=symbol, source=body)])

        self.serve(reply)
        work, events = self.execute()
        repairs = [r for r in self.sent if r["phase"] == "repair"]
        self.assertEqual(len(repairs), 1)
        repair, = repairs
        self.assertEqual(repair["editableDefinition"]["key"], "total")
        self.assertTrue(any(n["qualified"] == "plus" for n in repair["inlineConstraints"]))
        proven, = repair["provenIdiomAnchors"]
        self.assertEqual(proven["key"], "leaf")
        self.assertEqual(proven["inputVersion"], repair["inputVersion"])
        self.assertNotEqual(proven["inputVersion"], self.sent[-2]["inputVersion"])
        self.assertEqual(proven["objectSha256"], digest(work / "attempt-1" / read_json(work / "attempt-1/project.json")["units"][0]["object"]))
        self.assertTrue(any(e["event"] == "repair-recheck" and e["eligible"] == ["leaf"] for e in events))
        self.assertEqual(run_metrics.read(work)["byPhase"]["repair"]["modelCalls"], 1)
        history = dependency_graph.read(work)["observations"]
        self.assertEqual([v["frozen"] for v in history if v["kind"] == "verified"],
                         [["leaf"], ["leaf", "total"]])
        self.assertEqual(history[-1]["kind"], "delivery")

    def test_stale_reply_is_not_written_to_a_checkpoint_or_object(self):
        self.compile("int total(int x){return x+1;}", language="c")

        def reply(request):
            if request["phase"] == "interface":
                return dict(source="int total(int);")
            path, = (self.root / "job/runs").glob("*/evidence.json")
            path.write_text("[]")
            return dict(definitions=[dict(symbol="total", source="int total(int x){return x+1;}")])

        self.serve(reply)
        work, events = self.execute(passed=False)
        self.assertTrue(any(r["event"] == "stale-response" for r in events))
        self.assertFalse(any(e["event"] == "object-check" and e["functions"] for e in events))
        self.assertEqual(len(list((work / "source-checkpoints").glob("*.json"))), 1)
        self.assertEqual(read_json(work / "report.json")["status"], "blocked")

    def test_real_target_depfile_rejects_changed_transitive_header_before_checkpoint(self):
        self.compile("int total(int x){return x+1;}", language="c")
        includes = self.root / "headers with spaces"
        includes.mkdir()
        (includes / "public.h").write_text('#include "detail.h"\n')
        detail = includes / "detail.h"
        detail.write_text("typedef int Word; /*a*/\n")
        accepted = digest(detail)
        # Same length and equivalent canonical type. The old measurements
        # still belong to a different include closure.
        def reply(request):
            if request["phase"] == "interface":
                return dict(source="#include <public.h>\nint total(Word);")
            detail.write_text("typedef int Word; /*b*/\n")
            return dict(definitions=[dict(symbol="total", source="int total(int x){return x+1;}")])

        self.serve(reply)
        profile = dict(toolchains.HOST, cflags=["-I" + str(includes)])
        with patch.object(toolchains, "select", return_value=profile):
            work, events = self.execute(passed=False)
        self.assertEqual([r["phase"] for r in self.sent], ["interface", "definitions"])
        first, = lines(work / "cluster-ledger.jsonl")
        self.assertEqual(first["includedHeaders"][str(detail)], accepted)
        self.assertTrue(any(e["event"] == "stale-response" and "stale target header" in e["reason"]
                            for e in events))
        self.assertFalse(any(e["event"] == "object-check" and e["proven"] for e in events))
        self.assertEqual(len(list((work / "source-checkpoints").glob("*.json"))), 1)
        self.assertFalse(list(work.glob("*.zip")))

    def test_budget_pages_low_ranked_proofs_and_large_inline_trees_without_losing_evidence(self):
        original = dict(graphVersion=1, phase="definitions", functions=[dict(name="a", code="x"*9000)],
                        inlineConstraints=[dict(scopeTree={"nodes": list(range(6000))})],
                        interface="small()*"*500, fullInterface="original()*"*1000,
                        translationUnit=dict(typeDeclarations="x"*1800),
                        provenIdiomAnchors=[dict(key=str(i), source="v"*1200, proofSha256=str(i)*64)
                                           for i in range(3)])
        before = deepcopy(original)
        compact, lookup = model_context.prepare(original, None, overhead=4700)
        self.assertEqual(original, before)
        self.assertLessEqual(compact["budget"]["estimatedInputTokens"], 5000)
        self.assertGreaterEqual(compact["budget"]["estimatedInputTokens"],
                                (4700 + len(model_context.compact_json(compact).encode())) // 3)
        self.assertFalse(compact["provenIdiomAnchors"])
        for table in ("full-inlineConstraints", "full-interface", "anchor-" + "2"*64):
            result = lookup(table, 0, 12)
            self.assertTrue(result["text"])
        self.assertTrue(lookup("full-interface", 0, 1)["text"].startswith("original()"))
        self.assertTrue(lookup("full-inlineConstraints", 0, 1)["next"])
        self.assertEqual(json.loads(lookup("anchor-" + "2"*64, 0, 12)["text"])["key"], "2")

    def test_unrelated_cluster_survives_an_unavailable_callback(self):
        api = '__attribute__((visibility("hidden"))) int callback(int x)'
        header = api + ";\ntypedef int (*Fn)(int);\nFn take(void);\nint independent(int x);"
        definitions = dict(callback=api + " {return x;}", take="Fn take(void) {return callback;}",
                           independent="int independent(int x) {return x*11;}")
        self.compile(header + "\n" + "\n".join(definitions.values()), language="c")

        def reply(request):
            if request["phase"] == "interface":
                return dict(source=header)
            key = request["functions"][0]["name"]
            body = api + " {return unresolved;}" if key == "callback" else definitions[key]
            return dict(definitions=[dict(symbol=key, source=body)])

        self.serve(reply)
        work, events = self.execute(passed=False)
        graph = dependency_graph.read(work)
        self.assertTrue(any(e["from"] == "func:callback" and e["to"] == "func:take"
                            and e["kind"] == "function-address" for e in graph["edges"]))
        ledger = read_json(work / "delivery/boundaries.json")
        self.assertFalse(ledger["wholeLibrary"] or ledger["replay"]["network"])
        self.assertEqual((ledger["exact"], ledger["total"]), (1, 3))
        subset, = [r for r in events if r["event"] == "partial-build"]
        self.assertEqual(subset["withheld"], ["callback", "take"])
        self.assertEqual(subset["functions"], ["independent"])
        self.assertFalse((work / "candidate.zip").is_file())
        self.assertNotIn("firstNonPlaceholderLink", run_metrics.read(work)["milestones"])

    def test_anchors_expire_on_configuration_original_file_and_version_changes(self):
        self.compile("""
        __attribute__((visibility("hidden"),noinline)) int left(int n) {return 3*n;}
        int right(int x) {return left(x)+1;}
        """, language="c")
        facts = dependency_graph.build(self.path)
        file = facts["entities"]["func:left"]["tu"]
        source = {file: b"int left(int a) {return a*3;}"}
        ref = dict(file=file, sha256=project_layout.versions(source)[file], span=[0, len(source[file])])
        index = graph_objects.Anchors(self.root, facts)
        checks = dict(left=dict(status="OBJECT_PROVEN", file=file, objectComparisonSha256="1"*64))
        for i, change in enumerate(("header", "flags", "other-object", "source")):
            version = run_metrics.identity([i, source[file].decode()])
            index.refresh(version, checks, {"left": ref}, source, {file: "2"*64}, "3"*64, {file: "4"*64})
            item, = index.select(["right"], source, version)
            self.assertEqual(item["originalSha256"], digest(self.path))
            self.assertTrue(item["readOnly"])
            new_source = dict(source)
            new_version = run_metrics.identity([i, change])
            if change == "source":
                new_source[file] += b"\n"
                new_version = version
            self.assertEqual(index.select(["right"], new_source, new_version), [])
            self.assertFalse(index.items)
        index.refresh("other", dict(left=dict(status="PENDING")), {"left": ref}, source, {}, "", {})
        self.assertFalse(index.items)
        index.refresh(version, checks, {"left": ref}, source, {file: "2"*64}, "3"*64, {file: "4"*64})
        index.suspend({"right"}, "affected-closure")
        self.assertEqual(len(index.select(["right"], source, version)), 1)
        index.suspend({"left"}, "affected-closure")
        self.assertFalse(index.select(["right"], source, version))

    def test_shared_raii_bodies_are_requested_once_after_the_declaration_probe(self):
        namespace = "namespace task { struct Guard {int* slot; Guard(int*); ~Guard();}; }"
        first = 'extern "C" int read_and_call(int* p)'
        second = 'extern "C" int guarded(int* q)'
        preamble = 'extern "C" int event(int);\n' + first + ";\n" + second + ";"
        definitions = {
            "constructor": "inline task::Guard::Guard(int *p) :slot(p) { *p += 3; }",
            "destructor": "inline task::Guard::~Guard() { *slot -= 3; }",
            "read_and_call": first + " {task::Guard scope(p); return event(*p);}",
            "guarded": second + " {task::Guard scope(q); return event(*q+5);}",
        }
        self.compile(namespace + "\n" + preamble + "\n" + "\n".join(definitions.values()))

        def reply(request):
            if request["action"] == "interface":
                return dict(source=preamble)
            record, = request["functions"]
            key = record.get("role", record["name"])
            return dict(definitions=[dict(symbol=record["name"], source=definitions[key])])

        self.serve(reply)
        work, events = self.execute()
        inline = [r for r in self.sent if r["action"] == "shared-inline"]
        self.assertEqual(sorted(r["functions"][0]["role"] for r in inline), ["constructor", "destructor"])
        self.assertTrue(all(r["action"] == "definitions" for r in self.sent[3:]))
        for request in self.sent[3:]:
            cleanups = [n for n in request["inlineConstraints"] if n["role"] == "destructor"]
            self.assertTrue(any(i["scopeTree"]["groups"] for n in cleanups for i in n["instances"]))
        records = lines(work / "cluster-ledger.jsonl")
        self.assertTrue(all(not row["proven"] for row in records if row["action"] != "definitions"))
        self.assertTrue(all(not r["placeholders"] for r in records))
        self.assertEqual(read_json(work / "delivery/boundaries.json")["total"], 2)
        self.assertEqual(sum(e["event"] == "skeleton-passed" for e in events), 1)

    def test_target_compiler_fixits_only_allow_same_source_system_header_insertions(self):
        import diagnostics
        log = dict(stderr='\n'.join((
            'fix-it:"src/a.c":{2:1-2:1}:"#include <stddef.h>\\n"',
            'fix-it:"src/a.c":{3:1-4:5}:"#include <stdint.h>\\n"',
            'fix-it:"src/b.c":{3:1-3:1}:"#include <time.h>\\n"',
            'fix-it:"src/a.c":{1:1-1:1}:"#include <../local.h>\\n"',
            'fix-it:"src/a.c":{1:1-1:1}:"int forged;\\n"',
            'fix-it:"src/a.c":{1:1-1:1}:"#include <limits.h>\\n int other;\\n"')))
        self.assertEqual(diagnostics.include_fixes(log, "src/a.c", "c"), ["stddef.h"])

    def test_named_c_linkage_hides_two_wrong_parameter_abis_until_target_probe(self):
        source = "struct Point { int value; };"
        correct = 'extern "C" int get(Point x);\nextern "C" int delta(Point y);'
        wrong = 'extern "C" int get(Point *p);\nextern "C" int delta(Point *q);'
        bodies = dict(get='extern "C" int get(Point x){return x.value;}',
                      delta='extern "C" int delta(Point y){return y.value + 4;}')
        self.compile(source + "\n" + correct + "\n" + "\n".join(bodies.values()))

        def reply(request):
            if request["action"] == "interface":
                return dict(source=wrong)
            if request["action"] == "repair-interface":
                return dict(source=correct)
            key = request["functions"][0]["name"]
            return dict(definitions=[dict(symbol=key, source=bodies[key])])

        self.serve(reply)
        work, _ = self.execute()
        self.assertEqual([r["action"] for r in self.sent],
                         ["interface", "repair-interface", "definitions", "definitions"])
        rejected, corrected = lines(work / "abi-probes.jsonl")
        self.assertEqual({r["key"] for r in rejected["errors"] if r["kind"] == "function-abi"},
                         {"get", "delta"})
        self.assertTrue(corrected["ok"])
        self.assertNotEqual(rejected["version"], corrected["version"])
        self.assertEqual(self.sent[1]["feedback"]["primary"]["reason"], "abi-probe")

    def test_dependency_stub_replacement_invalidates_inputs_and_republishes_after_clean(self):
        headers = {"a": "int b(int); int a(int);", "b": "int a(int); int b(int);"}
        body = {"a": "int a(int x){return x ? b(x-1)+1 : 0;}",
                "b": "int b(int x){return x ? a(x-1)+2 : 0;}"}
        for key in body:
            subprocess.run([toolchains.host_clang(), "--target=x86_64-linux-gnu", "-O2", "-fPIC",
                            "-x", "c", "-c", "-", "-o", key + ".o"], cwd=self.root,
                           input=headers[key] + body[key], text=True, check=True)
        for key, dep in (("a", None), ("b", "a"), ("a", "b")):
            name = key + ".so"
            dependency = [self.path.parent / (dep + ".so")] if dep else []
            subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "-soname", name, key + ".o", *dependency,
                            "-o", self.path.parent / name], cwd=self.root, check=True)

        def reply(request):
            key = request["functions"][0]["name"]
            if request["phase"] == "interface":
                return dict(source=headers[key])
            return dict(definitions=[dict(symbol=key, source=body[key])])

        self.serve(reply)
        ws = Workspace(self.path.parent, self.root / "cycle")
        runner = Runner(ws)
        self.addCleanup(runner.lock.close)
        ws.create_batch(dict(name="cycle", start=True, libs=list(ws.library.paths)))
        with patch("forensics.stages.KUNA", self.root / "no-decompiler"):
            runner.work(until_empty=True)
        jobs = ws.store.summaries()
        self.assertFalse(self.errors)
        self.assertEqual([j["state"] for j in jobs], ["passed", "passed"], jobs)
        relinked = []
        for job in jobs:
            work = runner.root / job["id"]
            events = lines(work / "schedule.jsonl")
            self.assertTrue(read_json(work / "clean/independent.json")["exact"])
            self.assertEqual({v["origin"] for v in read_json(work / "dependency-provenance.json").values()},
                             {"rebuilt"})
            if any(r["event"] == "dependency-relink" for r in events):
                relinked.append(work)
                links = [o for o in dependency_graph.read(work)["observations"] if o["kind"] == "linked"]
                self.assertEqual(len(links), 2)
                self.assertNotEqual(links[0]["inputVersion"], links[-1]["inputVersion"])
                self.assertEqual(links[0]["files"], links[-1]["files"])
                self.assertNotEqual(links[0]["target"], links[-1]["target"])
                self.assertEqual([r["event"] for r in events][-2:], ["selected", "delivery"])
        self.assertTrue(relinked)

    def test_member_evidence_tracks_this_and_canonical_template_field_declarations(self):
        from synthesis import declarations
        tu = dict(source="unit.cpp", language="c++")
        for alias, arg, local in [("using Cell = Slot<int>;", "a", ""),
                                  ("typedef Slot<int> Cell;", "input", ""),
                                  ("using View = Slot<int>; using Cell = View;", "renamed", "int unused;")]:
            text = f"""
                template<class T> struct Slot {{ T value; }};
                {alias}
                struct Meter {{
                    int value;
                    int diff(Cell *{arg}) const {{ {local} return value - {arg}->value; }}
                }};
                int read(Cell *p) {{return p->value;}}
                int other(Slot<short> *p) {{return p->value;}}
            """
            (self.root / tu["source"]).write_text(text)
            index = declarations.index(self.root, {tu["source"]: text.encode()}, tu, toolchains.HOST)
            groups = {rows[0]["name"]: index["members"].get(k) for k, rows in index["functions"].items()}
            by_arg = {r["argument"]: r for r in groups["diff"]}
            self.assertEqual((by_arg[0]["owner"], by_arg[1]["owner"]), ("Meter", "Slot"))
            self.assertEqual(by_arg[1]["declaration"], groups["read"][0]["declaration"])
            self.assertNotEqual(by_arg[1]["declaration"], groups["other"][0]["declaration"])

    def test_unknown_exported_storage_cannot_cover_an_undeclared_identifier(self):
        body = "int current(void){return total + 1;}"
        self.compile("int total;\n" + body, language="c")
        header = "int current(void);\nint total;\n"

        def reply(request):
            if request["action"] == "interface":
                return dict(source=header + "int guessed_state;")
            if request["action"] == "repair-interface":
                self.assertEqual(request["feedback"]["primary"]["reason"], "unsubstantiated-global")
                return dict(source=header)
            return dict(definitions=[dict(symbol="current", source=body)])

        self.serve(reply)
        work, _ = self.execute()
        self.assertEqual(run_metrics.read(work)["milestones"]["firstInterfaceDeviation"]["generatedConsumers"], 0)
        first = lines(work / "cluster-ledger.jsonl")[0]
        self.assertEqual(first["action"], "repair-interface")
        self.assertEqual(set(first["declaration"]["globals"]), {"total"})

    def test_pending_offline_dependency_does_not_block_ready_cxx_siblings(self):
        source = """
        extern "C" __attribute__((noinline)) int missing(int x){return x + 3;}
        extern "C" int dependent(int x){return missing(x) * x;}
        namespace arithmetic { using Count = unsigned; Count leaf(Count value) { return value + 9; } }
        """
        self.compile(source)
        leaf, = [u["name"] for u in elf_verify.inspect(self.path)["units"] if u["name"].startswith("_Z")]
        work, schedule = self.execute(passed=False, evidence={
            "dependent": "int dependent(int renamed){return missing(renamed) * renamed;}",
            leaf: "arithmetic::Count arithmetic::leaf(arithmetic::Count input){int unrelated; return input + 9;}"})
        facts = dependency_graph.read(work)
        pending = facts["pendingFunctions"]
        self.assertEqual(set(pending), {"func:missing"})
        self.assertEqual(pending["func:missing"]["status"], "PENDING")
        self.assertEqual(pending["func:missing"]["reason"], "offline-body-unavailable")
        self.assertEqual(facts["declarationStates"]["missing"]["status"], "confirmed")
        self.assertEqual(facts["declarationStates"]["missing"]["implementation"], "pending")
        self.assertEqual([set(e["functions"]) for e in schedule if e["event"] == "interface"],
                         [{leaf, "dependent"}])
        self.assertTrue(any(r["kind"] == "function-abi" and r["ok"] and r["key"] == leaf
                            for batch in lines(work / "abi-probes.jsonl") for r in batch["checks"]))
        delivered = read_json(work / "delivery/boundaries.json")
        self.assertEqual((delivered["exact"], delivered["total"]), (1, 3))
        self.assertFalse(delivered["replay"]["network"])
        self.assertFalse((work / "candidate.zip").exists())
        self.assertEqual(run_metrics.read(work)["modelCalls"], 0)

    def compile_units(self, files):
        objects = []
        for name, source in files.items():
            (self.root / name).write_text(source)
            objects.append(name + ".o")
            subprocess.run([toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2", "-g",
                            "-fno-inline", "-c", name, "-o", objects[-1]], cwd=self.root, check=True)
        subprocess.run([toolchains.ZIG, "ld.lld", "-shared", *objects, "-o", self.path], cwd=self.root, check=True)

    def test_cross_tu_shared_declarations_remain_complete_when_prototypes_are_partitioned(self):
        self.compile_units({
            "provider.c": "struct Cell {int i;}; int fetch(const struct Cell *p) {return p->i;}",
            "caller.cpp": """
                struct Cell {int i;};
                extern "C" int fetch(const Cell *);
                extern "C" int invoke(const Cell *h, int k){return fetch(h) + k;}
            """,
        })
        work, _ = self.execute(evidence={
            "fetch": "int fetch(const struct Cell *item) {return item->i;}",
            "invoke": "int invoke(const Cell *p, int n) {return fetch(p) + n;}"})
        self.assertEqual(dependency_graph.read(work)["pendingFunctions"], {})
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 2)
        self.assertEqual(run_metrics.read(work)["modelCalls"], 0)

    def test_offline_bad_prototype_and_its_cross_tu_callers_are_retracted_before_definitions(self):
        self.compile_units({
            "caller.cpp": """
                extern "C" int invalid(int);
                extern "C" int user(int x){return invalid(x) + 7;}
                extern "C" int consumer(int x){return user(x) - 2;}
                extern "C" int first(int x){return x * 3;}
            """,
            "provider.cpp": """
                extern "C" int invalid(int x){return x + 1;}
                extern "C" __attribute__((visibility("hidden"))) int second(int x){return x - 3;}
            """,
        })
        work, events = self.execute(passed=False, evidence={
            "invalid": "int invalid(UnknownType x) {return x + 1;}",
            "user": "int user(int j){return invalid(j) + 7;}",
            "consumer": "int consumer(int arg){return user(arg) - 2;}",
            "first": "int first(int x){return x * 3;}", "second": "int second(int n){return n - 3;}"})
        pending = dependency_graph.read(work)["pendingFunctions"]
        self.assertEqual(set(pending), {"func:invalid", "func:user", "func:consumer"})
        self.assertEqual({r["root"] for r in pending.values()}, {"invalid"})
        self.assertTrue(any(e["event"] == "interface-withdrawn" for e in events))
        self.assertEqual({k for e in events if e["event"] == "cluster-start" for k in e["functions"]},
                         {"first", "second"})
        ledger = read_json(work / "delivery/boundaries.json")
        self.assertEqual((ledger["exact"], ledger["total"]), (2, 5), ledger.get("error"))
        for path in (work / "attempt-1/src").rglob("*.cpp"):
            self.assertNotIn("UnknownType", path.read_text())
        self.assertFalse((work / "candidate.zip").exists())
        self.assertEqual(run_metrics.read(work)["modelCalls"], 0)

    def test_offline_inline_origin_and_unavailable_declaration_share_a_pending_root(self):
        self.compile("""
        extern "C" int item(int x) {return x + 5;}
        extern "C" int use(int x) {return item(x) * x;}
        extern "C" int peer(int x) {return x + 15;}
        """)
        work, _ = self.execute(passed=False, evidence={
            "use": "int use(int x){return item(x) * x;}", "peer": "int peer(int y){return y + 15;}"})
        facts = dependency_graph.read(work)
        user = facts["pendingFunctions"]["func:use"]
        self.assertEqual(user["root"], "item")
        self.assertEqual(user["kind"], "inline")
        self.assertEqual(facts["entities"][user["provider"]]["declaration"],
                         facts["entities"]["func:item"]["signature"]["declaration"])
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 1)

    def test_linkage_and_abi_rejections_leave_the_third_definition_active(self):
        self.compile("""
        namespace ops {
        int one(int a) {return a + 1;}
        int two(int a) {return a * a;}
        int three(int a) {return a * 7;}
        }
        """)
        units = elf_verify.inspect(self.path)["units"]
        a, b, c = [u["name"] for u in sorted(units, key=lambda u: u["address"])]
        work, _ = self.execute(passed=False, evidence={
            a: "int ops::one(float value){return value + 1;}",
            b: "long long ops::two(int j){return j*j;}",
            c: "int ops::three(int x){return x * 7;}"})
        pending = dependency_graph.read(work)["pendingFunctions"]
        self.assertEqual({r["key"]: r["detail"] for r in pending.values()},
                         {a: "interface-identity", b: "abi-probe"})
        ledger = read_json(work / "delivery/boundaries.json")
        self.assertEqual({f["key"] for f in ledger["functions"] if f["status"] == "EXACT_OBJECT"}, {c})

    def test_header_only_measurement_is_never_a_skeleton_or_a_proof(self):
        self.compile("struct Row {int value;}; int read(Row x) {return x.value;}")
        self.errors = []
        work, events = self.execute(passed=False)
        self.assertEqual(read_json(work / "report.json")["status"], "blocked")
        pending, = dependency_graph.read(work)["pendingFunctions"].values()
        self.assertEqual((pending["status"], pending["reason"]), ("PENDING", "offline-body-unavailable"))
        self.assertTrue(any(e["event"] == "header-measurement" and e["ok"] for e in events))
        self.assertFalse(any(e["event"] in {"object-check", "linked", "skeleton-passed"} for e in events))
        log, = lines(work / "abi-probes.jsonl")
        self.assertTrue(any(c["kind"] == "sizeof" and c["ok"] for c in log["checks"]))
        self.assertEqual(run_metrics.read(work)["modelCalls"], 0)
        self.assertFalse(list(work.glob("*.zip")))

    def test_clang_lifetime_declaration_covers_deleting_entry_only_when_virtual(self):
        from synthesis import declarations
        tu = dict(source="unit.cpp", language="c++")
        interface = "struct Value {int n; Value(int); ~Value();};\n"
        bodies = "Value::Value(int x) : n(x) {}\nValue::~Value(){n = 0;}\n"

        def parse(contents):
            (self.root / tu["source"]).write_text(contents)
            return declarations.index(self.root, {tu["source"]: contents.encode()}, tu, toolchains.HOST)

        for virtual in (False, True):
            decl = interface.replace("~Value()", "virtual ~Value()") if virtual else interface
            header, compiled = parse(decl), parse(decl + bodies)
            names = {"ctor" + v: "_ZN5ValueC" + v + "Ei" for v in ("1", "2")}
            names.update({"dtor" + v: "_ZN5ValueD" + v + "Ev" for v in ("1", "2")})
            if virtual:
                names["deleting"] = "_ZN5ValueD0Ev"
            graph = dict(entities={"func:" + k: dict(name=s) for k, s in names.items()}, edges=[])
            declarations.check_interface(header, graph, names, language="c++")
            declarations.check_bodies(compiled, graph, names)
            self.assertTrue(all(declarations.signatures(compiled, set(names.values())).values()))
            with self.assertRaisesRegex(ValueError, "unrequested implementation"):
                declarations.check_interface(compiled, graph, names, language="c++")
            if not virtual:
                graph["entities"]["func:deleting"] = dict(name="_ZN5ValueD0Ev")
                with self.assertRaisesRegex(ValueError, "incorrectly linked"):
                    declarations.check_interface(header, graph, ["deleting"], language="c++")
                with self.assertRaisesRegex(ValueError, "ELF definition"):
                    declarations.check_bodies(compiled, graph, ["deleting"])

    def test_nested_by_value_use_can_precede_its_owner_in_dwarf(self):
        import source_batches

        for alias, member, arg, unrelated in (("", "Owner::Part", "x", ""),
                ("using Piece = Owner::Part;", "Piece", "value", ""),
                ("typedef Owner::Part Piece;", "Piece", "renamed", "int unused;")):
            self.compile(f"""
                namespace scope {{
                    struct Owner {{ struct Part {{ int head; }}; Part *slot; }};
                    {alias}
                    struct User {{ {member} data; }};
                    int consume(User {arg}) {{ {unrelated} return {arg}.data.head; }}
                    int keep(Owner *p) {{ return p->slot->head; }}
                }}""")
            check, _, files, tu, manifest = self.probe()
            header = files[tu["header"]].decode()
            self.assertLess(header.index(" Owner {"), header.index(" User {"))
            self.assertFalse(source_batches.parse(header, "c++").has_error)
            self.assertIn("static_assert(sizeof(struct Part)", header)
            self.assertIn("scope::Owner::Part", {o["name"] for o in manifest["types"]})
            result = check()
            self.assertTrue(result["ok"], result["errors"])


    def test_worker_restart_reuses_only_identical_requests_and_remeasures_objects(self):
        from synthesis.graph_requests import Requests

        leaf = '__attribute__((noinline,visibility("hidden"))) int increment(int x)'
        entry = "int total(int n)"
        header = leaf + ";\n" + entry + ";\n"
        functions = dict(increment=leaf + "{return x+5;}", total=entry + "{return increment(n)+8;}")
        self.compile(header + "\n".join(functions.values()), language="c")

        def reply(request):
            if request["phase"] == "interface":
                return dict(source=header)
            key = request["functions"][0]["name"]
            return dict(definitions=[dict(symbol=key, source=functions[key])])

        self.serve(reply)
        ws = Workspace(self.path.parent, self.root / "job")
        runner = Runner(ws)
        self.addCleanup(runner.lock.close)
        ws.create_batch(dict(name="offline", start=True, libs=list(ws.library.paths)))

        class Interrupted(BaseException):
            pass

        request_body = Requests.bodies

        def interrupt_before_parent(instance, snapshot, file, keys, *args, **kwargs):
            if "total" in keys:
                raise Interrupted
            return request_body(instance, snapshot, file, keys, *args, **kwargs)

        with patch("forensics.stages.KUNA", self.root / "no-decompiler"):
            with patch.object(Requests, "bodies", interrupt_before_parent), self.assertRaises(Interrupted):
                runner.work(until_empty=True)
            runner.lock.close()
            self.assertEqual(len(self.sent), 2)
            restart = Runner(ws)
            self.addCleanup(restart.lock.close)
            restart.work(until_empty=True)
        job, = ws.store.summaries()
        work = restart.root / job["id"]
        self.assertFalse(self.errors)
        self.assertEqual(job["state"], "passed", job["reason"])
        self.assertTrue(read_json(work / "clean/independent.json")["exact"])
        events = lines(work / "schedule.jsonl")
        self.assertTrue(any(e["event"] == "resume" for e in events))
        leaf_checks = [e for e in events if e["event"] == "object-check" and e["functions"] == ["increment"]]
        self.assertEqual(len(leaf_checks), 2)
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(run_metrics.read(work)["modelCalls"], 3)
        self.assertEqual(sum(e["event"] == "checkpoint-hit" for e in events), 2)
        self.assertLess(leaf_checks[0]["revision"], leaf_checks[1]["revision"])
        self.assertEqual(self.sent[-1]["provenIdiomAnchors"][0]["inputVersion"], leaf_checks[1]["inputVersion"])


    def test_boolean_bitfield_write_uses_truth_of_whole_input_and_preserves_neighbors(self):
        for alias, arg, local in [("using Flag = bool;", "x", ""),
                                  ("typedef bool Flag;", "data", ""),
                                  ("using Raw = bool; using Flag = Raw;", "item", "int unused;")]:
            self.compile(f"""
                {alias}
                struct Attributes {{ unsigned id; unsigned left:3; Flag enabled:1; unsigned right:28; }};
                bool get(Attributes {arg}) {{ {local} return {arg}.enabled; }}
            """)
            check, graph, files, tu, _ = self.probe()
            result = check()
            self.assertTrue(result["ok"], result["errors"])
            field, = [c for c in result["checks"] if c.get("field") == "enabled"]
            self.assertTrue(field["boolean"] and field["preservedSurroundingBits"])
            self.assertEqual(field["writeMask"], "0x8")
            # Equal storage, different semantics: 2 must become true, not zero.
            altered = dict(files)
            altered[tu["header"]] = altered[tu["header"]].replace(b"bool enabled", b"unsigned enabled")
            self.assertNotEqual(files, altered)
            bad = check(graph, altered)
            self.assertTrue(any("wrong bits" in e["error"] for e in bad["errors"]))


    def test_long_target_log_keeps_first_conflict_and_related_declaration(self):
        import diagnostics
        from stage_runtime import execute
        code = "int same(int);\ndouble same(double);\n" + "\n".join(
            f"int value_{i} = missing_{i};" for i in range(240))
        (self.root / "broken.c").write_text(code)
        log = execute([toolchains.host_clang(), "-ferror-limit=0", "-fsyntax-only", "broken.c"], self.root)
        self.assertNotEqual(log["code"], 0)
        self.assertLessEqual(len(log["stderr"]), 8000)
        self.assertLessEqual(len(log["diagnosticStart"]), 8192)
        self.assertNotIn("conflicting types", log["stderr"])
        failure = diagnostics.build_failure([log], {"broken.c": code.encode()}, "c", [])
        self.assertIn("conflicting types", failure["error"])
        data = diagnostics.compiler_diagnostics(log, ["same"], imports={"missing_0"}, globals_={"missing_1"})
        self.assertEqual(data["primary"]["reason"], "declaration-conflict")
        self.assertEqual(data["primary"]["line"], 2)
        self.assertEqual(data["primary"]["related"][0]["line"], 1)
        self.assertEqual(data["affected"], ["same"])
        self.assertEqual([v["reason"] for v in data["additional"][:3]],
                         ["missing-import", "missing-data-definition", "unresolved-identifier"])


    def test_nested_header_keeps_layout_assertions_in_a_partial_delivery(self):
        layout = "struct Owner {struct Pair {int x, y;}; Pair data;};"
        api = 'extern "C" int value(Owner *p)'
        signature = 'extern "C" int other(int n)'
        header = api + ";\n" + signature + ";"
        body = api + "{return p->data.y;}"
        self.compile(layout + "\n" + body + "\n" + signature + "{return n+7;}")

        def reply(request):
            if request["phase"] == "interface":
                return dict(source=header)
            symbol = request["functions"][0]["name"]
            text = body if symbol == "value" else signature + "{return n+missing;}"
            return dict(definitions=[dict(symbol=symbol, source=text)])

        self.serve(reply)
        work, events = self.execute(passed=False)
        self.assertEqual(read_json(work / "report.json")["status"], "partial")
        self.assertTrue(any(r["event"] == "partial-build" for r in events))
        boundary = read_json(work / "delivery/boundaries.json")
        self.assertFalse(boundary.get("error"), boundary.get("error"))
        self.assertEqual([r["name"] for r in boundary["functions"] if r["status"] == "EXACT_OBJECT"], ["value"])
        self.assertFalse(boundary["replay"]["network"])
        self.assertFalse((work / "candidate.zip").exists())


    def test_cross_tu_inline_header_has_one_body_and_separate_caller_proofs(self):
        helper = "namespace util { inline int bump(unsigned *p){*p+=41u;return *p ^ 19u;} }"
        (self.root / "common.h").write_text(helper + "\n")
        declarations = {}
        bodies = {}
        for name, delta in (("low", 5), ("high", 9)):
            declarations[name] = f'extern "C" int {name}(unsigned *x)'
            bodies[name] = declarations[name] + f"{{return util::bump(x)*{delta};}}"
            (self.root / (name + ".cpp")).write_text('#include "common.h"\n' + bodies[name] + "\n")
            subprocess.run([toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2",
                            "-g", "-gdwarf-5", "-fstandalone-debug", "-c", name + ".cpp"],
                           cwd=self.root, check=True)
        subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "low.o", "high.o", "-o", self.path],
                       cwd=self.root, check=True)

        def reply(request):
            row, = request["functions"]
            name = row["name"]
            if request["phase"] == "interface":
                self.assertFalse(request["sharedInlineDefinitions"])
                declaration, = request["sharedInlineDeclarations"]
                self.assertEqual(declaration["qualified"], "util::bump")
                return dict(source="namespace util { inline int bump(unsigned *); }\n" + declarations[name] + ";")
            if request["action"] == "shared-inline":
                return dict(definitions=[dict(symbol=name, source=helper)])
            self.assertIn("return *p ^ 19u", request["translationUnit"]["typeDeclarations"])
            return dict(definitions=[dict(symbol=name, source=bodies[name])])

        self.serve(reply)
        work, events = self.execute()
        shared = [r for r in events if r["event"] == "inline-header"]
        self.assertEqual([s["reused"] for s in shared], [False, True])
        self.assertEqual(len({r["provider"] for r in shared}), 2)
        self.assertEqual(len({r["sha256"] for r in shared}), 1)
        self.assertEqual(sum(r["action"] == "shared-inline" for r in self.sent), 1)
        src = project_layout.draft(work / "attempt-1")
        self.assertEqual([name for name, text in src.items() if helper.encode() in text], [shared[0]["header"]])
        for event in shared:
            self.assertIn(Path(event["header"]).name.encode(), src[event["file"]])
        final = [r for r in lines(work / "cluster-ledger.jsonl") if r["action"] == "definitions"][-1]
        self.assertEqual(final["proven"], ["high", "low"])
        self.assertEqual(len(final["objects"]), 2)
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 2)

        evidence = read_json(work / "function-evidence.json")
        for field, changed in [("fileMD5", None), ("fileMD5", "00"*16), ("external", False), ("line", 987)]:
            variant = deepcopy(evidence)
            first = next(iter(variant["inlineDefinitions"].values()))
            first[field] = changed
            plan = elf_verify.inspect(self.path)["translationUnits"]
            manifests = {tu["source"]: {} for tu in plan}
            project_layout.shared_inline_headers(plan, manifests, variant)
            self.assertTrue(all("sharedInlines" not in m for m in manifests.values()))
