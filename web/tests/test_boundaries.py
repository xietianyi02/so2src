"""Offline delivery regressions. Each original is built independently from test C."""

import json
from pathlib import Path
import subprocess
import shutil
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import elf_verify
from executor import Runner
import project_layout
import rebuild
import source_view
import toolchains
from stage_runtime import read_json, write_json
from verifier import consumers, delivery
import verify_boundaries
import verify_candidate


class Delivery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.runner = Runner.__new__(Runner)
        self.runner.root = self.root
        self.runner.store = Mock()
        self.runner.store.detail.return_value = dict(events=[])
        self.state = dict(job="case", turn=1, language="c", status="partial", reason="test")
        self.work = self.runner.folder(self.state)
        self.original = self.work / "original.so"
        self.source = self.runner.attempt(self.state)
        self.export = self.work / "delivery"

    def build(self, folder, code, plan=()):
        folder.mkdir(parents=True)
        (folder / "candidate.c").write_text(code)
        logs = self.runner.build_files(
            folder, "", "-O2", project=plan, profile=dict(toolchains.HOST, allowUndefined=True)
        )
        self.assertEqual(logs[-1]["code"], 0, logs)

    def prepare(self, truth, draft, header=""):
        self.build(self.work / "truth", truth)
        shutil.copyfile(self.work / "truth/candidate.so", self.original)
        self.info = elf_verify.inspect(self.original)
        plan = self.info["translationUnits"]
        # Both fixtures were compiled as one TU, even when hidden symbols led to extra inferred groups.
        plan = [dict(plan[0], addresses=[u["address"] for u in self.info["units"]])]
        plan[0]["headerText"] += header
        self.build(self.source, draft, plan)
        self.src = plan[0]["source"]
        self.header = plan[0]["header"]
        self.report = elf_verify.compare_with_functions(
            self.original,
            self.source / "candidate.so",
            self.info["units"],
            object_path=self.source / "candidate.o",
        )
        self.env = self.runner.package_inputs(self.state, self.source)
        write_json(self.source / "verify.json", self.report)
        write_json(self.work / "index.json", self.info)

    def publish(self):
        status, payload = self.runner.publish(self.state)
        self.assertEqual(status["status"], "partial")
        self.assertIn("boundaries.json", payload["files"])
        return read_json(self.export / "boundaries.json")

    def prepare_cpp(self, truth, draft, *, header="", flags=()):
        self.state["language"] = "c++"
        self.src, self.header = "src/fixture.cpp", "include/fixture.h"
        definition = dict(source=self.src, header=self.header, headerText="#pragma once\n" + header,
                          language="c++", flags=list(flags), object="unit_00.o", addresses=[])
        profile = dict(toolchains.HOST, allowUndefined=True)
        for directory, text in ((self.work / "truth", truth), (self.source, draft)):
            directory.mkdir(parents=True)
            project_layout.materialize(directory, project_layout.snapshot([definition], [text]), [definition])
            logs = self.runner.build_files(directory, "", "-O2", "c++", profile=profile, project=[definition])
            self.assertEqual(logs[-1]["code"], 0, logs[-1])
            if directory != self.source:
                shutil.copyfile(directory / "candidate.so", self.original)
                self.info = elf_verify.inspect(self.original)
                definition["addresses"] = [u["address"] for u in self.info["units"]]
                self.info["translationUnits"] = [definition]
        self.report = elf_verify.compare_with_functions(self.original, self.source / "candidate.so",
                              self.info["units"], object_path=self.source / "candidate.o")
        self.env = self.runner.package_inputs(self.state, self.source)
        write_json(self.source / "verify.json", self.report)
        write_json(self.work / "index.json", self.info)

    def external_proof(self, count):
        path = self.root / "external"
        with ZipFile(self.work / "project.zip") as archive:
            archive.extractall(path)
        proc = subprocess.run([sys.executable, "-I", WEB / "verify_boundaries.py", self.original, path],
                              text=True, capture_output=True, env=self.env, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        receipt = json.loads(proc.stdout)
        self.assertIs(receipt["network"], False)
        self.assertEqual(receipt["exactObjects"], count)

    def test_preserved_header_assertions_are_built_and_checked_outside_the_package(self):
        header = """
#define REQUIRE(expr) static_assert(expr, "record layout")
struct Slot { int value; };
REQUIRE(!__is_standard_layout(struct Slot) || __builtin_offsetof(Slot, value) == 0);
"""
        code = 'extern "C" int plain(int n) { return n * 3; }'
        self.prepare_cpp(code, code, header=header)
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 1, ledger.get("error"))
        self.assertIn(header, (self.export / self.header).read_text())
        self.external_proof(1)

    def test_libclang_isolated_probe_precedes_scanning_and_checks_layout_and_version(self):
        consumers.check_abi.cache_clear()
        self.addCleanup(consumers.check_abi.cache_clear)
        receipt = consumers.check_abi()
        self.assertIn("clang version " + receipt["package"].split(".")[0] + ".", receipt["version"])
        self.assertIs(receipt, consumers.check_abi())
        with patch.object(consumers, "_version", return_value="clang version 0.0.1"):
            with self.assertRaisesRegex(RuntimeError, "major version mismatch"):
                consumers._probe_abi()
        with patch.object(consumers, "_String", consumers.Cursor), patch.object(consumers, "_version") as read:
            with self.assertRaisesRegex(RuntimeError, "structure layout"):
                consumers._probe_abi()
            read.assert_not_called()
        consumers.check_abi.cache_clear()
        with patch.object(consumers.subprocess, "run", return_value=Mock(returncode=-11, stderr="")):
            with self.assertRaisesRegex(RuntimeError, "ABI probe exited -11"):
                consumers._collect([], {}, [], [])
            with self.assertRaisesRegex(RuntimeError, "libclang scanner"):
                consumers.scan(self.root, [], {}, [], [])

    def test_libclang_failure_cannot_certify_a_candidate(self):
        self.prepare("int f(int x){return x;}", "int f(int x){return x;}")
        with patch.object(consumers, "scan", side_effect=consumers.LibClangABIError("ABI probe failed")):
            ledger = self.publish()
        self.assertEqual(ledger["candidateObjects"], 1)
        self.assertEqual(ledger["exact"], 0)
        self.assertIn("ABI probe failed", ledger["error"])
        self.assertFalse((self.export / "build-manifest.json").exists())

    def test_unproved_system_types_contract_only_live_by_value_consumers(self):
        header = ("namespace vendor { struct Item { int n; }; enum Mode:unsigned { opt }; }"
                  "using Data=vendor::Item; typedef vendor::Mode Flag;")
        code = """
extern "C" int fetch(const Data *p) { int spare; return p->n; }
extern "C" unsigned check(Flag mode) { return mode; }
extern "C" Data *pass(Data *token) { return token; }
extern "C" int other(int n) { return n + 5; }
"""
        self.prepare_cpp(code, code, header=header)
        issues = [dict(qualified="vendor::" + name, reason="no-public-header") for name in ("Item", "Mode")]
        self.info["unprovenSystemTypes"] = {self.src: issues}
        write_json(self.work / "index.json", self.info)
        ledger = self.publish()
        self.assertEqual((ledger["candidateObjects"], ledger["exact"]), (4, 2), ledger.get("error"))
        self.assertEqual({r["key"]: r["blocker"] for r in ledger["demotions"]},
                         {"fetch": "UNPROVEN_SYSTEM_TYPE", "check": "UNPROVEN_SYSTEM_TYPE"})
        self.external_proof(2)

    def test_mixed_record_demotes_only_the_layout_reader(self):
        header = "struct MDChunkLike { unsigned index; int unused() const; }; using Chunk=MDChunkLike;"
        code = ('extern "C" unsigned read(Chunk *p){int unrelated; return p->index;}\n'
                'extern "C" Chunk *pass(Chunk *token){return token;}\n'
                'extern "C" int other(int x){return x+3;}\n')
        self.prepare_cpp(code, code, header=header)
        ledger = self.publish()
        self.assertEqual((ledger["candidateObjects"], ledger["exact"]), (3, 2), ledger.get("error"))
        rows = {f["key"]: f for f in ledger["functions"]}
        self.assertEqual(rows["read"]["blocker"], "UNPROVEN_RECORD_LAYOUT")
        self.assertEqual(rows["read"]["evidence"]["type"], "MDChunkLike")
        self.assertEqual(rows["read"]["evidence"]["classification"], "DWARF_LAYOUT_UNAVAILABLE")
        self.assertEqual({k for k, v in rows.items() if v["status"] == "EXACT_OBJECT"}, {"pass", "other"})
        self.assertIn("p->index", (self.export / "unrecovered" / self.src).read_text())
        self.assertIn("struct MDChunkLike ;", (self.export / self.header).read_text())
        self.external_proof(2)

    def test_layout_consumption_and_inlined_call_chain_do_not_taint_opaque_references(self):
        code = """
struct Frame { int x; int m() const; };
using View = Frame;
struct Sized : Frame { int tag; };
struct Outer { Frame value; };
template<class T> struct Cell { T v; };
static inline int inner(View *p){ return p->x; }
extern "C" int reader(View *p){ return inner(p); }
extern "C" int value(View arg){ return arg.x; }
extern "C" int nested(Outer o){ return o.value.x; }
extern "C" int base(Sized *s){return s->tag;}
extern "C" int size(){return sizeof(View);}
extern "C" int align(){return alignof(View);}
extern "C" int instance(Cell<Frame> *c){return c->v.x;}
extern "C" const View &pass(const View &arg){ return arg; }
extern "C" unsigned pointer_bytes(){return sizeof(View*);}
"""
        self.prepare_cpp(code, code)
        ledger = self.publish()
        self.assertNotIn("error", ledger)
        rows = {f["key"]: f for f in ledger["functions"]}
        for k in ("reader", "value", "nested", "base", "size", "align", "instance"):
            self.assertEqual(rows[k].get("blocker"), "UNPROVEN_RECORD_LAYOUT", k)
        self.assertEqual({k for k, r in rows.items() if r["status"] == "EXACT_OBJECT"}, {"pass", "pointer_bytes"})
        self.assertIn("call", [item["kind"] for item in rows["reader"]["evidence"]["uses"]])
        self.external_proof(2)

    def test_contradictory_dwarf_offset_does_not_hide_other_proven_records(self):
        code = """
struct Left { int prefix; int value; int check(); };
struct Right { int value; int check(); };
extern "C" int first(Left *s){return s->prefix;}
extern "C" int second(Right *s){return s->value;}
extern "C" Left *opaque(Left *p){return p;}
"""
        # The draft reads the right bytes under a contradicted member name.
        draft = code.replace("int prefix; int value;", "int value; int prefix;").replace("s->prefix", "s->value")
        self.prepare_cpp(code, draft, flags=["-g", "-fstandalone-debug"])
        ledger = self.publish()
        self.assertEqual((ledger["candidateObjects"], ledger["exact"]), (3, 2), ledger.get("error"))
        cause, = ledger["demotions"]
        self.assertEqual((cause["type"], cause["classification"]), ("Left", "RECORD_LAYOUT_CONFLICT"))
        self.assertEqual([p["type"] for p in ledger["memory"]["provenRecords"]], ["Right"])
        self.assertIn("DWARF size", (self.export / self.src).read_text())
        self.external_proof(2)

    def test_nested_record_requires_all_leaf_offsets_even_for_identical_code(self):
        truth = """
struct Frame { struct Slot { int left; int right; }; Slot value; };
extern "C" int read(Frame *p){return p->value.right;}
extern "C" Frame *opaque(Frame *p){return p;}
"""
        draft = truth.replace("int left; int right;", "int right; int left;").replace("value.right", "value.left")
        self.prepare_cpp(truth, draft, flags=["-g", "-fstandalone-debug"])
        ledger = self.publish()
        self.assertEqual((ledger["candidateObjects"], ledger["exact"]), (2, 1), ledger.get("error"))
        cause, = ledger["demotions"]
        self.assertEqual((cause["key"], cause["classification"]), ("read", "RECORD_LAYOUT_CONFLICT"))
        self.assertEqual(ledger["memory"]["unprovenRecords"][0]["conflict"], "Frame::Slot")
        self.external_proof(1)

    def test_nested_record_rejects_layout_without_original_debug(self):
        code = """
struct Frame { struct Slot { int left; int right; }; Slot value; };
extern "C" int read(Frame *p){return p->value.right;}
extern "C" Frame *opaque(Frame *p){return p;}
"""
        self.prepare_cpp(code, code)
        ledger = self.publish()
        self.assertEqual((ledger["candidateObjects"], ledger["exact"]), (2, 1), ledger.get("error"))
        cause, = ledger["demotions"]
        self.assertEqual((cause["key"], cause["classification"]), ("read", "DWARF_LAYOUT_UNAVAILABLE"))
        self.external_proof(1)

    def test_constant_folded_size_does_not_certify_a_conflicting_nested_type(self):
        truth = """
struct Frame { struct Slot { int left; int right; }; Slot value; };
extern "C" unsigned extent(){return sizeof(Frame);}
extern "C" Frame *opaque(Frame *p){return p;}
"""
        draft = truth.replace("int left; int right;", "int right; int left;")
        self.prepare_cpp(truth, draft, flags=["-g", "-fstandalone-debug", "-fno-eliminate-unused-debug-types"])
        ledger = self.publish()
        self.assertEqual((ledger["candidateObjects"], ledger["exact"]), (2, 1), ledger.get("error"))
        cause, = ledger["demotions"]
        self.assertEqual((cause["key"], cause["type"], cause["classification"]),
                         ("extent", "Frame", "RECORD_LAYOUT_CONFLICT"))
        self.assertIn("size-or-alignment", [e["kind"] for e in cause["uses"]])
        self.external_proof(1)

    def test_nested_layout_probe_uses_canonical_types_and_complete_scopes(self):
        truth = """
namespace ns {struct Frame { struct Slot { int left; int right; }; Slot value; };}
extern "C" int read(ns::Frame *p){return p->value.right;}
extern "C" int direct(ns::Frame::Slot *p){return p->left;}
"""
        draft = truth.replace("int left; int right;", "typedef int Scalar; Scalar left; Scalar right;")
        draft = draft.replace("Slot value;", "using Cell=Slot; Cell value;")
        draft = draft.replace("*p){return p", "*frame){int unused; return frame")
        self.prepare_cpp(truth, draft, flags=["-g", "-fstandalone-debug"])
        ledger = self.publish()
        self.assertEqual((ledger["candidateObjects"], ledger["exact"]), (2, 2), ledger.get("error"))
        rows = {r["type"]: r for r in ledger["memory"]["provenRecords"]}
        self.assertEqual(set(rows), {"ns::Frame", "ns::Frame::Slot"})
        self.assertEqual(set(rows["ns::Frame"]["measured"]), set(rows))
        self.assertIn("nested record layout", (self.export / self.src).read_text())
        self.external_proof(2)

    def test_dynamic_global_storage_is_independently_verified(self):
        template = """
extern "C" int compute(int);
namespace { struct Owner { Owner(); }; Owner hidden; }
extern "C" { int exposed = compute(%d); }
struct Pool { static int signal; };
int Pool::signal = compute(11);
static int sink;
static int assignment = (sink = 3, 0);
extern "C" int take(){ return exposed; }
extern "C" int signal_value(){return Pool::signal;}
extern "C" int pure(int n){return n*5;}
"""
        self.prepare_cpp(template % 1, template % 9)
        claims = {"take", "pure", "signal_value"}
        with self.assertRaisesRegex(ValueError, "未隔离"):
            verify_boundaries.audit(self.original, self.source, self.info["units"], claims, partial=True)
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 3, ledger.get("error"))
        self.assertEqual(ledger["loadTraps"], ["unit_00.o"])
        self.assertEqual({item["symbol"] for item in ledger["preservedStorage"]},
                         {"exposed", "_ZN4Pool6signalE"})
        for item in ledger["preservedStorage"]:
            self.assertTrue(item["delivered"]["zero"])
            # Removing unused definitions can move a symbol inside .bss.
            # Its ABI and every retained relocation must remain verifiable.
            for field in ("binding", "visibility", "alignment", "size", "section", "zero"):
                self.assertEqual(item["candidateObject"][field], item["deliveredObject"][field])
        official = (self.export / self.src).read_text()
        self.assertIn("__builtin_trap", official)
        self.assertNotIn("sink = 3", official)
        self.assertNotIn("compute(9)", official)
        reference = (self.export / ("unrecovered/" + self.src + ".init.cpp")).read_text()
        for original in ("compute(9)", "Owner hidden", "sink = 3"):
            self.assertIn(original, reference)
        with TemporaryDirectory() as out:
            verify_boundaries.replay(self.export, Path(out), self.env)
            verify_boundaries.require_load_traps(Path(out), ledger["loadTraps"])
            from obj_verify import object_images
            with object_images(self.original, Path(out) / "candidate.o", self.info["units"]) as (_, images):
                self.assertFalse(any(n.startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init"))
                                     for obj, _ in images for n in obj.functions))
        self.external_proof(3)

    def test_nontrivial_live_global_demotes_only_consumers(self):
        text = ('struct State { State(int); int field; }; State state(%d);'
                'extern "C" int read(){return state.field;} extern "C" int unrelated(){return 19;}')
        # Prove the layout independently so the next blocker is specifically
        # the storage/constructor contract, not the absence of debug data.
        self.prepare_cpp(text % 3, text % 6, flags=["-g", "-fstandalone-debug"])
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 1, ledger.get("error"))
        rows = {row["key"]: row for row in ledger["functions"]}
        self.assertEqual(rows["read"]["blocker"], "UNPROVEN_GLOBAL_STORAGE")
        self.assertIn("State", [r["type"] for r in ledger["memory"]["provenRecords"]])
        self.assertEqual(rows["unrelated"]["status"], "EXACT_OBJECT")
        self.external_proof(1)

    def test_defaulted_and_deleted_special_members_are_not_bodies(self):
        text = """
struct Value {
    Value() = default;
    Value(const Value&) = delete;
    ~Value() = default;
    int n;
};
extern "C" Value *kept(Value *v) { return v; }
extern "C" int other() { return %d; }
"""
        self.prepare_cpp(text % 2, text % 4)
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 1, ledger.get("error"))
        self.assertIn("~Value() = default;", (self.export / self.src).read_text())
        self.external_proof(1)

    def test_mixed_layout_can_be_consumed_without_an_argument_load(self):
        code = """
struct Step { int x; int check(); };
struct Inner { int x; int check(); };
struct Outer { Inner r; };
struct Member { int x; int check(); };
struct Element { int x; int check(); };
struct Container { Element e; };
extern Member record;
typedef Step Entry;
using Alias = Entry;
extern "C" Alias *advance(Alias *p){int scratch; return p + 1;}
extern "C" unsigned size(){return sizeof(Outer);}
extern "C" int load(){return record.x;}
extern "C" unsigned alignment(){return alignof(Container);}
extern "C" Entry *pass(Entry *other){return other;}
extern "C" Step *slot(Step **p, int i){return p[i+1];}
"""
        self.prepare_cpp(code, code)
        ledger = self.publish()
        self.assertNotIn("error", ledger)
        rows = {r["name"]: r for r in ledger["functions"]}
        for fn, record in (("advance", "Step"), ("size", "Inner"), ("load", "Member"), ("alignment", "Element")):
            self.assertEqual(rows[fn].get("blocker"), "UNPROVEN_RECORD_LAYOUT", fn)
            self.assertEqual(rows[fn]["evidence"]["type"], record)
        self.assertEqual(rows["pass"]["status"], "EXACT_OBJECT")
        self.assertEqual(rows["slot"]["status"], "EXACT_OBJECT")
        self.external_proof(2)

    def test_lazy_local_storage_stays_with_its_owner(self):
        text = """
extern "C" int choose(int);
namespace { int global = choose(%d); }
extern "C" int read_once(){ static int once = choose(19); return once; }
extern "C" int keep(){return 7;}
"""
        self.prepare_cpp(text % 1, text % 3)
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 2, ledger.get("error"))
        var, = ledger["functionStatics"]
        self.assertEqual(var["owners"], ["read_once"])
        self.assertIn("choose(19)", (self.export / self.src).read_text())
        self.assertNotIn("choose(3)", (self.export / self.src).read_text())
        self.external_proof(2)

    def test_only_initializer_helpers_move_and_assignment_storage_survives(self):
        template = """
using Value = int;
extern "C" Value get(Value);
__attribute__((noinline)) static Value setup(Value n) { return get(n) + 11; }
namespace { volatile Value inside = setup(%d); }
extern "C" { Value assigned; }
static const Value side = (assigned = 17, 0);
extern "C" Value read_inside(){ return inside; }
extern "C" Value read_assigned(){ return assigned; }
extern "C" Value unrelated(Value n){ return n+3; }
"""
        self.prepare_cpp(template % 1, template % 5)
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 3, ledger.get("error"))
        self.assertEqual({r["key"] for r in ledger["functions"] if r["status"] == "EXACT_OBJECT"},
                         {"read_inside", "read_assigned", "unrelated"})
        self.assertEqual(len(ledger["preservedStorage"]), 2)
        assigned = next(v for v in ledger["preservedStorage"] if v["symbol"] == "assigned")
        self.assertTrue(any(e["kind"] == "write" for e in assigned["originalEffects"]))
        excerpt = (self.export / ("unrecovered/" + self.src + ".init.cpp")).read_text()
        self.assertIn("get(n) + 11", excerpt)
        self.assertNotIn("get(n) + 11", (self.export / self.src).read_text())
        self.assertIn("assigned = 17", excerpt)
        self.external_proof(3)
        ledger["preservedStorage"][0]["size"] += 1
        write_json(self.export / "boundaries.json", ledger)
        with self.assertRaisesRegex(ValueError, "存储"):
            verify_boundaries.verify(self.original, self.export, self.env)

    def test_destructor_registration_is_removed_with_its_private_object(self):
        text = """
extern "C" void finish(int);
extern "C" { void *__dso_handle; }
struct Cleanup { ~Cleanup(); };
namespace { Cleanup instance; }
extern "C" int other(int x){return x+1;}
"""
        self.prepare_cpp(text, text)
        # Test the contract for a nominated subset, even with an otherwise
        # identical draft. The isolated build may never claim the startup.
        for row in self.report["units"]:
            if row.get("name", "").startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init")):
                row["object_exact"] = False
        write_json(self.source / "verify.json", self.report)
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 1, ledger.get("error"))
        entry, = ledger["isolatedObjects"]
        self.assertIn("-Wexit-time-destructors", entry["evidence"])
        self.assertTrue(ledger["initializers"][self.src]["calls"])
        self.assertTrue(ledger["initializers"][self.src]["registrations"])
        self.assertTrue(any(e["kind"] == "exit-registration" for e in entry["originalEffects"]))
        self.external_proof(1)

    def test_identical_record_names_have_independent_layout_closures(self):
        text = """
namespace Left { struct Node { int a; int m(); }; }
namespace Right { struct Node { int b; }; }
using Input = Left::Node;
extern "C" int first(Input *p){return p->a;}
extern "C" int second(Right::Node *q){return q->b;}
extern "C" Input *opaque(Input *object){int unused; return object;}
"""
        self.prepare_cpp(text, text)
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 2, ledger.get("error"))
        row, = ledger["demotions"]
        self.assertEqual((row["key"], row["type"]), ("first", "Left::Node"))
        self.external_proof(2)

    def test_one_initializer_in_a_shared_declaration(self):
        text = ('extern "C" int seed(int); using Number=int; '
                'Number a=seed(%d), constant=42, b=seed(9);'
                'extern "C" int retained(){return b;} extern "C" int independent(){return 3;}')
        self.prepare_cpp(text % 1, text % 7)
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 2, ledger.get("error"))
        code = (self.export / self.src).read_text()
        self.assertIn("constant=42", code)
        self.assertIn("b = {}", code)
        self.assertNotIn("a=seed", code)
        self.external_proof(2)

    def prepare_two_tus(self, *, shared=""):
        self.state["language"] = "c++"
        sources = ["src/a.cpp", "src/b.cpp"]
        plan = [dict(source=src, header=f"include/{i}.h", headerText="#pragma once\n",
                     language="c++", flags=[], object=f"unit_{i:02d}.o", addresses=[])
                for i, src in enumerate(sources)]
        if shared:
            for tu in plan:
                tu["headerText"] += '#include "shared.hpp"\n'
                tu["extraHeaders"] = {"include/shared.hpp": shared}
        first = ('extern "C" int choose(int); extern int field; '
                 'int fixed=choose(4); extern "C" int upper(){return field;}')
        second = 'extern "C" int choose(int); int field=choose(%d); extern "C" int lower(){return 3;}'
        for directory, value in ((self.work / "truth", 7), (self.source, 9)):
            directory.mkdir(parents=True)
            project_layout.materialize(directory, project_layout.snapshot(plan, [first, second % value]), plan)
            logs = self.runner.build_files(directory, "", "-O2", "c++",
                                           profile=dict(toolchains.HOST, allowUndefined=True), project=plan)
            self.assertEqual(logs[-1]["code"], 0, logs[-1])
            if directory != self.source:
                shutil.copyfile(directory / "candidate.so", self.original)
                self.info = elf_verify.inspect(self.original)
                for unit in self.info["units"]:
                    is_a = unit["name"] == "upper" or unit["name"].endswith("_a.cpp")
                    plan[0 if is_a else 1]["addresses"].append(unit["address"])
                self.info["translationUnits"] = plan
        self.report = elf_verify.compare_with_functions(self.original, self.source / "candidate.so",
                              self.info["units"], object_path=self.source / "candidate.o")
        self.env = self.runner.package_inputs(self.state, self.source)
        write_json(self.source / "verify.json", self.report)
        write_json(self.work / "index.json", self.info)
        return sources

    def test_cross_tu_storage_and_claimed_initializer_are_independent(self):
        sources = self.prepare_two_tus()
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 3, ledger.get("error"))
        self.assertEqual(ledger["loadTraps"], ["unit_01.o"])
        self.assertEqual((self.export / sources[0]).read_bytes(), (self.source / sources[0]).read_bytes())
        storage, = ledger["preservedStorage"]
        self.assertEqual((storage["symbol"], list(storage["users"])), ("field", ["upper"]))
        self.external_proof(3)

    def test_shared_internal_initializers_retract_only_the_coupled_entries(self):
        self.prepare_two_tus(shared='extern "C" int choose(int); static int shared=choose(8);\n')
        ledger = self.publish()
        self.assertNotIn("error", ledger)
        self.assertEqual({r["name"] for r in ledger["functions"] if r["status"] == "EXACT_OBJECT"},
                         {"upper", "lower"})
        self.assertEqual(ledger["loadTraps"], ["unit_00.o", "unit_01.o"])
        self.assertEqual([d["blocker"] for d in ledger["demotions"]], ["INSEPARABLE_INITIALIZERS"])
        self.assertNotIn("choose(8)", (self.export / "include/shared.hpp").read_text())
        self.external_proof(2)

    def test_layout_and_initialization_evidence_is_spelling_invariant(self):
        plan = [dict(language="c++", source="src/x.cpp", header="include/x.h", headerText="#pragma once\n",
                     flags=[], object="unit_00.o", addresses=[1, 2, 3])]
        units = [dict(name=n, address=i) for i, n in enumerate(("use", "opaque", "read"), 1)]
        for record, scalar, param, extra in (("Record", "int", "x", ""),
                ("Alias", "Number", "x", ""), ("Alias", "Number", "message", ""),
                ("Alias", "Number", "message", "int scratch;")):
            code = ('struct Record {int field; int method();}; typedef Record T; using Alias=T;'
                    'using Integer=int; typedef Integer Number; int init();'
                    f'{scalar} item=init();'
                    f'extern "C" int use({record} *{param}){{{extra} return {param}->field;}}'
                    f'extern "C" {record} *opaque({record} *{param}){{{extra} return {param};}}'
                    f'extern "C" {scalar} read(){{{extra} return item;}}')
            shot = project_layout.snapshot(plan, [code])
            project_layout.materialize(self.root, shot, plan)
            facts = consumers.scan(self.root, shot, toolchains.HOST, units, plan)
            uid, = facts["records"]
            self.assertEqual(set(consumers.users(facts, uid)), {"use"})
            var, = facts["globals"].values()
            self.assertTrue(var["dynamic"])
            self.assertEqual(set(consumers.users(facts, var["id"])), {"read"})

    def test_storage_rewrites_survive_aliases_renames_and_interleaved_locals(self):
        lines = ['extern "C" int sample(int); typedef int Number; using Alias = Number;']
        variants = (("int", "arg", ""), ("Alias", "arg", ""), ("Number", "x", ""), ("Alias", "n", "int extra;"))
        expected = set()
        for i, (typ, arg, extra) in enumerate(variants):
            lines += [f'extern "C" {{ {typ} item{i} = sample(0); }}',
                      f'extern "C" {typ} get{i}({typ} {arg}) {{ {extra} return item{i} + {arg}; }}']
            expected.add(f"item{i}")
        text = "\n".join(lines)
        self.prepare_cpp(text, text.replace("sample(0)", "sample(3)"))
        ledger = self.publish()
        self.assertEqual({e["symbol"] for e in ledger["preservedStorage"]}, expected)
        self.assertTrue(all(e["size"] == e["align"] == 4 for e in ledger["preservedStorage"]))
        self.assertNotIn("sample(3)", (self.export / self.src).read_text())
        self.external_proof(len(expected))

    def test_spoofed_trap_with_side_effect_always_rejected(self):
        text = """
volatile int flag;
extern "C" { __attribute__((constructor)) static void startup(){flag=1; __builtin_trap();} }
extern "C" int okay(){return 2;}
"""
        self.prepare_cpp(text, text)
        with self.assertRaisesRegex(ValueError, "未隔离"):
            verify_boundaries.audit(self.original, self.source, self.info["units"], {"okay"}, partial=True)
        with self.assertRaisesRegex(ValueError, "陷阱"):
            verify_boundaries.require_load_traps(self.source, ["unit_00.o"])

    def test_complete_candidate_is_separate_and_proofs_are_recomputed(self):
        left = "int inc(int x) {return x+1;}\n"
        self.prepare(left + "int check(){return 3;}", left + "int check(){return 87;}")
        self.publish()
        self.assertIn("__builtin_trap", (self.export / self.src).read_text())
        archive = self.work / "candidate.zip"
        source = self.work / "full"
        with ZipFile(archive) as z:
            self.assertFalse(any(n.endswith((".o", ".so")) for n in z.namelist()))
            self.assertIn("return 87", z.read(self.src).decode())
            z.extractall(source)
        summary = verify_candidate.verify(self.original, source, self.env)
        self.assertEqual((summary["exact"], summary["total"], summary["wholeLibrary"]), (1, 2, False))
        ledger = source_view.browse(archive, None)["boundaries"]
        self.assertEqual(ledger["mode"], "candidate")
        dest = self.root / "exports" / "copy"
        dest.mkdir(parents=True)
        shutil.copyfile(source / "boundaries.json", dest / "boundaries.json")
        related, = source_view.related_candidates(self.root, self.work)
        self.assertEqual(related["matched"], summary["matchedInstructions"])
        write_json(dest / "boundaries.json", dict(ledger, originalSha256="0" * 64))
        self.assertFalse(list(source_view.related_candidates(self.root, self.work)))
        self.assertCountEqual([f["status"] for f in ledger["functions"]], ["CANDIDATE_OBJECT", "UNRECOVERED"])
        with self.assertRaises(ValueError):
            verify_boundaries.verify(self.original, source, self.env)
        path = source / "boundaries.json"
        forged = read_json(path)
        for row in forged["functions"]:
            row["status"] = "CANDIDATE_OBJECT"
        write_json(path, forged)
        with self.assertRaisesRegex(ValueError, "函数证明"):
            verify_candidate.verify(self.original, source, self.env)

    def test_mixed_export_no_dwarf_isolation_prefix_and_replay(self):
        prefix = "struct Record { int first; int unknown; };\n"
        left = "int read_field(struct Record *p){return p->first;}\n"
        self.prepare(
            prefix + left + "int tail(struct Record *p){return ((int*)p)[8];}",
            prefix + left + "int tail(struct Record *p){return 77777;}",
        )
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 1, ledger.get("error"))
        official = (self.export / self.src).read_text()
        self.assertIn("return p->first", official)
        self.assertIn("__builtin_trap()", official)
        self.assertNotIn("77777", official)
        self.assertNotIn("int unknown", official)
        self.assertIn("opaque_4[32]", official)
        self.assertIn("__builtin_offsetof(struct Record, first) == 0", official)
        self.assertIn("77777", (self.source / self.src).read_text())
        self.assertIn("77777", (self.export / "unrecovered" / self.src).read_text())
        self.assertEqual(ledger["memory"]["scanned"], 2)
        self.assertEqual(ledger["memory"]["views"][0]["spans"][-1]["unrecovered"], ["tail"])
        self.assertIn("[32, 36) UNRECOVERED", (self.export / "include/so2src_boundaries.h").read_text())
        self.assertEqual(read_json(self.export / "differences.json")["tail"]["object_exact"], False)
        with ZipFile(self.work / "project.zip") as z:
            self.assertNotIn("candidate.so", z.namelist())
            self.assertEqual(z.read(self.src).decode(), official)
            self.assertFalse(
                any(n.startswith("unrecovered/") for n in json.loads(z.read("build-manifest.json"))["inputs"])
            )
        (self.export / "unrecovered" / self.src).write_text("#error NEVER BUILD THIS")
        self.assertEqual(verify_boundaries.verify(self.original, self.export, self.env)["exactObjects"], 1)
        (self.export / self.src).write_text("int stolen;")
        with self.assertRaisesRegex(ValueError, "摘要"):
            verify_boundaries.verify(self.original, self.export, self.env)

    def test_changed_reference_rejected_even_with_refreshed_hashes(self):
        code = "extern int one(void), two(void); int f(void){return one();} int other(void){return 1;}"
        self.prepare(code, code.replace("return 1;", "return 2;"))
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 1, ledger.get("error"))
        path = self.export / self.src
        path.write_text(path.read_text().replace("return one();", "return two();"))
        manifest = self.export / "build-manifest.json"
        spec = read_json(manifest)
        spec["inputs"][self.src] = rebuild.digest(path)
        write_json(manifest, spec)
        ledger["manifestSha256"] = rebuild.digest(manifest)
        write_json(self.export / "boundaries.json", ledger)
        with self.assertRaisesRegex(ValueError, "重定位"):
            verify_boundaries.verify(self.original, self.export, self.env)

    def test_last_user_trapped_inline_definitions_reproved_from_the_package(self):
        header = """
typedef int Input;
using Value = Input;
inline __attribute__((noinline)) int increment(int);
struct Scale { inline __attribute__((noinline)) int twice(int) const; };
"""
        truth = """
int increment(int x) { return x + 1; }
int Scale::twice(int n) const { return n * 2; }
extern "C" int consume(const Scale *p, int v) { return increment(v) + p->twice(v) + 9; }
extern "C" int other(int n) { return n - 3; }
"""
        draft = truth.replace("int x) { return x", "Value renamed) { int spare; return renamed").replace("+ 9", "+ 7")
        self.prepare_cpp(truth, draft, header=header)
        ledger = self.publish()
        self.assertEqual((ledger["candidateObjects"], ledger["exact"]), (3, 3), ledger.get("error"))
        initial, retry = ledger["isolationRounds"]
        self.assertEqual(initial["proved"], ["other"])
        self.assertEqual(set(retry["retainInline"]), set(retry["proved"]) - {"other"})
        self.assertEqual(len(retry["retainInline"]), 2)
        self.assertNotIn("consume", retry["proved"])
        self.external_proof(3)

    def test_failed_inline_emission_retry_cannot_publish_stale_proofs(self):
        code = """
inline __attribute__((noinline)) int convert(int x) { return x * 5; }
extern "C" int caller(int n) { return convert(n) + 9; }
extern "C" int stable(int n) { return n - 1; }
"""
        self.prepare_cpp(code, code.replace("+ 9", "+ 3"))

        def fail_retry(folder, target, env):
            if "__attribute__((used))" in (folder / self.src).read_text():
                raise ValueError("emission failed")
            return verify_boundaries.replay(folder, target, env)

        with patch.object(delivery, "replay", side_effect=fail_retry):
            ledger = self.publish()
        self.assertEqual(ledger["retentionFailures"][0]["error"], "emission failed")
        self.assertEqual(ledger["isolationRounds"][-1]["selected"], ["stable"])
        self.assertNotIn("__attribute__((used))", (self.export / self.src).read_text())
        self.external_proof(1)

    def test_inlined_caller_demoted_after_isolation(self):
        attr = '__attribute__((visibility("hidden"))) '
        self.prepare(
            attr + "int base(int x){return x+1;} int next(int x){return x+9;}",
            attr + "int base(int x){return x+9;} int next(int x){return base(x);}",
        )
        self.assertTrue(next(u for u in self.report["units"] if u["name"] == "next")["object_exact"])
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 0)
        self.assertEqual(
            next(r for r in ledger["functions"] if r["key"] == "next")["blocker"], "OBJECT_REPLAY_MISMATCH"
        )
        self.assertNotIn("return", (self.export / self.src).read_text())

    def test_isolation_failure_never_releases_candidate_sources(self):
        code = "int f(void){return 12345;} int bad(void){return 3;}"
        self.prepare(code, code.replace("return 3;", "return 4;"), "static inline int maybe(void){return 59999;}")
        with patch.object(delivery, "replay", side_effect=ValueError("拒绝复建")):
            ledger = self.publish()
        self.assertEqual((ledger["exact"], ledger["error"]), (0, "拒绝复建"))
        self.assertFalse((self.export / "build-manifest.json").exists())
        self.assertTrue((self.export / self.src).read_text().startswith("#error"))
        self.assertIn("59999", (self.export / "unrecovered" / self.header).read_text())

    def test_header_and_unknown_implementations_are_removed(self):
        code = "int f(void){return 2;} int g(void){return 7;}"
        self.prepare(
            code,
            code.replace("return 7;", "return 8;") + " static int helper(void){return 693;}",
            "static inline int maybe(void){return 59999;}",
        )
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 1, ledger.get("error"))
        self.assertNotIn("59999", (self.export / self.header).read_text())
        self.assertNotIn("693", (self.export / self.src).read_text())
        self.assertIn("59999", (self.export / "unrecovered" / self.header).read_text())
        self.assertIn("693", (self.export / "unrecovered" / self.src).read_text())

    def test_unlisted_object_body_and_forged_claim_are_rejected(self):
        code = "int f(void){return 1;} int g(void){return 2;}"
        self.prepare(code, code.replace("return 2;", "return 9;"))
        with self.assertRaisesRegex(ValueError, "未隔离"):
            verify_boundaries.audit(self.original, self.source, self.info["units"], {"f"}, partial=True)
        ledger = self.publish()
        proof = next(u["proof"] for u in ledger["functions"] if u["key"] == "f")
        for row in ledger["functions"]:
            row.update(status="EXACT_OBJECT", proof=proof)
        ledger["exact"] = 2
        write_json(self.export / "boundaries.json", ledger)
        with self.assertRaisesRegex(ValueError, "复验失败"):
            verify_boundaries.verify(self.original, self.export, self.env)

    def test_complete_library_keeps_reproducible_sources(self):
        code = "int f(int x){return x*17;}"
        self.prepare(code, code)
        result = delivery.export(
            self.original, self.source, self.export, self.info, self.report, self.env, whole=True
        )
        self.assertTrue(result["wholeLibrary"])
        self.assertEqual(result["exact"], 1)
        self.assertEqual((self.export / self.src).read_bytes(), (self.source / self.src).read_bytes())
        self.assertIn("include/so2src_boundaries.h", (self.export / "CMakeLists.txt").read_text())
        self.assertEqual(verify_boundaries.verify(self.original, self.export, self.env)["exactObjects"], 1)

    def test_whole_library_navigation_survives_uneditable_definitions(self):
        code = "int scale(int x){return x*17;}"
        self.prepare(code, code)
        with patch("verifier.delivery.isolate.index", side_effect=ValueError("non-editable")):
            delivery.export(self.original, self.source, self.export, self.info, self.report, self.env, whole=True)
        row, = read_json(self.export / "boundaries.json")["functions"]
        self.assertEqual(row["file"], self.src)
        self.assertEqual((self.export / row["file"]).read_text().splitlines()[row["line"]-1], code)
        self.assertEqual(verify_boundaries.verify(self.original, self.export, self.env)["exactObjects"], 1)
        with patch("elf_verify.load_data_checks", return_value={"compatible": False}):
            with self.assertRaisesRegex(ValueError, "装载数据"):
                verify_boundaries.verify(self.original, self.export, self.env)
        with patch("elf_verify.dynamic_contract", side_effect=[{"abi": 1}, {"abi": 2}]):
            with self.assertRaisesRegex(ValueError, "动态接口"):
                verify_boundaries.verify(self.original, self.export, self.env)

    def test_related_archives_require_matching_whole_replay(self):
        digest, rebuilt = "1" * 64, "2" * 64
        self.work.mkdir(parents=True, exist_ok=True)
        write_json(self.work / "index.json", dict(sha256=digest))
        dest = self.root / "exports" / "verified"
        partial = dest.with_name("draft")
        dest.mkdir(parents=True)
        partial.mkdir()
        (dest / "src").mkdir()
        (dest / "src/x.c").write_text("int f(){return 2;}")
        write_json(partial / "boundaries.json", dict(originalSha256=digest, mode="candidate",
                                                    matchedInstructions=1, originalInstructions=3))
        write_json(dest / "boundaries.json", dict(wholeLibrary=True, originalSha256=digest,
                                                 replay=dict(sha256=rebuilt, network=False)))
        proof = dict(exact=True, executableMappingsEqual=True, boundariesConfirmed=True, originalSha256=digest,
                     rebuiltSha256=rebuilt, matchedInstructions=3, originalInstructions=3, rebuiltInstructions=3)
        target = dest / "independent.json"
        def related():
            return [r["name"] for r in source_view.related_candidates(self.root, self.work)]
        write_json(target, proof)
        self.assertEqual(related(), ["verified", "draft"])
        self.assertEqual(source_view.browse(dest)["boundaries"]["matchedInstructions"], 3)
        for change in (dict(exact=False), dict(rebuiltSha256=digest), dict(originalSha256=rebuilt),
                       dict(rebuiltInstructions=4), dict(boundariesConfirmed=False)):
            write_json(target, dict(proof, **change))
            self.assertEqual(related(), ["draft"])
            row = source_view.browse(dest)["boundaries"]
            self.assertNotIn("matchedInstructions", row)
            self.assertFalse(row["wholeLibrary"])
            self.assertTrue(row["proofMismatch"])
        write_json(dest / "boundaries.json", dict(wholeLibrary=True, originalSha256=digest,
                                                 replay=dict(sha256=rebuilt, network=True)))
        write_json(target, proof)
        self.assertEqual(related(), ["draft"])
        write_json(dest / "boundaries.json", dict(wholeLibrary=True, originalSha256=digest,
                                                 replay=dict(sha256=rebuilt, network=False)))
        target.unlink()
        write_json(self.root / "proof.json", proof)
        target.symlink_to(self.root / "proof.json")
        self.assertEqual(related(), ["draft"])

    def test_source_browser_only_lists_allowed_files_without_extraction(self):
        archive = self.root / "project.zip"
        code = '/* 中文 */ const char *label = "<script>";\n'
        with ZipFile(archive, "w") as z:
            for name in [
                "src/x.c",
                "include/a.h",
                "unrecovered/src/x.c",
                "report.json",
                "foo.so",
                "../escape.c",
                "src/../../x.h",
                "unrecovered/../private.h",
                "src\\file.h",
            ]:
                z.writestr(name, code)
        tree = source_view.browse(archive)
        self.assertEqual(tree["files"], ["include/a.h", "src/x.c", "unrecovered/src/x.c"])
        self.assertIsNone(tree["boundaries"])
        content = source_view.browse(archive, "src/x.c")
        self.assertEqual("".join(value for _, value in content["tokens"]), code)
        for name in ("report.json", "../escape.c", "foo.so", "/etc/hosts"):
            with self.assertRaises(FileNotFoundError):
                source_view.browse(archive, name)
        (self.root / "private.h").symlink_to(archive)
        (self.root / "public.c").write_text(code)
        self.assertEqual(source_view.browse(self.root)["files"], ["public.c"])


if __name__ == "__main__":
    unittest.main()
