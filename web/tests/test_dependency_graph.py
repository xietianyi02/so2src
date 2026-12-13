"""Exercise the fact extractor on compiler output, not decompiler spellings."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import dependency_graph as graph
import elf_verify
from executor import Runner
import function_evidence
import run_metrics
import toolchains


class Facts(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.elf = self.root / "original.so"

    def compile(self, files, *args, debug=True):
        objects = []
        for name, text in files.items():
            src = self.root / name
            src.write_text(text)
            command = [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2", *args]
            if debug:
                command.extend(["-g", "-gdwarf-5"])
            subprocess.run([*command, "-c", name, "-o", name + ".o"], check=True, cwd=self.root)
            objects.append(name + ".o")
        subprocess.run([toolchains.ZIG, "ld.lld", "-shared", *objects, "-o", self.elf],
                       check=True, cwd=self.root)
        return self.load()

    def load(self, **opts):
        value = graph.build(self.elf, **opts)
        self.assertFalse([e for e in value["unresolved"] if e["reason"] == "dwarf-incomplete"])
        for edge in value["edges"]:
            self.assertTrue(set(("from", "to", "kind", "requires", "evidenceRef",
                                 "confidence", "revision")) <= edge.keys())
            self.assertTrue(edge["evidenceRef"]["artifact"])
            for end in ("from", "to"):
                self.assertIn(edge[end], value["entities"])
        return value

    def test_public_header_index_checks_nested_enum_alias_and_failed_exports(self):
        import project_layout
        from synthesis import abi_probe
        producer = self.root / "build/include/c++/old"
        target = self.root / "target/include/c++/current"
        for root, member in ((producer, "int"), (target, "long long")):
            (root / "bits").mkdir(parents=True)
            (root / "transport").write_text("#include <bits/transport_parts.h>\n")
            (root / "bits/transport_parts.h").write_text("""
                namespace std {
                enum _State : unsigned { ready = 1 };
                typedef _State Status;
                struct Port {
                  struct Key { unsigned value; };
                  using Id = Key;
                private:
                  struct Private { int n; };
                  Private local;
                };
                struct Changed { """ + member + """ field; };
                }
                namespace __gnu_cxx { struct _Node { int x; }; }
            """)
            (root / "bits/unpublished.h").write_text("namespace std { struct Opaque { int n; }; }")
        source = """
        #include <transport>
        #include <bits/unpublished.h>
        std::Status status;
        std::Port port;
        std::Port::Id token;
        std::Changed value;
        __gnu_cxx::_Node node;
        std::Opaque unused;
        extern "C" unsigned fetch(std::Port::Key item) { return item.value; }
        """
        self.compile({"unit.cpp": source}, "-I" + str(producer), "-fstandalone-debug",
                     "-fno-eliminate-unused-debug-types")
        info = elf_verify.inspect(self.elf)
        plan = info["translationUnits"]
        tu, = plan
        profile = dict(toolchains.HOST, targetIncludeRoots=[str(target)])
        manifest = project_layout.target_layout(plan, self.elf, profile)[tu["source"]]
        self.assertIn("#include <transport>", tu["headerText"])
        self.assertNotIn("namespace std", tu["headerText"])
        self.assertNotIn("bits/", tu["headerText"])
        verified = {r["qualified"]: r for r in manifest["systemTypes"]}
        for key in ("std::_State", "std::Status", "std::Port::Key", "std::Port::Id", "__gnu_cxx::_Node"):
            self.assertEqual(verified[key]["header"], "transport")
            self.assertEqual(verified[key]["declarationHeader"]["match"], "target-relative")
        unproven = {r["qualified"]: r for r in manifest["unprovenSystemTypes"]}
        self.assertIn("target-sizeof", unproven["std::Changed"]["diagnostic"])
        self.assertIn("private", unproven["std::Port::Private"]["diagnostic"])
        self.assertEqual(unproven["std::Opaque"]["reason"], "no-public-header")
        self.assertTrue(manifest["headerProbes"][-1]["ok"])
        value = graph.build(self.elf, info, profile=profile, declarations={tu["source"]: manifest})
        self.assertTrue(any(r["reason"] == "unproven-system-type" for r in value["unresolved"]))
        tu["initializersOnly"] = True
        result = abi_probe.measure(Runner.__new__(Runner), self.root, project_layout.snapshot(plan, [""]),
                                   tu, plan, profile, ["-I" + str(target)], value, manifest["types"])
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual({c["kind"] for c in result["checks"] if c["name"] == "std::_State"},
                         {"sizeof", "alignof"})

    def test_recursive_declarations_and_pointer_ring_are_not_hard_scc(self):
        value = self.compile({"recursive.c": """
struct A { struct B *b; int i; };
struct B { struct A *a; int j; };
struct Inside { int field; };
struct Container { struct Inside value; struct A link; };
__attribute__((noinline, visibility("hidden"))) int odd(int);
__attribute__((noinline, visibility("hidden"))) int even(int n) { return n ? odd(n-1) + 1 : 1; }
int odd(int n) { return n ? even(n-1) - 2 : 0; }
__attribute__((noinline, visibility("hidden"))) int self(int n) { return n > 0 ? n * self(n-1) : 1; }
int read_value(struct Container c, struct B *b) { return even(c.value.field) + self(b->j); }
"""}, "-O0")
        nodes = value["entities"]
        names = {v.get("name"): k for k, v in nodes.items() if v.get("name")}
        edges = {(e["from"], e["to"]): e for e in value["edges"]}
        for a, b in (("odd", "even"), ("even", "odd"), ("self", "self")):
            e = edges[names[a], names[b]]
            self.assertEqual((e["requires"], e["hard"], e["confidence"]), ("signature", False, "confirmed"))
        for a, b in (("A", "B"), ("B", "A"), ("B", "read_value")):
            e = edges[names[a], names[b]]
            self.assertEqual((e["requires"], e["hard"]), ("forward-declaration", False))
        for a, b in (("Inside", "Container"), ("A", "Container"), ("Container", "read_value")):
            self.assertTrue(edges[names[a], names[b]]["hard"])
            self.assertLess(value["topologicalOrder"].index(names[a]), value["topologicalOrder"].index(names[b]))
        self.assertTrue(all(len(s["members"]) == 1 for s in value["sccs"]))
        self.assertEqual(nodes[names["Container"]]["layout"], "dwarf-exact")
        self.assertTrue(nodes[names["self"]]["fde"]["size"])
        self.assertEqual(nodes[names["read_value"]]["signature"]["parameters"][0]["record"], names["Container"])

    def test_cu_local_identity_and_dynamic_binding_are_distinct(self):
        value = self.compile({"left.c": """
struct Packet { int x; };
static __attribute__((noinline)) int step(int i) {return i + 4;}
int left(struct Packet *p) {return step(p->x) + 1;}
int also_left(struct Packet *) __attribute__((alias("left")));
int shared(int i) {return i - 12;}
""", "right.c": """
struct Packet { int extra; int x; };
static __attribute__((noinline)) int step(int i) {return i - 9;}
extern int shared(int);
extern int overseas(int);
int right(struct Packet *p) {return step(p->x) + shared(p->extra);}
int tail(int n) {return overseas(n);}
"""})
        nodes = list(value["entities"].values())
        packets = [n for n in nodes if n.get("name") == "Packet"]
        self.assertEqual({n["size"] for n in packets}, {4, 8})
        self.assertEqual(len({n["cu"] for n in packets}), 2)
        self.assertTrue(any(r["reason"] == "same-name-different-layout" for r in value["conflicts"]))
        steps = [n for n in nodes if n.get("name") == "step"]
        self.assertEqual({n["tu"] for n in steps}, {"src/left.c", "src/right.c"})
        self.assertEqual(len({n["key"] for n in steps}), 2)
        self.assertTrue(any({n.get("name"), *n.get("aliases", ())} >= {"left", "also_left"} for n in nodes))
        tail, = [e for e in value["edges"] if e["from"] == "import:overseas"]
        self.assertEqual((tail["kind"], tail["evidenceRef"]["encoding"]), ("tail-jump", "plt"))
        self.assertTrue(tail["evidenceRef"]["relocation"])
        edge, = [e for e in value["edges"] if e["from"] == "func:shared"]
        self.assertEqual((edge["confidence"], edge["hard"]), ("preemptible", False))
        self.assertEqual({n["linkOrder"] for n in nodes if n.get("role") == "translation-unit"}, {0, 1})

    def test_got_vtable_candidates_and_unresolved_indirect_transfers(self):
        value = self.compile({"slots.cpp": """
struct Base { virtual int first(int); virtual int other(int); };
int Base::first(int i) { return i+1; }
int Base::other(int i) { return i+2; }
struct More : Base { int other(int) override; };
int More::other(int i) { return i+3; }
extern "C" int jump(Base *b, int x) { return b->other(x); }
extern "C" int imported(int);
extern "C" int outer(int (*fp)(int), int n) { return fp(n) + imported(n); }
"""}, "-fno-plt")
        edges = value["edges"]
        got, = [e for e in edges if e["from"] == "import:imported"]
        self.assertEqual(got["evidenceRef"]["encoding"], "got")
        self.assertTrue(got["evidenceRef"]["relocation"])
        slots = [e for e in edges if e["kind"] == "vtable-candidate"]
        self.assertEqual(len({e["from"] for e in slots}), 2)
        self.assertTrue(all(e["to"] == "func:jump" and e["evidenceRef"]["slot"] == 1 and
                            e["confidence"] == "inferred" and not e["hard"] for e in slots))
        self.assertTrue(any(e["kind"] == "base" and e["hard"] for e in edges))
        self.assertTrue({"indirect-call", "indirect-jump"} <= {e["reason"] for e in value["unresolved"]})

    def test_no_dwarf_access_is_a_lower_bound_and_revision_cannot_rewrite_fact(self):
        value = self.compile({"a.c": "int load(int *data) { return data[4] + data[0]; }"}, debug=False)
        node, = [n for n in value["entities"].values() if n["kind"] == "TypeNode"]
        self.assertEqual((node["layout"], node["minBytes"], node["size"]), ("access-lower-bound", 20, None))
        self.assertEqual(node["unknownIntervals"], [[4, 16], [20, None]])
        self.assertFalse(any(e["hard"] for e in value["edges"]))
        before = value["factsSha256"]
        graph.observe(value, "object", evidence={"source": "candidate", "file": "a.o"},
                      conflicts=[dict(reason="offset", entity=node["id"])])
        graph.save(self.root, value)
        saved = graph.read(self.root)
        self.assertEqual((saved["factsSha256"], saved["revision"], saved["conflicts"][0]["revision"]),
                         (before, 2, 2))
        saved["entities"][node["id"]]["size"] = 20
        graph.save(self.root, saved)
        with self.assertRaises(ValueError):
            graph.read(self.root)
        graph.save(self.root, value)
        self.elf.write_bytes(self.elf.read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            graph.read(self.root)

    def test_initialization_has_separate_storage_provenance_and_order(self):
        value = self.compile({"i.cpp": """
extern "C" int fresh();
int global = fresh();
extern "C" int read_back() { return global; }
"""})
        nodes = value["entities"]
        obj, = [n for n in nodes.values() if "global" in n.get("symbols", ())]
        init, = [n for n in nodes.values() if n.get("role") == "initializer"]
        self.assertEqual((obj["tu"], init["tu"], init["initArrayIndex"]), ("src/i.cpp", "src/i.cpp", 0))
        self.assertTrue(any(e["from"] == obj["id"] and e["to"] == "func:read_back"
                            and e["kind"] == "global-read" for e in value["edges"]))
        self.assertTrue(any(e["kind"] == "initialization-write" for e in value["edges"]))
        self.assertTrue(any(e["from"] == "import:fresh" and e["to"] == init["id"] for e in value["edges"]))

    def test_real_stl_and_project_raii_instances_grounded_in_pc_and_lsda(self):
        source = """
#include <vector>
#include <algorithm>
namespace app {
struct Point { int a; int b; };
struct Lifetime {
    int *value;
    __attribute__((always_inline)) Lifetime(int *p):value(p) { *p += 2; }
    __attribute__((always_inline)) ~Lifetime(){ *value -= 2; }
};
int unknown(int);
extern "C" int access(const std::vector<Point>& v, unsigned pos, int* count) {
  Lifetime g(count);
  return unknown(std::max(v[pos].b, *count));
}
}
"""
        (self.root / "stl.cpp").write_text(source)
        gcc = shutil.which("x86_64-linux-gnu-g++") or ("g++" if sys.platform == "linux" else None)
        if gcc:
            subprocess.run([gcc, "-g", "-gdwarf-4", "-O2", "-fPIC", "-shared", "-nostdlib",
                            "stl.cpp", "-o", self.elf], cwd=self.root, check=True)
            flags = subprocess.run([gcc, "-E", "-v", "-x", "c++", "-"], input="", capture_output=True,
                                   text=True, check=True).stderr
            roots = [r.strip() for r in flags.splitlines() if r.startswith(" ") and Path(r.strip()).is_dir()]
            value = self.load(profile={"targetIncludeRoots": roots})
        else:
            # Cross-target libc++ from the same pinned toolchain as ld.lld.
            include = toolchains.ZIG.parent / "lib/libcxx/include"
            subprocess.run([toolchains.ZIG, "c++", "-target", "x86_64-linux-gnu", "-g", "-gdwarf-4",
                            "-O2", "-fPIC", "-c", "stl.cpp", "-o", "stl.o"], cwd=self.root, check=True)
            subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "stl.o", "-o", self.elf],
                           cwd=self.root, check=True)
            value = self.load(profile={"targetIncludeRoots": [str(include)]})
        definitions = [n for n in value["entities"].values() if n["kind"] == "InlineNode"]
        stl = [n for n in definitions if n["origin"] == "standard-library"]
        self.assertTrue(stl)
        self.assertTrue(any(n["targetHeader"] for n in stl))
        cleanup, = [n for n in definitions if n["role"] == "destructor" and n["origin"] == "project"]
        self.assertTrue(cleanup["instances"])
        related = [e for e in value["edges"] if e["from"] == cleanup["id"]]
        self.assertTrue(all(e["hard"] and e["requires"] == "cleanup-definition" for e in related))
        self.assertTrue(any(e["evidenceRef"]["scopeTree"]["groups"] for e in related))
        info = elf_verify.inspect(self.elf)
        self.assertEqual(sum(n["kind"] == "FuncNode" and not n["external"] for n in value["entities"].values()),
                         len(info["units"]))
        if gcc:
            from forensics import target_headers
            import project_layout
            from synthesis import abi_probe
            plan = info["translationUnits"]
            with patch.dict(os.environ, SO2SRC_TOOLCHAINS=""):
                profile = target_headers.with_roots(toolchains.select(info), plan)
            manifest = project_layout.target_layout(plan, self.elf, profile)
            tu, = plan
            tu["initializersOnly"] = True
            self.assertIn("#include <vector>", tu["headerText"])
            self.assertIn("#include <algorithm>", tu["headerText"])
            self.assertNotIn("namespace std", tu["headerText"])
            declarations = manifest[tu["source"]]
            for n in stl:
                self.assertTrue(any(h["declarationHeader"] == n["targetHeader"] for h in declarations["headers"]))
            measured = abi_probe.measure(Runner.__new__(Runner), self.root, project_layout.snapshot(plan, [""]),
                     tu, plan, profile, ["-O2"], value, declarations["types"])
            self.assertTrue(measured["ok"], str(measured["errors"])[:800])
            self.assertEqual({c["kind"] for c in measured["checks"] if c["name"].startswith("std::vector<")},
                             {"sizeof", "alignof"})
        evidence = function_evidence.collect(self.elf, info["units"])
        for edge in related:
            ref = edge["evidenceRef"]
            row = evidence["inlineInstances"][ref["instance"]]
            self.assertGreater(len(row["originChain"]), 1)
            self.assertTrue(row["callChain"])
            self.assertTrue(row["callers"][ref["caller"]]["ranges"])
            self.assertIsNotNone(ref["lsda"])

    def test_tarjan_only_unmet_hard_confirmed_needs_block(self):
        nodes = {key: dict(estimatedCost=4) for key in "abcde"}
        edges = [graph.edge(a, b, "use", req, {"source": "test"}, **meta) for a, b, req, meta in (
            ("a", "b", "joint-layout", {}), ("b", "a", "complete-layout", {}),
            ("b", "c", "template-definition", {}), ("c", "b", "cleanup-definition", {"satisfied": True}),
            ("d", "e", "signature", {}), ("e", "d", "inline-definition", {"confidence": "inferred"}))]
        value = graph.condense(nodes, edges)
        self.assertEqual(value["readyQueue"][0], "a")
        self.assertEqual(value["sccs"][0]["members"], ["a", "b"])
        self.assertEqual(value["sccs"][0]["reasons"]["unblocks"], 1)
        self.assertEqual(graph.condense(nodes, edges, blocked={"b"})["blocked"], ["a", "c"])
        self.assertEqual(graph.condense(nodes, edges, satisfied={"a"})["sccs"][0]["members"], ["b"])
        self.assertEqual(graph.condense(nodes, edges, waiting={"e": 2})["readyQueue"][1], "d")
        chain = {str(i): [str(i+1)] for i in range(4000)}
        self.assertEqual(len(graph.tarjan(set(chain) | {"4000"}, chain)), 4001)
        with patch.dict(os.environ, SO2SRC_SCHEDULER="unknown"):
            with self.assertRaises(ValueError):
                graph.scheduler()

    def test_phase_accounting_deduplicates_receipts_and_measures_failed_builds(self):
        run_metrics.begin(self.root)
        log = self.root / "model-calls.jsonl"
        with self.assertRaises(ValueError):
            with run_metrics.replay_trial(self.root, "delivery", 2):
                raise ValueError("stopped")
        with run_metrics.replay_trial(self.root, "delivery", 2):
            pass
        for phase in ("definitions", "interface", "repair", "repair-interface"):
            rid = run_metrics.request_id(log, phase=phase)
            for _ in range(2):
                run_metrics.append(log, dict(requestId=rid, usage=run_metrics.token_counts(19, 3, 4)))
        for kind in ("fallback", "interfaceUnfrozen", "localTrial", "localAccepted"):
            run_metrics.record(self.root, kind)
        (self.root / "candidate.c").write_text("#define N 7\nint f(void) {return N;}\n")
        runner = Runner.__new__(Runner)
        result = runner.build_files(self.root, "", "-O2", metrics_dir=self.root, measurement_phase="local")
        self.assertFalse(result[-1]["code"], result)
        m = run_metrics.snapshot(self.root, details=True)
        self.assertEqual((m["modelCalls"], m["totalTokens"], m["uncachedInputTokens"], m["W"]), (4, 88, 60, 108))
        self.assertTrue(all(r["W"] == 27 and r["requestId"] for r in m["requests"]))
        self.assertEqual((m["schema"], m["compileTrials"], m["linkOnlyTrials"]), (2, 1, 0))
        self.assertEqual((m["fallbacks"], m["interfaceUnfrozen"], m["failedActions"]), (1, 1, 1))
        self.assertEqual(m["byPhase"]["interface"]["W"], 54)
        self.assertEqual(m["byPhase"]["isolation"]["replayTrials"], 2)
        local = m["byPhase"]["local"]
        self.assertEqual([local[k] for k in ("preprocessTrials", "compiledUnits", "successfulLinks",
                                           "localTrials", "localAccepted")], [1] * 5)
        combined = run_metrics.aggregate([dict(metrics=m)] * 2)
        self.assertEqual(combined["byPhase"]["local"]["compiledUnits"], 2)
        run_metrics.request_id(log, phase="interface")
        missing = run_metrics.snapshot(self.root, finish=True)
        self.assertIsNone(missing["W"])
        self.assertIsNone(missing["byPhase"]["interface"]["W"])
        self.assertEqual(missing["byPhase"]["repair"]["W"], 27)
