"""S2 tests use only synthetic ELF inputs, the target frontend and disposable workspaces."""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dependency_graph
import elf_verify
import graph_fixture as fixture
import project_layout
import run_metrics
import test_boundaries as bounds
import test_m6_p1_graph as graph_test
import toolchains
import verify_boundaries
from executor import Runner
from forensics import dwarf
from stage_runtime import read_json, write_json
from synthesis import edit_scope
from verifier import consumers, opaque

VARIANTS = [("int", "arg", ""), ("Word", "arg", ""), ("int", "renamed", ""), ("int", "arg", "int unrelated;")]


class Contracts(fixture.Loopback, unittest.TestCase):
    def measure(self, text):
        self.compile(text)
        self.errors = []
        work, events = self.execute(passed=False)
        facts = dependency_graph.read(work)
        self.assertEqual(run_metrics.read(work)["modelCalls"], 0)
        self.assertFalse(any(e["event"] in ("skeleton-passed", "linked") for e in events))
        self.assertFalse((work / "project.zip").exists())
        plan = read_json(work / "declaration-plan.json")["units"]
        return work, facts, next(iter(plan.values()))

    def test_operators_variants_and_unrenderable_signature(self):
        for typ, name, noise in VARIANTS:
            with self.subTest(typ=typ, name=name, noise=noise):
                job = Contracts()
                job.setUp()
                self.addCleanup(job.doCleanups)
                work, facts, plan = job.measure(f"""
                    using Word = int;
                    struct Cell {{
                        int field;
                        Cell(int);
                        ~Cell();
                        int operator+({typ}) const &;
                        int operator+(long) const &;
                        operator bool() const;
                        int visit(int (*callback)(int)) const;
                    }};
                    Cell::Cell(int a) : field(a) {{}}
                    Cell::~Cell() {{}}
                    int Cell::operator+({typ} {name}) const & {{ {noise} return field + {name}; }}
                    int Cell::operator+(long n) const & {{return field - n;}}
                    Cell::operator bool() const {{return field != 0;}}
                    int Cell::visit(int (*cb)(int)) const {{ return cb(field); }}
                """)
                states = facts["declarationStates"]
                confirmed = [s for s in states.values() if s["status"] == "confirmed"]
                self.assertEqual(
                    {s["role"] for s in confirmed}, {"method", "constructor", "destructor"}, states
                )
                methods = [s for s in confirmed if s["role"] == "method"]
                self.assertEqual(len({r["symbol"] for r in methods}), 3, states)
                self.assertEqual(len({r["declaration"]["die"] for r in methods}), 3)
                self.assertTrue(
                    all(r["probeObjectSha256"] and r["implementation"] == "pending" for r in confirmed)
                )
                self.assertEqual(
                    [r["reason"] for r in plan["memberDeclarations"] if r["status"] == "unresolved"],
                    ["unproven-parameter-type"],
                )
                for row in states.values():
                    pending = facts["pendingFunctions"]["func:" + row["symbol"]]
                    self.assertEqual(
                        pending["reason"],
                        "offline-body-unavailable" if row in confirmed else "missing-offline-declaration",
                    )
                checks = [c for b in graph_test.lines(work / "abi-probes.jsonl") for c in b["checks"]]
                self.assertEqual(sum(c["ok"] and c["kind"] == "member-abi" for c in checks), 3)

    def test_repair_uses_elf_linked_definition_with_same_specification(self):
        target = dwarf.target

        def damaged(die):
            if (
                die.tag == "DW_TAG_formal_parameter"
                and not dwarf.attribute(die, "artificial")
                and dwarf.attribute(die.get_parent(), "declaration")
            ):
                return None
            return target(die)

        with patch.object(dwarf, "target", damaged):
            _, facts, manifest = self.measure("""
                struct Point { int n; int apply(int) const; };
                int Point::apply(int value) const {return n + value;}
            """)
            (state,) = facts["declarationStates"].values()
            self.assertEqual(state["status"], "confirmed", manifest)
            self.assertEqual(state["revision"], "elf-linked-concrete-signature")
            self.assertNotEqual(state["signatureDie"], state["declaration"]["die"])
            info = elf_verify.inspect(self.path)
            with patch("project_layout._definitions", return_value={}):
                units = project_layout.target_layout(
                    info["translationUnits"], self.path, dict(toolchains.HOST, language="c++")
                )
                (method,) = next(iter(units.values()))["memberDeclarations"]
                self.assertEqual(method["status"], "unresolved")

    def test_forward_tag_selects_specialization_without_claiming_a_tag_layout(self):
        for typ, var, extra in VARIANTS:
            with self.subTest(typ=typ, var=var, extra=extra):
                job = Contracts()
                job.setUp()
                self.addCleanup(job.doCleanups)
                work, facts, manifest = job.measure(f"""
                    struct Label;
                    using Word = int;
                    template<class T, class U, int N> struct Base {{ U data; }};
                    template<class T> struct Handle : Base<T, {typ}, 3> {{ }};
                    struct Reader {{ int get(Handle<Label>) const; }};
                    int Reader::get(Handle<Label> {var}) const {{ {extra} return {var}.data; }}
                """)
                state, = facts["declarationStates"].values()
                self.assertEqual(state["status"], "confirmed", manifest)
                self.assertFalse(any(r["name"] == "Label" for r in manifest["types"]))
                self.assertTrue(any(t.get("name") == "Label" and t.get("size") is None
                                    for t in facts["entities"].values()))
                self.assertTrue(any(c["kind"] == "member-abi" and c["ok"]
                                    for t in graph_test.lines(work / "abi-probes.jsonl") for c in t["checks"]))

    def test_member_template_pack(self):
        _, facts, manifest = self.measure("""
            struct Args { template<class... Types> int sum(int, Types...) const; };
            template<> int Args::sum<>(int x) const {return x;}
            template<> int Args::sum<long,int>(int x, long y, int z) const {return x + y + z;}
        """)
        self.assertEqual(len(facts["declarationStates"]), 2)
        self.assertEqual({r["status"] for r in facts["declarationStates"].values()}, {"confirmed"}, manifest)

    def test_concrete_template_specializations(self):
        _, facts, plan = self.measure("""
            namespace scope {
            template<class T> struct Box { T number; T get() const; };
            template<> int Box<int>::get() const { return number; }
            struct Ops { template<class T> int pick(T) const; };
            template<> int Ops::pick<int>(int k) const {return k * 2;}
            }
        """)
        states = facts["declarationStates"]
        self.assertEqual(len(states), 2)
        self.assertEqual({v["status"] for v in states.values()}, {"confirmed"}, (states, plan))
        self.assertTrue(any("specialization" in r for r in plan["memberDeclarations"]))

    def test_two_units_distinct_local_names_and_ordinary_vs_inline_calls(self):
        shared = """
            struct Item { int data; int value(int) const; int value(long) const; };
            static __attribute__((used,noinline)) int local(int a){return a * 5;}
            extern "C" int missing(int);
        """
        graph_test.Graph.compile_units(
            self,
            {
                "producer.cpp": shared
                + """
                int Item::value(int x) const {return data + x;}
                int Item::value(long x) const {return data - x;}
                extern "C" int missing(int x){return local(x);}
            """,
                "consumer.cpp": shared.replace("a * 5", "a * 9")
                + """
                inline __attribute__((always_inline)) int fold(int x){return x + 3;}
                extern "C" int ordinary(int x) {return missing(x) + 4;}
                extern "C" int forward(Item *p, int n) {return p->value(n);}
                extern "C" int uses_inline(int x) {return fold(x);}
                extern "C" int unaffected(Item *p) {return p->data + 8;}
            """,
            },
        )
        work, events = self.execute(
            passed=False,
            evidence={
                "ordinary": "int ordinary(int x){return missing(x) + 4;}",
                "forward": "int forward(Item *p,int n){return p->value(n);}",
                "uses_inline": "int uses_inline(int x){return fold(x);}",
                "unaffected": "int unaffected(Item *p){return p->data + 8;}",
            },
        )
        graph = dependency_graph.read(work)
        states = graph["declarationStates"]
        locals_ = [s for s in states.values() if "local" in s["symbol"]]
        self.assertEqual(len({s["file"] for s in locals_}), 2)
        self.assertEqual(len({s["declaration"]["cu"] for s in locals_}), 2)
        self.assertEqual(states["missing"]["status"], "confirmed")
        self.assertEqual(len(states["missing"]["consumers"]), 1)
        self.assertTrue(all(v["status"] == "confirmed" for v in states["missing"]["consumers"].values()))
        methods = [s for s in states.values() if s["role"] == "method"]
        self.assertEqual(len(methods), 2)
        receiver, = [s for s in methods if s["consumers"]]
        caller, = receiver["consumers"].values()
        self.assertEqual((caller["status"], caller["identity"]), ("confirmed", receiver["identity"]))
        self.assertNotEqual(caller["version"], receiver["version"])
        self.assertEqual(states["forward"]["implementation"], "generated")
        self.assertEqual(states["ordinary"]["implementation"], "generated")
        self.assertEqual(states["uses_inline"]["implementation"], "pending")
        self.assertEqual(states["unaffected"]["implementation"], "generated")
        self.assertNotIn("func:ordinary", graph["pendingFunctions"])
        self.assertTrue(
            any("uses_inline" in e.get("functions", ()) and e["event"] == "blocked" for e in events)
        )
        self.assertEqual(run_metrics.read(work)["modelCalls"], 0)


class Slots(unittest.TestCase):
    setUp = bounds.Delivery.setUp
    publish = bounds.Delivery.publish
    external_proof = bounds.Delivery.external_proof

    def setup_elf(self, text):
        self.state["language"] = "c++"
        self.profile = dict(toolchains.HOST, language="c++", allowUndefined=True)
        tu = {
            "source": "src/original.cpp",
            "header": "include/original.h",
            "headerText": "#pragma once\n",
            "language": "c++",
            "flags": ["-g", "-gdwarf-5", "-fstandalone-debug"],
            "object": "unit_00.o",
            "addresses": [],
        }
        truth = self.work / "truth"
        truth.mkdir(parents=True)
        project_layout.materialize(truth, project_layout.snapshot([tu], [text]), [tu])
        logs = self.runner.build_files(truth, "", "-O2", "c++", profile=self.profile, project=[tu])
        self.assertEqual(logs[-1]["code"], 0, logs[-1])
        self.original.write_bytes((truth / "candidate.so").read_bytes())
        self.info = elf_verify.inspect(self.original)
        self.plan = self.info["translationUnits"]
        (self.tu,) = self.plan
        return project_layout.target_layout(self.plan, self.original, self.profile)[self.tu["source"]]

    def test_one_private_slot_retracts_consumers_and_tampered_ledger(self):
        manifest = self.setup_elf("""
            template<class... Ts> struct Unknown { unsigned char data; };
            class Store {
                Unknown<int,short> slot;
                unsigned char known;
            public:
                int read() const;
                int safe() const;
                void write(unsigned char);
            };
            int Store::read() const {return slot.data;}
            int Store::safe() const {return known;}
            void Store::write(unsigned char x) {slot.data = x;}
        """)
        (slot,) = [r["opaqueSlot"] for r in manifest["types"] if r.get("opaqueSlot")]
        self.assertEqual((slot["offset"], slot["width"]), (0, 1))
        field = slot["field"]
        text = f"""
            int Store::read() const {{return {field}[0];}}
            int Store::safe() const {{return known;}}
            void Store::write(unsigned char y) {{{field}[0] = y;}}
        """
        self.source.mkdir()
        snapshot = project_layout.snapshot(self.plan, [text])
        project_layout.materialize(self.source, snapshot, self.plan)
        logs = self.runner.build_files(self.source, "", "-O2", "c++", profile=self.profile, project=self.plan)
        self.assertEqual(logs[-1]["code"], 0, logs[-1])
        self.report = elf_verify.compare_with_functions(
            self.original,
            self.source / "candidate.so",
            self.info["units"],
            object_path=self.source / "candidate.o",
        )
        self.env = self.runner.package_inputs(self.state, self.source)
        write_json(self.source / "verify.json", self.report)
        write_json(self.work / "index.json", self.info)
        with self.assertRaisesRegex(ValueError, "unproven opaque field consumer"):
            opaque.check(
                self.original,
                self.source,
                self.info,
                read_json(self.source / "build-manifest.json"),
                [u["name"] for u in self.info["units"]],
            )
        ledger = self.publish()
        self.assertEqual((ledger["candidateObjects"], ledger["exact"]), (3, 1), ledger)
        self.assertEqual({d["blocker"] for d in ledger["demotions"]}, {"UNPROVEN_FIELD_STORAGE"})
        self.assertEqual(len(ledger["opaqueSlots"]), 1)
        self.external_proof(1)
        del ledger["opaqueSlots"]
        write_json(self.export / "boundaries.json", ledger)
        with self.assertRaisesRegex(ValueError, "opaque field inventory"):
            verify_boundaries.verify(self.original, self.export, self.env)

    def test_field_consumption_alias_rename_noise_and_unresolved_escape(self):
        for alias, name, extra in VARIANTS:
            with self.subTest(alias=alias, name=name, extra=extra):
                text = f"""
                    using Word=int;
                    struct Box {{ unsigned char hidden[4]; {alias} visible; }};
                    extern "C" int read(Box *{name}) {{ {extra} return {name}->hidden[1]; }}
                    extern "C" int safe(Box *{name}) {{ {extra} return {name}->visible; }}
                    extern "C" int raw(Box *{name}) {{ {extra} return reinterpret_cast<char *>({name})[1]; }}
                    extern "C" Box value(Box {name}) {{ {extra} return {name}; }}
                    extern "C" int indirect(Box *{name}) {{ {extra} return read({name}); }}
                """
                units = [
                    {"name": k, "address": i}
                    for i, k in enumerate(("read", "safe", "raw", "value", "indirect"))
                ]
                plan = [
                    {
                        "source": "unit.cpp",
                        "language": "c++",
                        "flags": [],
                        "addresses": [u["address"] for u in units],
                    }
                ]
                (self.root / "unit.cpp").write_text(text)
                facts = consumers.scan(
                    self.root, ["unit.cpp"], dict(toolchains.HOST, language="c++"), units, plan
                )
                (record,) = facts["records"]
                users = consumers.opaque_users(facts, [{"record": record, "offset": 0, "width": 4}])
                self.assertEqual(set(users), {"read", "raw", "value", "indirect"})

    def test_unresolved_base_public_bitfield_and_multiple_fields_are_not_slotted(self):
        manifest = self.setup_elf("""
            template<class... Ts> struct Part { int data; };
            struct Base: Part<int> { int a(); };
            struct Published { Part<int> value; int b(); };
            class Mixed { Part<int> value; int bits:3; public: int c(); };
            class Many { Part<int> x; Part<int> y; public: int d(); };
            int Base::a(){return data;}
            int Published::b(){return value.data;}
            int Mixed::c(){return bits;}
            int Many::d(){return x.data+y.data;}
        """)
        self.assertFalse(any("opaqueSlot" in t for t in manifest["types"]))
        self.assertTrue(self.tu["unsupportedTypes"])


class Scope(fixture.Loopback, unittest.TestCase):
    def test_two_tus_macros_repeated_definitions_and_neighbour_pollution(self):
        project = [
            {
                "source": f"src/unit{i}.cpp",
                "header": "include/shared.h",
                "headerText": "#pragma once\n",
                "language": "c++",
                "flags": [],
                "object": f"part{i}.o",
                "addresses": [],
            }
            for i in range(2)
        ]
        old = b"struct Pair { int x; int y; }"
        new = b"struct Pair { int x; int pad; int y; }"
        front = b"#pragma once\n#include <stddef.h>\n#include <stdint.h>\n"
        method = b"static int local() { return NULL == nullptr ? INT32_MAX : offsetof(Pair, y); }"
        pair = "namespace one { " + method.decode() + " } namespace two { " + method.decode() + " }"
        source = project_layout.snapshot(project, [pair, pair])
        source["include/shared.h"] = front + old + b";\n"
        job = SimpleNamespace(
            work=self.root,
            runner=Runner.__new__(Runner),
            raw=source,
            project=project,
            built=dict(toolchains.HOST, language="c++"),
            config={"flags": ["-ffreestanding"]},
            state={},
        )
        original = edit_scope.preprocess(job, source)
        name = project[0]["source"]
        start = source[name].index(method)
        updated = method.replace(b"INT32_MAX", b"INT32_MAX - 1")
        changes = [
            ("include/shared.h", len(front), len(front) + len(old), new),
            (name, start, start + len(method), updated),
        ]
        revised = dict(source)
        revised[name] = source[name].replace(method, updated, 1)
        revised["include/shared.h"] = front + new + b";\n"
        edit_scope.confirm(job, original, revised, changes)
        wrong = dict(revised)
        wrong[name] = source[name][:start+len(method)] + source[name][start+len(method):].replace(method, updated)
        with self.assertRaisesRegex(ValueError, "outside-source-edit"):
            edit_scope.confirm(job, original, wrong, changes)
        revised[project[1]["source"]] += b"\nint pollution;"
        with self.assertRaisesRegex(ValueError, "outside-source-edit"):
            edit_scope.confirm(job, original, revised, changes)

    def test_boundary_in_macro_argument_is_rejected(self):
        text = b"WRAP(int f(){return 3;})"
        with self.assertRaisesRegex(ValueError, "cross-boundary"):
            edit_scope._mark({"a.cpp": text}, {"a.cpp": text}, [("a.cpp", 5, len(text) - 1, text[5:-1])])
