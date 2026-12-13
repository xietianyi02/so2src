"""S2 tests use only synthetic ELF inputs, the target frontend and disposable workspaces."""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import elf_verify
import graph_fixture as fixture
import project_layout
import test_boundaries as bounds
import toolchains
import verify_boundaries
from executor import Runner
from stage_runtime import read_json, write_json
from synthesis import edit_scope
from verifier import consumers, opaque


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

    def test_field_consumption_and_unresolved_escape(self):
        text = """
            using Word=int;
            struct Box { unsigned char hidden[4]; Word visible; };
            extern "C" int read(Box *arg) { return arg->hidden[1]; }
            extern "C" int safe(Box *arg) { return arg->visible; }
            extern "C" int raw(Box *arg) { return reinterpret_cast<char *>(arg)[1]; }
            extern "C" Box value(Box arg) { return arg; }
            extern "C" int indirect(Box *arg) { return read(arg); }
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

    def test_unresolved_base_public_field_and_bitfield_are_not_slotted(self):
        manifest = self.setup_elf("""
            template<class... Ts> struct Part { int data; };
            struct Base: Part<int> { int a(); };
            struct Published { Part<int> value; int b(); };
            class Mixed { Part<int> value; int bits:3; public: int c(); };
            int Base::a(){return data;}
            int Published::b(){return value.data;}
            int Mixed::c(){return bits;}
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
