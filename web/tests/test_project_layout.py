import os
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
from elf_verify import compare_with_functions, inspect
from executor import Runner, ZIG, execute, write_json
from function_repair import fragment, source_map, splice
from independent_verify import verify
import project_layout
import rebuild
import toolchains


class ProjectLayout(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.original = self.root / "input.so"

    def original_from(self, files, flags):
        objects = []
        for name, code in files.items():
            (self.root / name).write_text(code)
            obj = name + ".o"
            subprocess.run([toolchains.host_clang(), "--target=x86_64-unknown-linux-gnu", "-fPIC",
                            *flags, "-c", name, "-o", obj], cwd=self.root, check=True)
            objects.append(obj)
        subprocess.run([ZIG, "ld.lld", "-shared", *objects, "-o", self.original], cwd=self.root, check=True)

    def test_local_names_cross_unit_relocation_and_clean_rebuild(self):
        files = {
            "left.c": """struct Data { unsigned lo:3, hi:5; short a[2]; };
static __attribute__((noinline)) int step(int x) { return x + 13; }
int left(struct Data *d) { return step(d->hi) + 1; }
""",
            "right.c": """struct Data { unsigned count; };
extern int left(void *);
static __attribute__((noinline)) int step(int x) { return x * 3; }
int right(struct Data *p) { return step(p->count) + left(p); }
"""
        }
        self.original_from(files, ["-g", "-O2"])
        info = inspect(self.original)
        plan = info["translationUnits"]
        self.assertEqual([tu["source"] for tu in plan], ["src/left.c", "src/right.c"])
        self.assertIn("hi : 5", plan[0]["headerText"])
        self.assertIn("a[2]", plan[0]["headerText"])
        body = project_layout.snapshot(plan, (src.split("\n", 1)[1] for src in files.values()))
        folder = self.root / "attempt"
        folder.mkdir()
        project_layout.materialize(folder, body, plan)
        runner = Runner.__new__(Runner)
        logs = runner.build_files(folder, "", "-O2", project=plan)
        self.assertEqual(logs[-1]["code"], 0, logs)
        result = compare_with_functions(self.original, folder / "candidate.so", info["units"],
                                        object_path=folder / "candidate.o")
        self.assertTrue(result["exact"])
        local = [u for u in result["units"] if u["name"] == "step"]
        self.assertEqual(len(local), 2)
        self.assertTrue(all(u["object_exact"] for u in local))
        mapping = source_map(folder, info["units"], "c")
        self.assertEqual(len({mapping["functions"][u["key"]]["file"] for u in local}), 2)
        left, right = [u["key"] for u in local]
        refs = mapping["functions"]
        replacement = fragment(body, refs[left]).replace(b"+ 13", b"+ 1003")
        edited, updated = splice(body, mapping, {("src/left.c", left): replacement})
        self.assertEqual(fragment(edited, updated["functions"][left]), replacement)
        self.assertEqual(refs[right], updated["functions"][right])
        self.assertEqual(edited["src/right.c"], body["src/right.c"])
        with self.assertRaisesRegex(ValueError, "身份"):
            splice(body, mapping, {("src/right.c", left): replacement})
        env = runner.package_inputs({}, folder)
        rebuilt = self.root / "clean"
        rebuild.rebuild(folder, rebuilt, env)
        self.assertFalse((rebuilt / "candidate.c").exists())
        self.assertTrue(verify(self.original, rebuilt / "candidate.so", self.root / "ledger")["exact"])
        header = folder / plan[1]["header"]
        header.write_text(header.read_text() + "/* changed */")
        with self.assertRaisesRegex(ValueError, "摘要"):
            rebuild.rebuild(folder, self.root / "changed", env)

    @unittest.skipUnless(shutil.which("x86_64-linux-gnu-strip"), "requires target binutils")
    def test_stripped_no_unwind_direct_call_and_distinct_roots(self):
        files = {"leaf.c": """
static __attribute__((noinline)) unsigned step(unsigned x){return x*3+4;}
unsigned advance(unsigned x){return step(x)+1;}
unsigned independent(unsigned x){return x^4;}
"""}
        self.original_from(files, ["-O2", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables"])
        old = next(u for u in inspect(self.original)["units"] if u["name"] == "step")
        subprocess.run(["x86_64-linux-gnu-strip", "--strip-all", self.original], check=True)
        info = inspect(self.original)
        recovered = next(u for u in info["units"] if u["address"] == old["address"])
        self.assertEqual((recovered["origin"], recovered["size"]), ("control-flow", old["size"]))
        self.assertEqual(len(info["translationUnits"]), 2)

    def test_no_dwarf_file_ownership_follows_calls_to_local_definitions(self):
        files = {name + ".c": f"""
static __attribute__((noinline)) unsigned helper(unsigned x) {{return x+{i*3};}}
unsigned {name}(unsigned x) {{return helper(x)+1;}}
""" for i, name in enumerate(("first", "second"), 1)}
        self.original_from(files, ["-O2"])
        info = inspect(self.original)
        self.assertEqual([(u["source"], len(u["addresses"])) for u in info["translationUnits"]],
                         [("src/first.c", 2), ("src/second.c", 2)])

    @unittest.skipUnless(shutil.which("x86_64-linux-gnu-gcc"), "requires target GCC")
    def test_each_cu_uses_its_recorded_optimization(self):
        cc = shutil.which("x86_64-linux-gnu-gcc")
        sources = []
        for name, opt in [("fast", "-O2"), ("debug", "-O0")]:
            source = f"unsigned {name}(unsigned a){{ return (a + 7) * a; }}"
            sources.append(source)
            (self.root / (name+".c")).write_text(source)
            subprocess.run([cc, "-fPIC", "-g", opt, "-c", name+".c", "-o", name+".o"], cwd=self.root, check=True)
        linker = subprocess.check_output([cc, "-print-prog-name=ld"], text=True).strip()
        subprocess.run([linker, "-shared", "fast.o", "debug.o", "-o", self.original], cwd=self.root, check=True)
        info = inspect(self.original)
        plan = info["translationUnits"]
        self.assertIn("-O2", plan[0]["flags"])
        self.assertIn("-O0", plan[1]["flags"])
        folder = self.root / "attempt"
        folder.mkdir()
        project_layout.materialize(folder, project_layout.snapshot(plan, sources), plan)
        logs = Runner.__new__(Runner).build_files(folder, "", "-Os", profile=toolchains.select(info), project=plan)
        self.assertEqual(logs[-1]["code"], 0, logs)
        self.assertTrue(verify(self.original, folder / "candidate.so", self.root / "ledger")["exact"])

    def test_dependency_dwarf_is_compiled_and_locked(self):
        dependency = WEB / "evals/inputs/libpair.so"
        self.original_from({"use.c": "int size_of_pair(void){ return 8; }"}, ["-O2"])
        plan = inspect(self.original)["translationUnits"]
        project_layout.dependency_types(plan, [dependency])
        dep_header, = plan[0]["extraHeaders"].values()
        self.assertIn(" Pair {", dep_header)
        name = "Pair"
        folder = self.root / "attempt"
        folder.mkdir()
        project_layout.materialize(folder, project_layout.snapshot(plan, [f"int size_of_pair(void){{return sizeof(struct {name});}}"]), plan)
        runner = Runner.__new__(Runner)
        log = runner.build_files(folder, "", "-O2", project=plan)
        self.assertEqual(log[-1]["code"], 0, log)
        env = runner.package_inputs({}, folder)
        rebuild.rebuild(folder, self.root / "fresh", env)
        self.assertTrue(verify(self.original, self.root / "fresh/candidate.so", self.root / "ledger")["exact"])

    def test_cross_object_direct_reference_identity(self):
        files = {"front.c": """
__attribute__((visibility("hidden"))) extern int helper(int);
__attribute__((visibility("hidden"))) extern const int origin[];
int lookup(int x){return helper(x) + origin[1];}
""", "back.c": """
__attribute__((visibility("hidden"))) const int origin[] = {13, 23};
__attribute__((visibility("hidden"),noinline)) int helper(int x){return x*7;}
"""}
        self.original_from(files, ["-g", "-O2"])
        info = inspect(self.original)
        project = info["translationUnits"]
        folder = self.root / "attempt"
        folder.mkdir()
        runner = Runner.__new__(Runner)
        for target, exact in [(23, True), (24, False)]:
            parts = [files[Path(tu["source"]).name].replace("13, 23", f"13, {target}") for tu in project]
            project_layout.materialize(folder, project_layout.snapshot(project, parts), project)
            logs = runner.build_files(folder, "", "-O2", project=project)
            self.assertEqual(logs[-1]["code"], 0, logs)
            result = compare_with_functions(self.original, folder/"candidate.so", info["units"], object_path=folder/"candidate.o")
            fn = next(u for u in result["units"] if u["name"] == "lookup")
            self.assertEqual(fn["object_exact"], exact, fn["object"])
            self.assertEqual({r["symbol"] for r in fn["object"]["relocations"]}, {"helper", "origin"})

    def test_original_cpp_names_vptr_and_cross_tu_signature(self):
        common = """namespace frontend {
enum class Mode : unsigned short { low=2, high=9 };
struct Pair { int v; Mode mode; };
struct Base { int x; virtual int measure(Pair *) const; };
struct Derived : Base { unsigned flags; int measure(Pair *) const override; };
}
"""
        a = """namespace frontend {
int Base::measure(Pair *p) const { return x+p->v; }
int Derived::measure(Pair *p) const { return x+flags+p->v; }
int sample(Pair *p) {return p->v; }
}
"""
        b = """namespace frontend {
int sample(Pair *);
int combined(Pair *p, Derived *d){return sample(p)+d->measure(p);}
}
"""
        self.original_from({"types.cpp": common+a, "consumer.cpp": common+b}, ["-g","-fstandalone-debug","-O2"])
        info = inspect(self.original)
        project = info["translationUnits"]
        h = project[0]["headerText"]
        self.assertIn("namespace frontend", h)
        self.assertIn("enum class Mode", h)
        self.assertIn("virtual int measure", h)
        self.assertNotIn("__builtin_offsetof(struct Derived", h)
        folder = self.root / "generated"
        folder.mkdir()
        sources = {"types.cpp": a, "consumer.cpp": b}
        project_layout.materialize(folder, project_layout.snapshot(project, (sources[Path(u["source"]).name] for u in project)), project)
        logs = Runner.__new__(Runner).build_files(folder, "", "-O2", profile=dict(toolchains.HOST, allowUndefined=True), project=project)
        self.assertEqual(logs[-1]["code"], 0, logs)
        symbols = subprocess.check_output(["x86_64-linux-gnu-nm", "-D", folder/"candidate.so"],text=True)
        self.assertIn("_ZN8frontend6sampleEPNS_4PairE", symbols)
        self.assertIn("_ZTVN8frontend7DerivedE", symbols)
        self.assertTrue(verify(self.original, folder/"candidate.so", self.root/"ledger")["exact"])

    def test_unknown_global_after_local_anchor_keeps_separate_unit(self):
        self.original_from({"first.c": "static __attribute__((noinline)) int bump(int a){return a+9;} int f(int a){return bump(a)+2;}",
                            "next.c": "int g(int a){return a+10;}"}, ["-O2"])
        info = inspect(self.original)
        fn = {u["name"]:u["address"] for u in info["units"]}
        owner = next(t for t in info["translationUnits"] if fn["bump"] in t["addresses"])
        self.assertIn(fn["f"], owner["addresses"])
        self.assertNotIn(fn["g"], owner["addresses"])

    def test_crt_callbacks_and_nop_gap_without_unwind(self):
        cc = shutil.which("x86_64-linux-gnu-gcc")
        assembly = """.text
.type odd,@function
odd:
jmp 1f
.p2align 2
1: ret
.size odd,.-odd
.type callback,@function
callback: mov $7,%eax
ret
.size callback,.-callback
.globl exported
.type exported,@function
exported: call odd
ret
.size exported,.-exported
.section .init_array,"aw",@init_array
.quad odd
.data
.globl callback_slot
callback_slot: .quad callback
.section .note.GNU-stack,"",@progbits
"""
        subprocess.run([cc, "-x", "assembler", "-", "-shared", "-o", self.original], input=assembly, text=True, check=True)
        before = inspect(self.original)
        expected = {(u["address"],u["size"]) for u in before["units"] if u["name"] in ("odd","callback")}
        self.assertEqual(len(expected), 2)
        subprocess.run(["x86_64-linux-gnu-strip", "--strip-all", self.original], check=True)
        after = inspect(self.original)
        found = {(u["address"],u["size"]) for u in after["units"] if u.get("origin") == "control-flow"}
        self.assertEqual(found, expected)

    def test_local_repair_compiles_only_edited_unit(self):
        files = {"ok.c":"int good(int x){return x+1;}", "change.c":"int bad(int x){return x+8;}"}
        self.original_from(files, ["-g","-O2"])
        info = inspect(self.original)
        project = info["translationUnits"]
        runner = Runner.__new__(Runner)
        runner.root = self.root
        state = dict(job="run", turn=1, language="c", profile=toolchains.HOST, opt="-O2")
        work, prior = runner.folder(state), runner.attempt(state)
        prior.mkdir(parents=True)
        shutil.copyfile(self.original, work/"original.so")
        write_json(work/"index.json", info)
        write_json(work/"evidence.json", [dict(u, address=hex(u["address"]), code="") for u in info["units"]])
        write_json(prior/"units.json", [u["name"] for u in info["units"]])
        project_layout.materialize(prior, project_layout.snapshot(project, (s.replace("x+8","x+3") for s in files.values())), project)
        self.assertEqual(runner.build_files(prior, "", "-O2", project=project)[-1]["code"], 0)
        changes, _ = runner.verify(state)
        state.update(changes)
        captured = []
        def trace(*args, **kwargs):
            log = execute(*args, **kwargs)
            captured.append(log["stderr"])
            return log
        with patch.dict(os.environ, SO2SRC_SOURCE_MODE=""), patch("executor.execute", side_effect=trace), patch.object(runner, "generate_source",
                 return_value=(files["change.c"], {"hypothesis":"constant", "model":"fixture"})):
            change, _ = runner.source(state)
        self.assertEqual(change["status"], "running")
        commands = "\n".join(captured)
        self.assertIn("-c src/change.c", commands)
        self.assertNotIn("-c src/ok.c", commands)
        self.assertNotIn("-E src/ok.c", commands)

    def test_registered_headers_and_allocated_section(self):
        source = """__attribute__((section("trace_infos_test"))) int counter = 4;
int read_counter(void){return counter;}
"""
        self.original_from({"counter.c":source}, ["-O2","-g"])
        plan = inspect(self.original)["translationUnits"]
        plan[0]["extraHeaders"] = {"include/common.h":"#pragma once\n"}
        hdr = Path(plan[0]["header"]).name
        draft = f'#include "{hdr}"\n#include "common.h"\n' + source
        folder = self.root / "attempt"
        folder.mkdir()
        project_layout.materialize(folder, project_layout.snapshot(plan, [draft]), plan)
        self.assertEqual((folder/plan[0]["source"]).read_text(), draft)
        self.assertEqual(project_layout.draft(folder)[plan[0]["source"]].decode(), draft)
        logs = Runner.__new__(Runner).build_files(folder, "", "-O2", project=plan)
        self.assertEqual(logs[-1]["code"], 0, logs)
        from source_safety import safe_source
        with self.assertRaises(ValueError):
            safe_source('int f(void) __attribute__((section("trace_infos_test"))); int f(void){return 1;}', **project_layout.source_policy(plan))
        with self.assertRaises(ValueError):
            safe_source(source.replace("trace_infos_test",".text"), **project_layout.source_policy(plan))

    def test_linker_boundaries_require_matching_registration_contents(self):
        import obj_verify
        source = """
        static const unsigned config[] = {1, 2, 33, 44};
        struct entry { const char *label; unsigned value; const unsigned *config; };
        __attribute__((used, section("registry"))) static struct entry row = {"test", 42, config};
        __attribute__((visibility("hidden"))) extern struct entry __start_registry[], __stop_registry[];
        struct entry *begin(void) { return __start_registry; }
        struct entry *end(void) { return __stop_registry; }
        """
        self.original_from({"table.c": source}, ["-O2"])
        units = inspect(self.original)["units"]
        for value, expected in [(source, True), (source.replace('"test"', '"next"'), False),
                                (source.replace("42", "43"), False), (source.replace("44", "45"), False)]:
            obj = self.root / "table.o"
            subprocess.run([toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2",
                            "-x", "c", "-c", "-", "-o", obj], input=value, text=True, check=True)
            result = obj_verify.probe(self.original, obj, units, {"begin", "end"})
            self.assertEqual([result[n]["object_exact"] for n in ("begin","end")], [expected]*2)

    def test_input_paths(self):
        for name in ("/src/one.c", "src/../one.c", "../src/one.c", "src//one.c", "include/a.so"):
            self.assertFalse(rebuild.valid_input(name))
        self.assertEqual(project_layout.source_path("../../unsafe/one.c", 3, "c"), "src/one.c")
        self.assertTrue(rebuild.valid_input("src/core/one.cpp"))

    def test_legacy_import_order_headers_digests_and_native_round_trip(self):
        plan = [dict(source=f"src/{letter}.cpp", header=f"include/tu_{i:02}.h",
                     headerText="#pragma once\n", language="c++", addresses=[i + 1])
                for i, letter in enumerate("ab")]
        old = (b'#include "tu_00.h"\nint one(){return 1;}\n'
               b'/* --- so2src translation unit --- */\n'
               b'#include "tu_01.h"\nint two(){return 2;}\n')
        snap = project_layout.load_legacy_snapshot(old, plan)
        self.assertEqual(set(snap), {"src/a.cpp", "src/b.cpp", "include/tu_00.h", "include/tu_01.h"})
        project_layout.materialize(self.root, snap, plan)
        self.assertEqual(project_layout.draft(self.root), snap)
        self.assertEqual(project_layout.load_legacy_snapshot(old, self.root / "project.json"), snap)
        digest = project_layout.versions(snap)
        self.assertEqual(project_layout.load_legacy_snapshot(old, plan, digests=digest), snap)
        for invalid in (old.replace(b"tu_00", b"tu_01"), old.split(b"/*")[0], old + b"x"):
            with self.assertRaises(ValueError):
                project_layout.load_legacy_snapshot(invalid, plan, digests=digest)
        with self.assertRaises(ValueError):
            project_layout.load_legacy_snapshot(old, plan[::-1])
        with self.assertRaises(ValueError):
            project_layout.load_legacy_snapshot(old, plan, order=["src/b.cpp", "src/a.cpp"])
        with self.assertRaises(ValueError):
            project_layout.materialize(self.root, snap, [dict(plan[0], source="src/../escape.cpp"), plan[1]])
        with self.assertRaises(ValueError):
            project_layout.snapshot([dict(plan[0], header="../include/h.h")], [""])
        unsafe = [dict(plan[0], source="src/link/file.cpp")]
        (self.root / "src/link").symlink_to(self.root)
        with self.assertRaisesRegex(ValueError, "符号链接"):
            project_layout.materialize(self.root, project_layout.snapshot(unsafe, [""]), unsafe)
        self.assertFalse((self.root / "file.cpp").exists())
        # A similar comment inside a new, physical file is ordinary source text.
        snap["src/a.cpp"] += b"\n/* --- so2src translation unit --- */\n"
        project_layout.materialize(self.root, snap, plan)
        self.assertEqual(project_layout.draft(self.root), snap)

    def test_shared_header_round_trip_and_conflict(self):
        plan = [dict(source=f"src/{name}.cpp", header="include/shared.hpp", headerText="#pragma once\n")
                for name in "ab"]
        source = project_layout.snapshot(plan, ["void a(){}", "void b(){}"])
        source["include/shared.hpp"] += b"using Key = int;\n"
        project_layout.materialize(self.root, source, plan)
        self.assertEqual(project_layout.draft(self.root), source)
        plan[1]["headerText"] = "#pragma once\nusing Key = long;\n"
        with self.assertRaisesRegex(ValueError, "冲突"):
            project_layout.snapshot(plan, ["", ""])
