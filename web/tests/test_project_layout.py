from pathlib import Path
from tempfile import TemporaryDirectory
import re
import shutil
import subprocess
import sys
import unittest

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
from elf_verify import compare_with_functions, inspect
from executor import Runner, ZIG
from function_repair import source_map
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
        self.assertIn("m_hi : 5", plan[0]["headerText"])
        self.assertIn("m_a[2]", plan[0]["headerText"])
        body = project_layout.SEPARATOR.join(files.values())
        folder = self.root / "attempt"
        folder.mkdir()
        (folder / "candidate.c").write_text(body)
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
        self.assertEqual(len({tuple(mapping["functions"][u["key"]]) for u in local}), 2)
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
        project_layout.materialize(folder, project_layout.SEPARATOR.join(sources), plan)
        logs = Runner.__new__(Runner).build_files(folder, "", "-Os", profile=toolchains.select(info), project=plan)
        self.assertEqual(logs[-1]["code"], 0, logs)
        self.assertTrue(verify(self.original, folder / "candidate.so", self.root / "ledger")["exact"])

    def test_dependency_dwarf_is_compiled_and_locked(self):
        dependency = WEB / "evals/inputs/libpair.so"
        self.original_from({"use.c": "int size_of_pair(void){ return 8; }"}, ["-O2"])
        plan = inspect(self.original)["translationUnits"]
        project_layout.dependency_types(plan, [dependency])
        dep_header, = plan[0]["extraHeaders"].values()
        name = re.search(r"(so2src_dep0_Pair_[0-9a-f]+) \{", dep_header)[1]
        folder = self.root / "attempt"
        folder.mkdir()
        project_layout.materialize(folder, f"int size_of_pair(void){{return sizeof(struct {name});}}", plan)
        runner = Runner.__new__(Runner)
        log = runner.build_files(folder, "", "-O2", project=plan)
        self.assertEqual(log[-1]["code"], 0, log)
        env = runner.package_inputs({}, folder)
        rebuild.rebuild(folder, self.root / "fresh", env)
        self.assertTrue(verify(self.original, self.root / "fresh/candidate.so", self.root / "ledger")["exact"])

    def test_input_paths(self):
        for name in ("/src/one.c", "src/../one.c", "../src/one.c", "src//one.c", "include/a.so"):
            self.assertFalse(rebuild.valid_input(name))
        self.assertEqual(project_layout.source_path("../../unsafe/one.c", 3, "c"), "src/one.c")
        self.assertTrue(rebuild.valid_input("src/core/one.cpp"))
