import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import json

from elftools.elf.elffile import ELFFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import batch_dependencies
import blink_toolchain
import init_evidence
import layout_align
from elf_verify import inspect
from executor import Runner
from independent_verify import verify
import project_layout
import rebuild
import toolchains
from workbench import Workspace


class LayoutAndBatch(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def compile(self, name, text):
        subprocess.run(
            [
                toolchains.host_clang(),
                "--target=x86_64-linux-gnu",
                "-fPIC",
                "-O2",
                "-x",
                "c",
                "-c",
                "-",
                "-o",
                self.root / (name + ".o"),
            ],
            input=text,
            text=True,
            check=True,
        )

    def link(self, name, *args):
        path = self.root / (name + ".so")
        subprocess.run(
            [toolchains.ZIG, "ld.lld", "-shared", "-soname", name + ".so", name + ".o", *args, "-o", path],
            cwd=self.root,
            check=True,
        )
        return path

    def test_versioned_stub_and_cyclic_edges(self):
        self.compile("left", "extern int right(void); int left(void){return right()+1;} int data[8];")
        self.compile("right", "extern int left(void); int right(void){return left()+2;}")
        (self.root / "versions").write_text("V1 {}; V2 { global: left; data; local: *; } V1;")
        left = self.link("left", "--version-script=versions")
        right = self.link("right", "left.so")
        self.link("left", "--version-script=versions", "right.so")
        stub = self.root / "replace.so"
        batch_dependencies.stub(left, stub, "left.so")
        with stub.open("rb") as f:
            elf = ELFFile(f)
            sym = elf.get_section_by_name(".dynsym")
            self.assertEqual(sym.get_symbol_by_name("data")[0]["st_size"], 32)
            self.assertEqual(sym.get_symbol_by_name("left")[0]["st_size"], 0)
            self.assertFalse(any("__so2src_stub_" in s.name for s in sym.iter_symbols()))
            ver = elf.get_section_by_name(".gnu.version_d")
            self.assertIn("V2", [next(aux).name for _, aux in ver.iter_versions()])
        self.link("right", "replace.so")
        edges = batch_dependencies.edges({"a": (left, "uploaded-A"), "b": (right, "uploaded-B")})
        self.assertEqual(set(edges), {("a", "right.so", "b", True), ("b", "left.so", "a", True)})
        with right.open("rb") as f:
            ver = ELFFile(f).get_section_by_name(".gnu.version_r")
            self.assertEqual(next(next(ver.iter_versions())[1]).name, "V2")

    def test_cyclic_sources_are_replayed_against_rebuilt_dependencies(self):
        sources = {
            "a": "extern int b(int); int a(int x){return x ? b(x-1)+1 : 0;}",
            "b": "extern int a(int); int b(int x){return x ? a(x-1)+2 : 0;}",
        }
        for name, src in sources.items():
            self.compile(name, src)
        self.link("a")
        b = self.link("b", "a.so")
        a = self.link("a", "b.so")
        folder = self.root / "library"
        folder.mkdir()
        ws = Workspace(folder, self.root / "jobs")
        ids = []
        for path in (a, b):
            with path.open("rb") as f:
                ids.append(ws.import_file(path.name, f, path.stat().st_size)["id"])
        ws.create_batch(dict(name="cycle", libs=ids, start=True))
        runner = Runner(ws)
        self.addCleanup(runner.lock.close)

        def generate(work, units, *args):
            return sources[units[0]["name"]], dict(model="test", batches=1)

        with patch.dict(os.environ, SO2SRC_SOURCE_MODE=""), patch.object(runner, "generate_source", side_effect=generate):
            runner.work(until_empty=True)
        jobs = ws.store.summaries()
        self.assertEqual([j["state"] for j in jobs], ["passed", "passed"], jobs)
        self.assertTrue(
            any(e["stage"] == "dependency-relink" for j in jobs for e in ws.store.detail(j["id"])["events"])
        )
        for j in jobs:
            work = runner.root / j["id"]
            report = json.loads((work / "report.json").read_text())
            (entry,) = report["dependencyInputs"].values()
            self.assertEqual(entry["origin"], "rebuilt")
            self.assertEqual(
                entry["sha256"], rebuild.digest(runner.root / entry["provider"] / "clean" / "candidate.so")
            )
            self.assertTrue(json.loads((work / "clean" / "independent.json").read_text())["exact"])

    def test_reverse_batch_scheduling_by_soname(self):
        self.compile("p", "int f(void){return 1;}")
        self.compile("q", "extern int f(void); int g(void){return f()+1;}")
        p, q = self.link("p"), self.link("q", "p.so")
        folder = self.root / "empty"
        folder.mkdir()
        ws = Workspace(folder, self.root / "db")
        ids = []
        for path in (q, p):
            with path.open("rb") as f:
                ids.append(ws.import_file("upload" + path.name, f, path.stat().st_size)["id"])
        ws.create_batch(dict(name="reverse", libs=ids, start=True))
        job = ws.store.next_job()
        self.assertEqual(job["lib"], ids[1])
        self.assertIsNone(ws.store.next_job())
        ws.store.finish(job["id"], "passed", "ok")
        self.assertEqual(ws.store.next_job()["lib"], ids[0])

    def test_derived_order_and_pool_package_rebuild(self):
        text = 'extern int sink(const char *); int f(void){return sink("b")+sink("alpha");}'
        self.compile("one", text)
        original = self.link("one")
        info = inspect(original)
        plan = info["translationUnits"]
        other = {"kind": "host", "allowUndefined": True}
        trial = list(
            layout_align.trials(
                project_layout.snapshot(plan, [text]), dict(flags=["-O2"], ldflags=[]), original, original, other, plan
            )
        )
        self.assertTrue(any("order" in s["layout"] for _, _, s in trial))
        self.assertTrue(any("pool" in s["layout"] for _, _, s in trial))
        r = Runner.__new__(Runner)
        for i, (_, body, config) in enumerate(trial):
            out = self.root / str(i)
            out.mkdir()
            project_layout.materialize(out, body, plan)
            logs = r.build_files(
                out,
                "one.so",
                "-O2",
                project=plan,
                flags=config["flags"],
                profile=dict(other, ldflags=config["ldflags"], layout=config["layout"]),
            )
            self.assertEqual(logs[-1]["code"], 0, logs)
            env = r.package_inputs({}, out)
            clean = self.root / ("clean" + str(i))
            rebuild.rebuild(out, clean, env)
            self.assertTrue(verify(out / "candidate.so", clean / "candidate.so", self.root / "log")["exact"])

    def test_compiler_generated_binding_helper_preserves_per_symbol_relocations(self):
        body = "extern int external_a(int); extern int external_b(int); int f(int x){return external_b(x)+external_a(x);}"
        plan = [dict(language="c", object="unit_00.o", header="include/test.h")]
        got = {"external_a": {"got"}, "external_b": {"plt"}}
        edited, helpers, _ = layout_align.inline_imports([body], plan, got, {k: {"plt"} for k in got})
        (self.root / "test.h").write_text("")
        (self.root / "binding.c").write_text(helpers["unit_00.o"])
        (self.root / "main.c").write_text(edited[0])
        cc = [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2"]
        subprocess.run(
            [*cc, "-fno-plt", "-emit-llvm", "-c", "binding.c", "-o", "binding.bc"], cwd=self.root, check=True
        )
        subprocess.run(
            [
                *cc,
                "-Xclang",
                "-mlink-builtin-bitcode",
                "-Xclang",
                "binding.bc",
                "-c",
                "main.c",
                "-o",
                "main.o",
            ],
            cwd=self.root,
            check=True,
        )
        self.assertEqual(layout_align.evidence(self.link("main"))["bindings"], got)

    def test_ordered_pool_covers_pointer_array_initializers(self):
        text = 'static const char *const names[] = {"last","first"};'
        edited, header = layout_align.string_pool(
            [text], [dict(language="c++")], [(128, b"first"), (134, b"last")]
        )
        self.assertIn("{so2src_literals.s1,so2src_literals.s0}", edited[0])
        self.assertLess(header.index('"first"'), header.index('"last"'))

    def test_only_defer_unused_alias_for_observed_got_permutation(self):
        body = 'extern "C" __attribute__((alias("real"))) void exported();\nvoid real() {}'
        plan = [dict(language="c++")]
        old = dict(order={".text": [(16, "exported")]}, gotOrder=["sink", "allocate"])
        new = dict(aliases=[["exported", "real"]], gotOrder=["allocate", "sink"])
        (moved,) = layout_align.defer_aliases([body], plan, old, new)
        self.assertTrue(moved.rstrip().endswith("void exported();"))
        self.assertIsNone(layout_align.defer_aliases([moved], plan, old, new))
        self.assertIsNone(
            layout_align.defer_aliases([body + "\nvoid user() { exported(); }"], plan, old, new)
        )
        self.assertIsNone(layout_align.defer_aliases([body], plan, old, dict(new, gotOrder=old["gotOrder"])))

    def test_mixed_bindings_inside_immediately_invoked_lambda(self):
        body = """extern "C" int inner(int);
extern "C" int outer(int);
static int value = [] { return outer(inner(42)); }();"""
        plan = [dict(language="c++", object="unit_00.o", header="include/test.h")]
        goal = {"inner": {"plt"}, "outer": {"got"}}
        current = {k: {"got"} for k in goal}
        edited, helpers, _ = layout_align.inline_imports([body], plan, goal, current, helper_mode="plt")
        self.assertIn("outer(so2src_import_inner(42))", edited[0])
        self.assertIn("return inner(", helpers["unit_00.o"])
        self.assertNotIn("so2src_import_outer", edited[0])

    def test_overloaded_cpp_operator_preserves_individual_import_binding(self):
        body = """namespace example {
            struct Stream { Stream& operator<<(unsigned long); Stream& operator<<(int); };
        }
        example::Stream& render(example::Stream& out, unsigned long value) {
            out << 3;
            return out << value;
        }"""
        plan = [dict(language="c++", object="unit_00.o", source="main.cpp", header="include/test.h")]
        got = {"_ZN7example6StreamlsEm": {"plt"}, "_ZN7example6StreamlsEi": {"got"}}
        (self.root / "main.cpp").write_text(body)
        edited, files, modes = layout_align.operator_bindings(
            self.root, [body], plan, got, {k: {"got"} for k in got}, {}
        )
        (self.root / "test.h").write_text("")
        (helper,) = files
        (self.root / helper).write_text(files[helper])
        (self.root / "main.cpp").write_text(edited[0])
        cc = [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2"]
        subprocess.run([*cc, "-emit-llvm", "-c", helper, "-o", "binding.bc"], cwd=self.root, check=True)
        subprocess.run(
            [
                *cc,
                *modes["unit_00.o"],
                "-Xclang",
                "-mlink-builtin-bitcode",
                "-Xclang",
                "binding.bc",
                "-c",
                "main.cpp",
                "-o",
                "main.o",
            ],
            cwd=self.root,
            check=True,
        )
        self.assertEqual(layout_align.evidence(self.link("main"))["bindings"], got)

    def test_linux_frontend_preserves_objects_marked_used_after_system_headers(self):
        # glibc sys/cdefs.h erases attributes when GNU compatibility macros are absent.
        source = """#if !defined __GNUC__ || __GNUC__ < 2
        #define __attribute__(xyz)
        #endif
        extern int read_value();
        static __attribute__((used)) int registry_entry = read_value();
        """
        subprocess.run(
            [
                toolchains.host_clang(),
                *blink_toolchain.compile_flags(["-O2", "-fno-unwind-tables"], "c++"),
                "-x",
                "c++",
                "-emit-obj",
                "-",
                "-o",
                "init.o",
            ],
            cwd=self.root,
            input=source,
            text=True,
            check=True,
        )
        with (self.root / "init.o").open("rb") as stream:
            symbols = ELFFile(stream).get_section_by_name(".symtab")
            self.assertTrue(symbols.get_symbol_by_name("_ZL14registry_entry"))

    def test_tls_import_model_and_initialization_follow_dynamic_relocations(self):
        body = "extern thread_local int counter; int read_counter() { return counter; }"
        cc = [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2", "-x", "c++"]

        def compile_shared(name, source):
            subprocess.run(
                [*cc, "-c", "-", "-o", name + ".o"], cwd=self.root, input=source, text=True, check=True
            )
            return layout_align.evidence(self.link(name))

        original = compile_shared(
            "original", body.replace("thread_local", '__thread __attribute__((tls_model("initial-exec")))')
        )
        candidate = compile_shared("candidate", body)
        self.assertNotEqual(original["tls"], candidate["tls"])
        (edited,) = layout_align.tls_binding_trial([body], [{"language": "c++"}], original, candidate)
        result = compile_shared("replay", edited)
        self.assertEqual(result["tls"], original["tls"])
        self.assertEqual(result["bindings"], original["bindings"])
        original = compile_shared(
            "namespaced",
            """
            namespace example { extern __attribute__((tls_model("initial-exec"))) thread_local int count; }
            int get() { return example::count; }
        """,
        )
        raw = 'extern "C" { extern thread_local int _ZN7example5countE; } int get() { return _ZN7example5countE; }'
        candidate = compile_shared("raw", raw)
        (edited,) = layout_align.tls_binding_trial([raw], [{"language": "c++"}], original, candidate)
        result = compile_shared("initialized", edited)
        self.assertEqual(result["tls"], original["tls"])
        self.assertEqual(result["weakImports"], original["weakImports"])

    def test_missing_inline_virtual_destructor_is_emitted_by_the_compiler(self):
        source = 'struct Base { virtual ~Base() = default; }; extern "C" int value() { return 1; }'

        def compile_file(name, body):
            path = self.root / "member.cpp"
            path.write_text(body)
            subprocess.run(
                [
                    toolchains.host_clang(),
                    "--target=x86_64-linux-gnu",
                    "-fPIC",
                    "-O2",
                    "-c",
                    path,
                    "-o",
                    self.root / (name + ".o"),
                ],
                check=True,
            )
            return layout_align.evidence(self.link(name))

        original = compile_file(
            "original", source.replace("virtual", "__attribute__((used)) virtual").replace("= default;", "{}")
        )
        candidate = compile_file("candidate", source)
        plan = [dict(language="c++", source="member.cpp")]
        (edited,) = layout_align.emit_inline_members(self.root, [source], plan, original, candidate, {})
        result = compile_file("rebuilt", edited)
        expected = {name for _, name in original["order"][".text"]}
        self.assertIn("_ZN4BaseD2Ev", expected)
        self.assertEqual(expected, {name for _, name in result["order"][".text"]})

    def test_tail_constructor_in_ledger(self):
        original = WEB / "evals/inputs/libnotes.so"
        units = inspect(original)["units"]
        initializers = init_evidence.collect(original, units)["initializers"]
        events = next(iter(initializers.values()))["events"]
        self.assertEqual(len([e for e in events if "call" in e]), 3)
        self.assertIn("jmp", events[-1]["instruction"])

    def test_unused_factory_return_requires_a_matching_call_and_two_result_stores(self):
        call = dict(pc=10, call={"got": "_ZN3Kit4makeEjj"}, args=[1, 2, None, None, None, None])
        stores = [
            dict(
                pc=11 + i,
                write=dict(symbol="_ZL4item", size=16, displacement=8 * i),
                value=dict(returnedAt=10, register=reg),
                width=8,
            )
            for i, reg in enumerate(("rax", "rdx"))
        ]
        tail = dict(pc=14, call=None, args=[])
        original = dict(events=[call, tail])
        candidate = dict(events=[call, *stores, tail])
        self.assertEqual(
            init_evidence.unused_factory_results(original, candidate), {"_ZL4item": "_ZN3Kit4makeEjj"}
        )
        self.assertEqual(init_evidence.unused_factory_results(candidate, candidate), {})
        self.assertEqual(
            init_evidence.unused_factory_results(dict(events=[dict(call, args=[1, 3])]), candidate), {}
        )
        stores[1]["value"]["register"] = "rcx"
        self.assertEqual(init_evidence.unused_factory_results(original, candidate), {})

    def test_compiler_initializer_repair_preserves_indexed_bodies(self):
        from function_repair import fragment, initializer_preamble, location

        preamble = 'extern "C" int create(int);\nstatic int value = create(1);'
        previous = preamble.replace("create(1)", "create(27)")
        body = 'extern "C" int get() { return value; }'
        for name, definitions in (("original", preamble), ("candidate", previous)):
            (self.root / "module.cpp").write_text(definitions + "\n\n" + body)
            subprocess.run(
                [
                    toolchains.host_clang(),
                    "--target=x86_64-linux-gnu",
                    "-O2",
                    "-fPIC",
                    "-c",
                    "module.cpp",
                    "-o",
                    name + ".o",
                ],
                cwd=self.root,
                check=True,
            )
            self.link(name)
        original = self.root / "original.so"
        ledger = init_evidence.collect(original, inspect(original)["units"])
        (self.root / "init-evidence.json").write_text(json.dumps(ledger))
        symbol = next(iter(ledger["initializers"].values()))["name"]
        start = len(previous) + 2

        unit = dict(
            source="src/module.cpp", header="include/tu.h", language="c++", headerText="#pragma once\n"
        )
        raw = project_layout.snapshot([unit], [previous + "\n\n" + body])
        start += len(project_layout.include(unit))
        files = project_layout.versions(raw)
        mapping = dict(schema=2, files=files, sha256=project_layout.fingerprint(raw),
                       functions={"get": location(unit["source"], files, start, start + len(body))},
                       interfaces={"get": location(unit["source"], files, 0, start - 2)})
        with patch("model_agent.generate", return_value=(preamble, {})) as generate:
            edited, index, _ = initializer_preamble(
                self.root, self.root, [unit], unit, raw, mapping, symbol, {}, []
            )
        packet = generate.call_args.args[0]
        self.assertNotEqual(packet["expected"], packet["observed"])
        self.assertEqual(fragment(edited, index["functions"]["get"]), body.encode())
        self.assertEqual(index["sha256"], project_layout.fingerprint(edited))
        self.assertEqual(index["interfaces"]["get"]["span"][1], len(project_layout.include(unit)) + len(preamble))
