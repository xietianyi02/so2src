"""Use real target preprocessors, loaders and mixed dynamic relocations."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import layout_align
import project_layout
from forensics import dwarf, header_probe, target_headers
from source_safety import safe_source
import toolchains


class HeaderDriver(unittest.TestCase):
    def test_gcc_conditional_includes_are_not_host_clang_includes(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        include = root / "usr/include/c++/trial"
        (include / "bits").mkdir(parents=True)
        (include / "channel").write_text(
            "#if !defined(__clang__) && SELECT == 7 && __cplusplus >= 201703L\n"
            "#include <bits/path.h>\n#endif\n")
        (include / "bits/path.h").write_text('#include "detail.h"\n')
        (include / "bits/detail.h").write_text("namespace std { struct Ticket { int x; }; }\n")
        gxx = shutil.which("x86_64-linux-gnu-g++") or "g++"
        driver = root / "target"
        driver.write_text(f'#!/bin/sh\nexec "{gxx}" -nostdinc -isystem "{include}" "$@"\n')
        driver.chmod(0o700)
        profile = dict(kind="sysroot", cc=str(driver), language="c++", sysroot=str(root),
                       cflags=["-std=c++17", "-DSELECT=7"])
        with patch.object(toolchains, "host_clang", side_effect=AssertionError):
            profile = target_headers.with_roots(profile, [dict(language="c++")])
            self.assertEqual(profile["targetIncludeRoots"], [str(include)])
            path = str(include / "bits/detail.h")
            d = dict(file=path, origin="standard-library", targetHeader=dwarf.SourceFiles(None, profile).witness(path))
            self.assertEqual(target_headers.public_header(d, profile)["include"], "channel")
            self.assertIsNone(target_headers.public_header(d, dict(profile, cflags=["-std=c++14", "-DSELECT=7"])))
            records, failures = header_probe.check(profile, ["channel"], [("std::Ticket", 4, 4), ("std::Ticket", 4, 8)])
            self.assertTrue(records[-1]["ok"])
            self.assertIn("target-__alignof__", failures["std::Ticket", 4, 8])

    @unittest.skipUnless(os.getenv("SO2SRC_TEST_OCI_IMAGE"), "使用本机固定的 GCC 镜像")
    def test_pinned_oci_index_one_batch_per_dialect_and_real_syntax_probes(self):
        ident = subprocess.check_output(["docker", "image", "inspect", "-f", "{{.Id}}",
                                         os.environ["SO2SRC_TEST_OCI_IMAGE"]], text=True).strip()
        options = dict(kind="oci", imageId=ident, cc="x86_64-linux-gnu-gcc", language="c", cflags=["-std=c11"])
        target_headers._oci_index.cache_clear()
        with patch.object(toolchains, "host_clang", side_effect=AssertionError), patch.object(
                target_headers, "_run", wraps=target_headers._run) as runs:
            p = target_headers.with_roots(options, [dict(language="c")])
            roots, files, parents = target_headers.image_index(p, "c")
            self.assertTrue(roots)
            self.assertIn("stdint.h", parents["bits/stdint-uintn.h"])
            path = next(f for f in files if f.endswith("/bits/stdint-uintn.h"))
            with patch.object(Path, "read_bytes", side_effect=AssertionError("opened image path on host")):
                witness = dwarf.SourceFiles(None, p).witness(path)
                row = target_headers.public_header(dict(file=path, origin="system", targetHeader=witness), p)
                self.assertEqual(row["include"], "stdint.h")
                self.assertEqual(witness["sha256"], files[path])
            self.assertEqual(runs.call_count, 1)
            self.assertIn("--network=none", runs.call_args.args[0])
            target_headers.with_roots(dict(options, cflags=["-std=c11", "-DRETRY=1"]), [dict(language="c")])
            self.assertEqual(runs.call_count, 2)
        records, failures = header_probe.check(p, ["stdint.h"], [("uint32_t", 4, 4), ("uint64_t", 2, 8)])
        self.assertTrue(records[-1]["ok"])
        self.assertEqual(set(failures), {("uint64_t", 2, 8)})


class HeaderBindings(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.tu = dict(header="include/entry.h", source="src/entry.cpp", object="unit_00.o", language="c++")
        self.goal = {"_ZN3lib5Table5firstEi": {"got"}, "_ZN3lib3sumEi": {"got"}, "finish": {"plt"}}

    def compile(self, source, flag):
        project_layout.materialize(self.root, source, [self.tu])
        for name, data in source.items():
            safe_source(data.decode(), language="c++", declarations=name == self.tu["header"],
                        **project_layout.source_policy([self.tu]))
        subprocess.run(["x86_64-linux-gnu-g++", "-O2", "-fPIC", "-Werror=attributes", "-nostdlib",
                        "-Iinclude", flag, "-shared", self.tu["source"], "-o", "out.so"],
                       cwd=self.root, check=True)
        return layout_align.evidence(self.root / "out.so")["bindings"]

    def trials(self, source, candidate):
        return list(layout_align.binding_trials(project_layout.texts(source, [self.tu]), [self.tu],
                    self.goal, candidate, folder=self.root, profile=toolchains.HOST, source=source))

    def test_per_symbol_real_got_and_plt_with_header_spelling_invariance(self):
        for prefix, typ, param, local, extra in (
                ("", "int", "x", "v", ""), ("typedef int T; using Index=T;", "Index", "x", "v", ""),
                ("", "int", "other", "renamed", ""), ("", "int", "x", "v", "unsigned unused;")):
            self.tu["headerText"] = f"""{prefix}
namespace lib {{
{typ} sum({typ} {param});
struct Table {{ static {typ} first({typ} {param}); }};
}}
extern "C" int finish(int);"""
            body = f"""int run({typ} {local}) {{ {extra}
return (::lib::sum)({local}) + (lib::Table::first)({local}) + finish({local});
}}"""
            raw = project_layout.snapshot([self.tu], [body])
            for initial in ("-fno-plt", "-fplt"):
                bindings = self.compile(raw, initial)
                self.assertNotEqual(bindings, self.goal)
                flags, trial = self.trials(raw, bindings)[-1]
                self.assertEqual(flags, {"unit_00.o": ["-fplt"]})
                self.assertEqual(trial[self.tu["source"]], raw[self.tu["source"]])
                header = self.tu["header"]
                self.assertEqual((self.root / header).read_bytes(), raw[header])
                self.assertEqual(trial[header].count(b"__attribute__((noplt))"), 2)
                self.assertEqual(self.compile(trial, "-fplt"), self.goal)

    def test_reject_external_header_redeclaration_macro_effect_and_stale_bytes(self):
        self.goal = {"read_item": {"got"}, "finish": {"plt"}}
        proto = 'extern "C" int read_item(int);\n'
        for decl, arg, extra in ((proto * 2, "x", {}), (proto, "x++", {}),
                                 ("#define FN read_item\n" + proto.replace("read_item", "FN"), "x", {}),
                                 ('#include "external.h"\n', "x", {"include/external.h": proto})):
            self.tu.update(headerText=decl + 'extern "C" int finish(int);', extraHeaders=extra)
            source = project_layout.snapshot([self.tu], [f"int run(int x){{return read_item({arg}) + finish(0);}}"])
            project_layout.materialize(self.root, source, [self.tu])
            self.assertTrue(all(s == source for _, s in self.trials(source, {"finish": {"plt"}})))
        self.tu.update(headerText=proto + 'extern "C" int finish(int);', extraHeaders={})
        source = project_layout.snapshot([self.tu], ["int run(int x){return read_item(x)+finish(x);}"])
        project_layout.materialize(self.root, source, [self.tu])
        source[self.tu["header"]] += b"\n"
        self.assertTrue(all(s == source for _, s in self.trials(source, {"finish": {"plt"}})))

    def test_one_shared_spelling_is_patched_once_across_tus(self):
        self.tu["headerText"] = ('namespace lib { int sum(int); struct Table { static int first(int); }; } '
                                 'extern "C" int finish(int);')
        other = dict(self.tu, object="unit_01.o", source="src/other.cpp")
        units = [self.tu, other]
        raw = project_layout.snapshot(units, [
            f"int run{n}(int v){{return lib::sum(v) + lib::Table::first(v) + finish(v);}}" for n in range(2)])
        project_layout.materialize(self.root, raw, units)
        flags, trial = list(layout_align.binding_trials(project_layout.texts(raw, units), units, self.goal,
                           {s: {"plt"} for s in self.goal}, folder=self.root,
                           profile=toolchains.HOST, source=raw))[-1]
        self.assertEqual(set(flags), {u["object"] for u in units})
        self.assertEqual(trial["include/entry.h"].count(b"__attribute__((noplt))"), 2)
        self.assertEqual(project_layout.draft(self.root), raw)
