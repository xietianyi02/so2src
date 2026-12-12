"""Offline ELF fixtures for measured placement and C++ draft normalization."""

from pathlib import Path
import os
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import blink_toolchain
import dwarf_header_gen
import independent_verify
import layout_align
import link_gc
from obj_verify import Image
from permuter import cxx_abi, literal_order, placement
from stage_runtime import write_json
import toolchains
from verifier import static_init
import verify_boundaries


class Placement(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.cc = [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2",
                   "-ffunction-sections", "-fdata-sections"]
        self.tu = dict(source="unit.cpp", object="unit_00.o", language="c++")

    def compile(self, body, name, *args):
        (self.root / "unit.cpp").write_text(body)
        subprocess.run([*self.cc, *args, "-c", "unit.cpp", "-o", "unit_00.o"], check=True, cwd=self.root)
        return self.link(name)

    def link(self, name, *args):
        subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "unit_00.o", *args, "-o", name],
                       check=True, cwd=self.root)
        return self.root / name

    def test_partial_initialization_is_a_real_trap_and_preserves_references(self):
        source = self.tu["source"]
        header = "include/batch.hpp"
        tu = dict(self.tu, addresses=[100], extraHeaders=[header])
        init = dict(name="_GLOBAL__sub_I_unit.cpp", address=100)
        spec = self.root / "project.json"
        write_json(spec, dict(units=[tu]))
        (self.root / "include").mkdir()
        (self.root / header).write_text("static int extra = compute(3);\n")
        code = """int compute(int);
#include "batch.hpp"
namespace T {
static int value = compute(2);
static int another = value + 1;
static int preserved = 7;
}
int inspect() { return T::preserved; }
"""
        path = self.root / source
        path.write_text(code)
        def isolate(exact):
            return static_init.isolate(self.root, [source, header], toolchains.HOST, [init], exact)
        self.assertIsNone(isolate({init["name"]}))
        write_json(spec, dict(units=[tu, dict(tu, source="other.cpp")]))
        self.assertIsNone(isolate(set()))
        self.assertEqual(path.read_text(), code)
        write_json(spec, dict(units=[tu]))
        name, location = isolate(set())
        self.assertEqual(name, init["name"])
        self.assertIn("preserved = 7", path.read_text())
        self.assertNotIn("compute(3)", (self.root / header).read_text())
        self.assertNotIn("compute(2)", path.read_text())
        self.assertNotIn("another =", path.read_text())
        removed = (self.root / location["reference"]).read_text()
        self.assertIn("value = compute(2)", removed)
        self.assertIn("extra = compute(3)", removed)
        self.compile(path.read_text(), "isolated.so", "-Iinclude")
        with (self.root / self.tu["object"]).open("rb") as f:
            image = Image(ELFFile(f))
            self.assertNotIn(name, image.functions)
            span, = (s for n, spans in image.functions.items() if static_init.TRAP_NAME in n for s in spans)
            self.assertTrue(verify_boundaries._trap(image, span))
        verify_boundaries.require_load_traps(self.root, [self.tu["object"]])
        # An emitted reference to the dependent variable protects the
        # initializer transitively. An unverified live body is never waived.
        path.write_text(code.replace("return T::preserved;", "return T::another;"))
        self.assertIsNone(isolate(set()))
        self.assertIn("compute(2)", path.read_text())

    def test_namespace_typedef_chain_preserves_type(self):
        src = """namespace Channel { namespace Tags {
            using Index = unsigned short; using Ticket = Index;
            using Ref = Ticket *; Ticket get(Ref p) { return *p; }
        }}"""
        self.compile(src, "typed.so", "-g", "-fstandalone-debug")
        with (self.root / "unit_00.o").open("rb") as stream:
            cu = next(ELFFile(stream).get_dwarf_info().iter_CUs())
            header, _ = dwarf_header_gen.header(cu)
        self.assertIn("Ticket;", header)
        self.assertNotIn("Ref;", header)
        (self.root / "types.hpp").write_text(header)
        self.compile('#include "types.hpp"\nstatic_assert(__is_same(Channel::Tags::Ticket, unsigned short), "type");',
                     "typed2.so")

    def test_measured_sections_restore_order_without_editing_source(self):
        first = 'extern "C" int increment(int a) { return a + 3; }\n'
        second = 'extern "C" int scale(int b) { return b * 41; }\n'
        original = self.compile(first + second, "original.so")
        draft = self.compile(second + first, "candidate.so")
        before, after = map(layout_align.evidence, (original, draft))
        config = dict(flags=["-O2"], ldflags=[], layout={})
        args = original, self.root, toolchains.HOST, [], [self.tu], {"unit.cpp": (second + first).encode()}, config, before
        self.assertIsNone(placement.proposal(*args, before, layout_only=True))
        text, settings = placement.proposal(*args, after, layout_only=True)
        self.assertEqual(text["unit.cpp"].decode(), second + first)
        self.assertTrue(placement.place(original, self.root, [self.tu], settings))
        layout_align.materialize(self.root, settings["layout"])
        fixed = self.link("fixed.so", *settings["ldflags"])
        self.assertFalse(independent_verify.verify(original, draft, self.root / "before")["exact"])
        self.assertTrue(independent_verify.verify(original, fixed, self.root / "after")["exact"])
        self.assertEqual(config["layout"], {})
        # An oversized interior function must not steal the next slot. The
        # last function can grow and the following outputs advance safely.
        large = "{volatile int v = 1; for (int i=0; i<90; i++) v *= i+1; return v;}"
        self.compile('extern "C" int increment()' + large + 'extern "C" int scale()' + large, "grown.so")
        with original.open("rb") as stream:
            selected = link_gc.input_order(ELFFile(stream), self.root, [self.tu])
        self.assertEqual([s for _, s in selected[".text"]], [".text.scale"])

    def test_relocatable_scan_reorders_sections_and_keeps_compiler_object(self):
        declarations = 'extern "C" int x(),y();\n'
        left = 'extern "C" int left() { return x() + 20; }\n'
        right = 'extern "C" int right() { return y() + 32; }\n'
        original = self.compile(declarations + left + right, "original.so", "-fno-plt")
        draft = self.compile(declarations + right + left, "candidate.so", "-fno-plt")
        before, after = map(layout_align.evidence, (original, draft))
        self.assertNotEqual(before["gotOrder"], after["gotOrder"])
        original_obj = (self.root / "unit_00.o").read_bytes()
        cfg = dict(flags=["-ffunction-sections"], ldflags=[], layout={})
        self.assertTrue(placement.place(original, self.root, [self.tu], cfg))
        args = self.root, original, [self.tu], toolchains.HOST, cfg
        self.assertIsNone(link_gc.relocation_order(*args, before, after))
        args = self.root, original, [self.tu], {"kind": "blink"}, cfg
        self.assertIsNone(link_gc.relocation_order(*args, before, before))
        trial = link_gc.relocation_order(*args, before, after)
        self.assertTrue(trial["linkOnly"])
        self.assertNotIn("inputOrder", cfg["layout"])
        layout_align.materialize(self.root, trial["layout"])
        subprocess.run([toolchains.ZIG, "ld.lld", "-r", "-T", "input-order.ld", "unit_00.o", "-o", "ordered_0.o"],
                       check=True, cwd=self.root)
        self.assertEqual((self.root / "unit_00.o").read_bytes(), original_obj)
        with (self.root / "ordered_0.o").open("rb") as f:
            sections = [s.name for s in ELFFile(f).iter_sections()]
        self.assertLess(sections.index(".text.left"), sections.index(".text.right"))
        with self.assertRaises(ValueError):
            link_gc.relocation_script([".text.safe", ".text.*"])
        with self.assertRaises(ValueError):
            layout_align.materialize(self.root, dict(localDestructors=["*"]))

    def test_alias_retargets_both_links_only_for_one_body(self):
        script = ("  .text : { KEEP(*(.text))\n    KEEP(*(.text.temp))\n    KEEP(*(.text.temp2))\n"
                  "  } :p1\n  .text.unplaced : { *(.text.*) } :p1\n")
        cfg = dict(flags=["-ffunction-sections", "-mconstructor-aliases"],
                   ldflags=["--gc-sections", "--icf=none"],
                   layout=dict(lld=True, linkScript=script, inputOrder=[".text.temp", ".text.temp2"]))
        old = {"order": {".text": [(1, "published"), (2, "temp2")]}}
        def attempt(*names):
            return link_gc.alias_settings(cfg, old, {"aliases": [names]})
        result = attempt("published", "temp")
        layout = result["layout"]
        self.assertEqual(layout["inputOrder"], [".text.published", ".text.temp2"])
        self.assertIn("KEEP(*(.text.published))", layout["linkScript"])
        self.assertIn("KEEP(*(.text.temp2))", layout["linkScript"])
        self.assertNotIn(".text.unplaced", layout["linkScript"])
        self.assertIn("*(.text.*)", layout["linkScript"])
        self.assertEqual(result["flags"], ["-ffunction-sections"])
        self.assertEqual(result["ldflags"], ["--gc-sections", "--icf=all"])
        self.assertEqual(cfg["layout"]["linkScript"], script)
        self.assertEqual(cfg["layout"]["inputOrder"][0], ".text.temp")
        for group in (("published", "temp", "extra"), ("temp", "temp2"), ("abc", "temp"), ("published", "*")):
            self.assertIsNone(attempt(*group))
        cfg["layout"]["inputOrder"].append(".text.published")
        self.assertIsNone(attempt("temp", "published"))

    def test_historical_linker_restores_got_first_use_order(self):
        # LLD 10 allocates GOT slots on first relocation. Newer LLD may
        # allocate in symbol-table order, independently of the section order.
        profile = blink_toolchain.discover(
            dict(producers=["clang version 10.0.0"], comments=["Linker: LLD 10.0.0"]), toolchains.default_data())
        if not profile:
            self.skipTest("Linux clang/LLD 10 toolchain is not installed")
        env = dict(os.environ, SO2SRC_BLINK_ROOT=profile["root"], SO2SRC_SYSROOT=profile["sysroot"])

        def link(name, *args):
            target = self.root / name
            cmd = blink_toolchain.shell(profile) + 'guest "$@" --no-threads -o -'
            with target.open("wb") as f:
                subprocess.run(["/bin/sh", "-ec", cmd, "ld", profile["ld"], *args],
                               stdout=f, check=True, cwd=self.root, env=env)
            return target

        head = 'extern "C" int x(), y();\n'
        left = 'extern "C" int left() { return x() + 20; }\n'
        right = 'extern "C" int right() { return y() + 32; }\n'
        self.compile(head + left + right, "one.so", "-fno-plt")
        original = link("original.so", "-shared", "unit_00.o")
        self.compile(head + right + left, "two.so", "-fno-plt")
        draft = link("candidate.so", "-shared", "unit_00.o")
        before, after = map(layout_align.evidence, (original, draft))
        self.assertNotEqual(before["gotOrder"], after["gotOrder"])
        cfg = dict(flags=["-ffunction-sections"], ldflags=[], layout={})
        self.assertTrue(placement.place(original, self.root, [self.tu], cfg))
        trial = link_gc.relocation_order(self.root, original, [self.tu], profile, cfg, before, after)
        layout_align.materialize(self.root, trial["layout"])
        link("ordered_0.o", "-r", "-T", "input-order.ld", "unit_00.o")
        restored = link("restored.so", "-shared", "-T", "section-order.ld", "ordered_0.o")
        self.assertEqual(layout_align.evidence(restored)["gotOrder"], before["gotOrder"])
        self.assertTrue(independent_verify.verify(original, restored, self.root / "result")["exact"])

    def test_aggregate_pointer_read_needs_every_byte_and_relocation(self):
        code = '''struct Pair { const char *key; unsigned long mask; };
extern "C" __attribute__((used, visibility("hidden"))) const Pair pair = {"apple", 34};
'''
        original = self.compile(code, "original.so")

        def identity(path, width=16, damage=False):
            with path.open("rb") as stream:
                elf = ELFFile(stream)
                sym, = elf.get_section_by_name(".symtab").get_symbol_by_name("pair")
                image = Image(elf)
                section = sym["st_shndx"]
                offset = sym["st_value"] - image.sections[section]["sh_addr"]
                if damage:
                    image.relocations[section][offset + 6] = None
                return image.constant(section, offset, width)

        expected = identity(original)
        obj = self.root / "unit_00.o"
        self.assertIsNotNone(expected)
        self.assertEqual(expected, identity(obj))
        self.assertIsNone(identity(obj, damage=True))
        self.assertIsNone(identity(obj, 32))
        for edit in (code.replace("34", "35"), code.replace("apple", "melon")):
            self.compile(edit, "other.so")
            self.assertNotEqual(expected, identity(obj))

    def test_imported_nested_opaque_pointer_and_weak_method(self):
        draft = '''namespace Music {
struct Note;
struct Line { Line(const Note*, unsigned); int read(); };
int Line::read() { return 3; }
Line build(unsigned long *p) { return Line(reinterpret_cast<const Note *>(p), 7); }
}'''
        target = (draft.replace("Line {", "Line { struct Note;")
                  .replace("cast<const Note", "cast<const Line::Note")
                  .replace("int Line::read", "__attribute__((weak)) int Line::read"))
        original = self.compile(target, "orig.so")
        candidate = self.compile(draft, "candidate.so")
        old, new = map(layout_align.evidence, (original, candidate))
        cfg = dict(flags=[], ldflags=[], layout={})
        parts, options = cxx_abi.trial(original, self.root, [self.tu], [draft], toolchains.HOST, cfg, old, new)
        self.assertIn("cast<const Line::Note", parts[0])
        self.assertEqual(cfg, options)
        rebuilt = self.compile(parts[0], "rebuilt.so")
        fixed = layout_align.evidence(rebuilt)
        self.assertEqual(old["bindings"], fixed["bindings"])
        self.assertEqual(old["functionBindings"], fixed["functionBindings"])
        self.assertIsNone(cxx_abi.trial(original, self.root, [self.tu], parts, toolchains.HOST, cfg, old, fixed))

        spaced = draft.replace("return Line(", "const int unused = 1; return Line(").replace(
            "reinterpret_cast<const Note *>(p)", "reinterpret_cast  < Note const * > ( p )")
        candidate = self.compile(spaced, "spaced.so")
        parts, _ = cxx_abi.trial(original, self.root, [self.tu], [spaced], toolchains.HOST,
                                 cfg, old, layout_align.evidence(candidate))
        actual = layout_align.evidence(self.compile(parts[0], "spaced-rebuilt.so"))
        self.assertEqual(old["bindings"], actual["bindings"])
        self.assertEqual(old["functionBindings"], actual["functionBindings"])

    def test_packed_alignment_uses_declared_record_and_respects_variable_alignment(self):
        for specifier, expected in (("", {".bss.test": 4}), ("alignas(16)", {})):
            code = ("struct __attribute__((packed, aligned(4))) Row { unsigned word; }; "
                    "using Cell = Row; " + specifier + " static Cell item; int get(){return item.word;}")
            (self.root / "unit.cpp").write_text(code)
            candidates = {".bss.test": (self.tu, "_ZL4item", 0x104)}
            self.assertEqual(link_gc._packed_alignments(self.root, toolchains.HOST, candidates,
                                                        [(0x104, ".bss.test")]), expected)

    def test_boundary_visibility_uses_attribute_ranges(self):
        for attr in ('__attribute__(( visibility ( "protected" ) , aligned(8) ))',
                     '[[gnu::aligned(8), gnu::visibility("protected")]]'):
            code = ('extern "C" { typedef int Number; ' + attr + ' extern Number edge[]; } '
                    'extern "C" int read_edge() { int unused; return edge[0]; }')
            (self.root / "unit.cpp").write_text(code)
            changed = placement.ordered_part(self.root, self.tu, toolchains.HOST, code, {}, {"edge"}, [])
            self.assertNotIn("protected", changed)
            self.assertIn("aligned(8)", changed)
            self.compile(changed, "visible.so")

    def test_literal_order_cannot_import_unspelled_bytes(self):
        code = 'extern "C" const char *pick(bool x){ return x ? "one" : "two"; }'
        self.compile(code, "source.so")
        with (self.root / "unit_00.o").open("rb") as stream:
            elf = ELFFile(stream)
            self.assertEqual(literal_order._pool(elf, code), (8, {b"one", b"two"}))
            self.assertIsNone(literal_order._pool(elf, code.replace("two", "six")))

    def test_only_narrow_indices_and_contiguous_functions_are_reordered(self):
        code = """extern int data[200000];
extern "C" int first(unsigned short x) {return data[x + 2];}
extern "C" int second(unsigned x) {return data[x + 3];}
"""
        def edit(src):
            (self.root / "unit.cpp").write_text(src)
            return placement.ordered_part(self.root, self.tu, toolchains.HOST, src, {}, set(), ["second"])
        changed = edit(code)
        self.assertLess(changed.index("second("), changed.index("first("))
        self.assertIn("(data + 2)[x]", changed)
        self.assertIn("data[x + 3]", changed)
        guarded = edit(code.replace('extern "C" int second', 'int separator;\nextern "C" int second'))
        self.assertLess(guarded.index("first("), guarded.index("second("))

    def test_multibyte_constant_and_indirect_section_boundary(self):
        class Section(dict):
            name = ".rodata"

        im = Image.__new__(Image)
        im.literal_pools, im.linked = {}, True
        im.readonly_objects, im.object_counts = {0: []}, {}
        section = Section(sh_flags=34, sh_type="SHT_PROGBITS", sh_size=8, sh_entsize=0, sh_addr=0)
        im.sections = [section]
        im.data = lambda _: b"\0abc\0def"
        self.assertEqual(im.constant(0, 0, 1), ("string", "00"))
        self.assertEqual(im.constant(0, 0, 4), ("constant", "00616263"))
        im.relocations = {None: {}}
        im.readonly_objects[0] = [(0, 8, "header")]
        im.object_counts["header"] = 1
        record = im.constant(0, 1, 0)
        self.assertEqual(record[:4], ("readonly-object", "header", 8, 1))
        im.data = lambda _: b"\0abc\0deg"
        self.assertNotEqual(im.constant(0, 1, 0), record)
        im.readonly_objects[0].append((6, 2, "alias"))
        self.assertIsNone(im.constant(0, 1, 0))
        im.readonly_objects[0].clear()
        im.boundaries = {"__start_list": (256, ("section-boundary", "__start_list", "aa"))}
        im.plt = {}
        im.relocations = {None: {64: SimpleNamespace(kind=8, name="", addend=256)}}
        im.locate = lambda _: (0, 0)
        im.function = lambda *_: None
        row = SimpleNamespace(target=64, insn=SimpleNamespace(memory_size=0))
        expected = ("got-boundary", "__start_list", "aa")
        self.assertNotEqual(im.original_target(row, "__start_list"), expected)
        section.name = ".got"
        self.assertEqual(im.original_target(row, "__start_list"), expected)
        im.relocations[None][64].addend += 1
        self.assertNotEqual(im.original_target(row, "__start_list"), expected)
