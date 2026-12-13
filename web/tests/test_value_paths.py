"""Exercise the draft transformations against unrelated C++ translation units."""

import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import block_diff
import clang_frontend
import local_search
import toolchains
from permuter import copy_paths, emission
from permuter.ast_edits import nodes
from source_batches import descendants, parse
from verifier import isolate, record_bounds


class Transformations(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.tu = {"source": "fixture.cpp", "language": "c++", "object": "test.o"}

    def load(self, code):
        self.raw = code.encode()
        (self.root / self.tu["source"]).write_bytes(self.raw)
        self.tree = parse(code, "c++")
        self.ast = clang_frontend.tree(self.root, self.tu, toolchains.HOST)
        self.assertTrue(self.ast, code)
        self.functions = list(descendants(self.tree, "function_definition"))

    def rewrite(self, edits):
        data = self.raw
        last = len(data)
        changes = sorted(edits, reverse=True)
        self.assertTrue(changes)
        for a, b, text in changes:
            self.assertLessEqual(b, last)
            last = a
            data = data[:a] + text + data[b:]
        self.load(data.decode())
        return data

    def test_nonreturning_call_contract_covers_all_uses(self):
        declaration = "namespace Log { __attribute__((noreturn)) void stop(int); }\n"
        body = "void work(int n) { if (n) { Log::stop(n); } Log::stop(1); }"

        def apply(code):
            self.load(declaration + code)
            name = next(n["mangledName"] for n in nodes(self.ast) if n.get("name") == "stop")
            return list(copy_paths.local_exit(name, self.ast, self.raw, self.tree, 0))

        result = self.rewrite(apply(body))
        self.assertEqual(result.count(b"__builtin_unreachable();"), 2)
        self.assertNotIn(b"noreturn", result)
        self.assertFalse(apply(body + "\nauto handler = &Log::stop;"))
        self.assertIn(b"__builtin_unreachable", self.rewrite(apply("void work(int n) { if (n) Log::stop(n); }")))
        self.assertFalse(apply("#define FINISH Log::stop(1)\nvoid work(){ FINISH; }"))

    def compile(self, raw):
        subprocess.run(
            [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-std=c++14", "-x", "c++",
             "-O2", "-fPIC", "-c", "-", "-o", "test.o"],
            cwd=self.root, input=raw, capture_output=True, check=True,
        )

    def variants(self, code, label):
        self.load(code)
        row = {"object": {"alignment": {"eligibleOperators": dict.fromkeys(block_diff.OPERATORS, True)}}}
        with patch.dict(os.environ, SO2SRC_TOOL_FIRST="1", SO2SRC_LOCAL_TRIALS="8"):
            return [src for name, src in local_search.candidates(
                self.raw, "c++", row, context=(self.ast, 0)) if name.startswith(label)]

    def check_family(self, code, label):
        edits = self.variants(code, label)
        self.assertTrue(edits, (label, code))
        for src in edits:
            self.compile(src)
        return edits

    def test_widening_uses_canonical_types_and_actual_cast(self):
        for narrow, wide, expr, extra in (
            ("unsigned", "unsigned long", "number >> 5", ""),
            ("const unsigned int", "unsigned long long", "number % 47u", "int scratch;"),
            ("uint32_t", "size_t", "number * 7U", "int a; int b;"),
            ("const Key", "Length", "number + 1U", "int a;"),
        ):
            with self.subTest(narrow=narrow, wide=wide):
                code = ("typedef unsigned int uint32_t; using size_t = unsigned long;"
                        "using Key = uint32_t; typedef size_t Length;"
                        f"{wide} f({narrow} number) {{ {extra} return {expr}; }}")
                (src,) = self.check_family(code, "分离整数扩展")
                self.assertEqual(src.count(expr.encode()), 1)
        for code in (
            "void emit(unsigned long); void f(unsigned long x){ auto i = unsigned(x >> 4); emit(i); }",
            "using U=unsigned; using W=unsigned long; void emit(W); void f(U a){ int t; const U b=a%5; ::emit(b); }",
            "unsigned long f(unsigned x){ if(x) { int k; return static_cast<unsigned long>(x * x); } return 0; }",
        ):
            self.check_family(code, "分离整数扩展")

    def test_widening_and_early_exit_survive_aliases_renames_and_interleaved_locals(self):
        for narrow, wide, x, y, extra in (("unsigned", "unsigned long", "a", "b", ""),
                                          ("Scalar", "Width", "a", "b", ""),
                                          ("Scalar", "Width", "left", "right", ""),
                                          ("Scalar", "Width", "left", "right", "int unrelated;")):
            with self.subTest(narrow=narrow, wide=wide, x=x, extra=extra):
                code = ("typedef unsigned Base; using Scalar=Base; using Word=unsigned long; typedef Word Width;"
                        f"{wide} mix({narrow} {x}, {narrow} {y}){{{extra}"
                        f"return ({wide})({x}+3u) + ({wide})({y}*5u);}}")
                variants = self.check_family(code, "分离整数扩展")
                self.assertEqual(len(variants), 2)
                for variant in variants:
                    further, = self.check_family(variant.decode(), "分离整数扩展")
                    self.assertFalse(self.variants(further.decode(), "分离整数扩展"))
                guard = (f"using Scalar=unsigned; void work({narrow} {x}){{"
                         f"if({x}){{{extra} return;}} {x}++;}}")
                self.check_family(guard, "翻转提前返回")
                self.assertEqual(len(self.check_family(guard, "条件分支预测")), 2)

    def test_guard_does_not_inherit_sibling_lifetimes_or_other_arms(self):
        for typ, name, extra in (("unsigned", "x", ""), ("Id", "x", ""),
                                 ("Id", "token", ""), ("Id", "token", "int unrelated;")):
            with self.subTest(typ=typ, name=name, extra=extra):
                code = ("using Id=unsigned; struct Guard { Guard(); ~Guard(); }; "
                        f"int f({typ} {name}){{ {{ Guard done; }} {extra}"
                        f"if({name}>2) return 1; if({name}==2){{ Guard active; return 2; }}"
                        "Guard later; return 3;}")
                self.assertEqual(len(self.check_family(code, "翻转提前返回")), 1)
                self.assertEqual(len(self.check_family(code, "条件分支预测")), 2)

    def test_no_cfg_rewrite_across_nontrivial_lifetime(self):
        for text in ("Guard g; if (x) return 1;", "if (x) { Guard g; return 1; }",
                     "try { if (x) return 1; } catch (...) {return 2;}"):
            code = "struct Guard { ~Guard(); }; int f(int x){" + text + "return 3;}"
            self.assertFalse(self.variants(code, "翻转提前返回"))
            self.assertFalse(self.variants(code, "条件分支预测"))

    def test_completed_temporary_and_live_non_exiting_scalar_branch(self):
        prefix = "struct Handle { Handle(); ~Handle(); }; int read(const Handle &); "
        for code in ("int f(){ int a=read(Handle()); if(a) return 1; return 0; }",
                     "int f(int a){ Handle alive; if(a) a+=1; return a; }"):
            self.assertEqual(len(self.check_family(prefix + code, "条件分支预测")), 2)

    def test_localized_width_does_not_escape_its_line_table_range(self):
        row = dict(object=dict(alignment=dict(eligibleOperators={"widening": True},
            localRanges={"widening": [dict(candidate=["0x10", "0x18"])]})))
        for narrow, wide, arg, extra in (("unsigned", "unsigned long", "n", ""),
                                         ("Key", "Size", "n", ""), ("Key", "Size", "input", ""),
                                         ("Key", "Size", "input", "int spare;")):
            raw = ("typedef unsigned Key; using Size=unsigned long; "
                   f"{wide} f({narrow} {arg}){{ {extra} if({arg}) {{ return {arg}+2u; }} "
                   f"{{ return {arg}+7u; }} }}").encode()
            unscoped = dict(object=dict(alignment=dict(eligibleOperators={"widening": True})))
            self.assertEqual(len(list(local_search.proposals(raw, "c++", unscoped))), 2)
            self.assertFalse(list(local_search.proposals(raw, "c++", row)))
            points = [(12, 20, raw.index(b"+7u")), (26, 30, raw.index(b"+2u"))]
            proposal, = local_search.proposals(raw, "c++", row, locations=lambda: points)
            self.assertIn(f"= ({arg}+7u);".encode(), proposal[-1])
            self.assertIn(f"return {arg}+2u;".encode(), proposal[-1])

    def test_no_speculation_across_side_effects_or_short_circuit(self):
        for code in (
            "unsigned long f(volatile unsigned i){return i + 1U;}",
            "unsigned long f(int i){return i + 1;}",
            "unsigned long f(unsigned i){return ++i;}",
            "unsigned g(); unsigned long f(){return g();}",
            "void g(unsigned long, unsigned); void f(unsigned i){g(i, ++i);}",
            "bool f(unsigned i) {return i && (unsigned long)(2u/i);}",
            "unsigned long f(unsigned i){return i ? (unsigned long)(4u/i) : 0ul;}",
        ):
            self.assertFalse(self.variants(code, "分离整数扩展"), code)

    def test_return_inline_preserves_unrelated_declarations_and_binding(self):
        row = dict(object=dict(alignment=dict(eligibleOperators={"_expressions": True})))

        def variants(code):
            return [source for label, source in local_search.candidates(code.encode(), "c", row)
                    if label.startswith("内联返回临时量")]

        for ty, name, other in (("int", "v", ""), ("Key", "renamed", "Key spare;"),
                                ("Key", "renamed", "int irrelevant=x+2;")):
            code = f"typedef int Key; int f(int x){{{ty} {name}=x+1; {other} return {name};}}"
            with self.subTest(code=code):
                edited, = variants(code)
                self.assertIn(other.encode(), edited)
                self.assertIn(b"return (int)(x+1);", edited)
                self.compile(edited)
        for other in ("int x=0;", "x++;", "volatile int a=x;", "int copy=v;"):
            self.assertFalse(variants(f"int x; int f(void){{int v=x+1; {other} return v;}}"))

    def test_constant_evaluation_of_variants_at_integer_boundaries(self):
        # Let the target language evaluate both outcomes. In particular, the
        # 32-bit addition must finish before the conversion to unsigned long.
        for label, code in (
            ("分离整数扩展", ("constexpr unsigned long f(unsigned x){ return x+1u; }"
             'static_assert(f(~0u)==0 && f(7)==8, "wrap");')),
            ("交换局部声明", ("constexpr int f(int n){ int a=n+1; const int b=n-2; return a*b; }"
             'static_assert(f(0)==-2 && f(3)==4, "order");')),
            ("重结合数组下标", ("constexpr int data[4]={1,3,5,7};"
             "constexpr int f(const int *p, unsigned char x){return p[x+1];}"
             'static_assert(f(data,0)==3 && f(data,2)==7, "index");')),
            ("翻转提前返回", ("constexpr int f(int x){ int y=x+1; if(y<3)return 6; return y; }"
             'static_assert(f(1)==6 && f(2)==3, "guard");')),
            ("互换条件分支", ("constexpr int f(int x){if(x)return -1; else return 2;}"
             'static_assert(f(0)==2 && f(-7)==-1, "branch");')),
        ):
            with self.subTest(label=label):
                self.check_family(code, label)

    def test_branch_hints_and_inversion_anywhere(self):
        for param, condition, extra in (
            ("unsigned x", "x != 0", ""),
            ("const int x", "x < 123", "int before;"),
            ("const ID x", "(x & 7)", "unsigned a; unsigned b;"),
        ):
            for stmt, family in (("return;", "翻转提前返回"),
                                 ("{ return; }", "翻转提前返回"),
                                 ("x1++; else x1--;", "互换条件分支")):
                code = f"using ID=unsigned; void f({param}){{int x1=0; {extra} if({condition}) {stmt} ++x1;}}"
                self.check_family(code, family)
                self.assertEqual(len(self.check_family(code, "条件分支预测")), 2)
        for expr in ("++x", "x=4", "go()", "v", "x && go()"):
            code = "int go(); volatile int v; void f(int x){if (" + expr + ") return;}"
            self.assertFalse(self.variants(code, "条件分支预测"))
            self.assertFalse(self.variants(code, "翻转提前返回"))

    def test_independent_local_declarations(self):
        for ty, extra in (("unsigned", ""), ("const Word", "int pre;"), ("uint32_t", "int pre; int other;")):
            code = ("using Word=unsigned; typedef Word uint32_t;"
                    f"int f(unsigned x){{{extra} {ty} a=x*2; {ty} b=x+4; return a+b;}}")
            variants = self.check_family(code, "交换局部声明")
            self.assertTrue(any(v.index(b"b=x+4") < v.index(b"a=x*2") for v in variants))
        for fragment in ("int a=x; int b=a;", "int a=++x; int b=x;", "int a=g(); int b=x;",
                         "int a=v; int b=x;", "volatile int a=1; int b=2;",
                         "int a=(x=5); int b=x;", "int z=x; int x=3;"):
            code = "int g(); volatile int v; void f(int x){{" + fragment + "}}"
            self.assertFalse(self.variants(code, "交换局部声明"), fragment)

    def test_index_round_trip_canonical_types_and_bounds(self):
        for ty, extra in (("unsigned short", ""), ("const Index", "int p;"), ("Byte", "int u; int v;")):
            code = ("using Index=unsigned short; typedef unsigned char Byte; extern int values[100000];"
                    f"int f({ty} n){{{extra} return values [ (n) + 0x10 ];}}")
            (src,) = self.check_family(code, "重结合数组下标")
            self.assertIn(b"(values + 0x10)[(n)]", src)
            (reverse,) = self.check_family(src.decode(), "重结合数组下标")
            self.assertIn(b"values[(n) + 0x10]", reverse)
        for ty, index in (("unsigned int", "i+1"), ("volatile unsigned short", "i+2"),
                          ("unsigned short", "i+2147483647"), ("short", "i+2"),
                          ("unsigned short", "i++ + 2"), ("unsigned short", "i+g()")):
            code = f"int g(); int data[8]; int f({ty} i){{ return data[{index}]; }}"
            self.assertFalse(self.variants(code, "重结合数组下标"), code)

    def test_noreturn_spelling_and_qualified_direct_calls(self):
        for decl, call in (
            ("[[noreturn]] void stop(ID);", "stop"),
            ("void stop ( unsigned ) __attribute__ (( noreturn ));", "::stop"),
            ("namespace App { __attribute__((noinline, noreturn)) void stop(const ID); }", "App::stop"),
            ("namespace App { [[noreturn]] void stop(unsigned); }", "::App::stop"),
            ("namespace std { [[noreturn]] void stop(unsigned); }", "std::stop"),
        ):
            with self.subTest(decl=decl):
                self.load(f"using ID=unsigned; {decl} void f(ID x){{int k; if(x){{{call} (x);}} {call}(7);}}")
                target = next(n["mangledName"] for n in nodes(self.ast) if n.get("name") == "stop")
                result = self.rewrite(copy_paths.local_exit(target, self.ast, self.raw, self.tree, 0))
                self.assertEqual(result.count(b"__builtin_unreachable();"), 2)
                self.assertNotIn(b"noreturn", result)
                self.compile(result)

    def test_header_context_and_nonzero_byte_offset(self):
        (self.root / "sizes.h").write_text("using Slot=unsigned int; using Size=unsigned long;\n")
        header = '#include "sizes.h"\n// 中文字节偏移\nint before(){return 1;}\n'
        fragment = "Size f(Slot i){ return i%7u; }"
        self.load(header + fragment)
        row = {"object": {"alignment": {"eligibleOperators": dict.fromkeys(block_diff.OPERATORS, True)}}}
        with patch.dict(os.environ, SO2SRC_TOOL_FIRST="1", SO2SRC_LOCAL_TRIALS="8"):
            trials = list(local_search.candidates(fragment.encode(), "c++", row, context=(self.ast, len(header.encode()))))
        (label, result), = trials
        self.assertIn("分离整数扩展", label)
        self.compile(header.encode() + result)

    def test_deferred_calls_do_not_cross_unwind_groups(self):
        rows = [{"name": n, "cie": cie} for n, cie in [("early", 0), ("strong", 0), ("late", 0), ("other", 1)]]
        order = {u["name"]: i for i, u in enumerate(rows)}
        bindings = dict.fromkeys(order, "STB_WEAK")
        bindings["strong"] = "STB_GLOBAL"
        self.assertEqual(emission._late_calls(rows, order, bindings), {"late": 0})

    def test_record_bounds_require_compiler_and_debug_agreement(self):
        self.load("namespace N { struct Table { unsigned a; unsigned b; int query() const; }; }")
        item = record_bounds._measure(self.root, self.tu, toolchains.HOST, {"N::Table": ["a", "b"]})["N::Table"]
        self.assertEqual(item, (1, 8, [("a", 0, 4), ("b", 4, 4)]))
        slots = (16, [(0, "a"), (4, "b"), (8, "c")])
        tail, checks = record_bounds._checks("Table", slots, item, 12)
        self.assertIn(b"tail[8]", tail)
        self.assertIn(b"__builtin_offsetof", checks)
        for bad in [(0, 8, item[2]), (1, 8, [("b", 0, 4)]), (1, 8, [("a", 0, 5)])]:
            self.assertIsNone(record_bounds._checks("Table", slots, bad, 4))
        self.assertIsNone(record_bounds._checks("Table", slots, item, 20))

    def test_recovered_parser_ranges_need_clang_bijection(self):
        self.load("int get(){return 3;}\nint put(int v){return v*2;}")
        defs = clang_frontend.definitions(self.ast, 0, self.raw)
        def same(functions, definitions):
            return isolate._confirmed_bodies(self.ast, self.raw, functions, definitions)
        self.assertTrue(same(self.functions, defs))
        self.assertFalse(same(self.functions, defs[:1]))
        moved = [(n, a+1, b, pinned) for n, a, b, pinned in defs]
        self.assertFalse(same(self.functions, moved))
        self.assertFalse(same(self.functions, [defs[0], defs[0]]))

    def test_preincluded_literal_pool_preserves_navigation_ranges(self):
        source = b"const char* title() { return pool.text; }"
        (self.root / self.tu["source"]).write_bytes(source)
        header = "struct Labels { char text[4]; }; extern const Labels pool;\n"
        path = self.root / "layout-pool.h"
        path.write_text(header)
        profile = dict(toolchains.HOST, layout={"pool": header})
        roots = clang_frontend.tree(self.root, self.tu, profile)
        fn, = clang_frontend.definitions(roots, 0, source)
        self.assertEqual(fn[1:3], (0, len(source)))
        path.write_text(header + "// stale\n")
        self.assertFalse(clang_frontend.tree(self.root, self.tu, profile))


if __name__ == "__main__":
    unittest.main()
