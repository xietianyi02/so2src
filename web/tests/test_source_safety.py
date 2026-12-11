import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_safety import safe_source


class SourceSafety(unittest.TestCase):
    def test_system_headers_and_intrinsics(self):
        for language, headers, body in [
            ("c++", ["vector", "string", "atomic", "memory", "new", "typeinfo"],
             "int f(){std::vector<int> v; return v.size();}"),
            ("c", ["immintrin.h", "x86intrin.h", "emmintrin.h", "sys/socket.h"],
             "__m128i f(__m128i x) { return _mm_add_epi32(x, x); }"),
        ]:
            source = "".join(f"#include <{h}>\n" for h in headers) + body + "\n"
            self.assertEqual(safe_source(source, language=language), source)

    def test_preprocessor_and_continuations(self):
        src = """#pragma once
#pragma pack(push, 1)
struct Pair { int a; char b; };
#pragma pack(pop)
#pragma pack(0)
#ifndef BASE
#define BASE 2
#endif
#ifdef BASE
#define ADD(x) \\
   ((x) + BASE)
#elif 0
#undef BASE
#else
#define ADD(x) (x)
#endif
int f(void){return ADD(7);}
"""
        self.assertEqual(safe_source(src), src)

    def test_benign_token_paste(self):
        src = "#include <stdint.h>\n#define CAT(a,b) a ## b\nint f(){int local_x=7;return CAT(local_,x);}"
        self.assertTrue(safe_source(src))

    def test_gnu_and_standard_attributes(self):
        src = ('__attribute__((musttail, cold, weak, alias("target"), constructor, aligned(16), '
               'visibility("hidden"))) int f(int x){return __builtin_popcount(x);}\n')
        self.assertEqual(safe_source(src), src)
        for lang in ("c", "c++"):
            src = '[[gnu::musttail]] int f(int x){if(x) [[likely]] return 1; return 0;}\n'
            self.assertEqual(safe_source(src, language=lang), src)
        self.assertTrue(safe_source('[[gnu::section(".rodata")]] const int x=1; int f(){return x;}'))

    def test_literals_comments_and_non_attribute_names(self):
        src = '''/* __asm__ section */ int f(){int naked=3; const char*s=R"tag("asm" #include)tag"; return naked;}'''
        self.assertTrue(safe_source(src, language="c++"))

    def test_unsafe_source_is_rejected_before_compilation(self):
        for source in (
            'void f(){asm("nop");}', 'void f(){__asm__ volatile("nop");}',
            '#define A(x) __asm__ volatile(x)\nvoid f(){A("nop");}',
            '#define A __as\\\nm__\nint f(){return 0;}',
            '#define JOIN(x,y) x ## y\nvoid f(){JOIN(as,m)("nop");}',
            '__attribute__((naked)) void f(){}', '[[gnu::__naked__]] void f(){}',
            '__attribute__((section(".text"))) int f(){return 0;}',
            '[[gnu::section(".text.inject")]] const char x[]={0}; int f(){return 0;}',
            '#define PLACE(x) [[gnu::x]]\nint f(){return 1;}\n#define FLAG naked',
            '#define UNUSED(x) _Pragma(x)\nint f(){return 0;}',
            '#if 0\nvoid dead(){__asm__("nop");}\n#endif\nint f(){return 1;}',
            '??=define X 1\nint f(){return 1;}',
        ):
            with self.subTest(source=source), self.assertRaises(ValueError):
                safe_source(source, language="c++")

    def test_include_provenance_and_directive_whitelist(self):
        for directive in ('#include "/etc/passwd"', '#include "../leak.h"', '#include "near.h"',
                          '#include </etc/passwd>', '#include <sys/../leak.h>', '#include MACRO',
                          '#include_next <stdio.h>', '#embed "file"', '#pragma clang section text="other"',
                          '#import "file"', '%:include "file"', '#pragma pack(1) junk', '#pragma pa ck(1)'):
            with self.subTest(directive=directive), self.assertRaises(ValueError):
                safe_source(directive + '\nint f(void){return 0;}')

    def test_controlled_project_headers_must_be_explicit(self):
        src = '#include "types/shared.h"\nint f(){return 1;}'
        self.assertTrue(safe_source(src, controlled_headers={"types/shared.h"}))
        with self.assertRaises(ValueError):
            safe_source(src, controlled_headers={"shared.h"})
        self.assertTrue(safe_source('#include <asm/unistd.h>\nint f(){return 0;}'))

    def test_target_preprocessor_rechecks_macros_imported_from_headers(self):
        from executor import Runner
        with TemporaryDirectory() as temp:
            root = Path(temp)
            include = root / "trusted"
            include.mkdir()
            (include / "api.h").write_text('#define ENTRY __attribute__((section(".text.extra")))\n')
            source = '#include <api.h>\nint f(){return 1;}\nint placed() ENTRY {return 2;}\n'
            (root / "candidate.c").write_text(source)
            self.assertTrue(safe_source(source))
            runner = Runner.__new__(Runner)
            log = runner.build_files(root, "", "-O2", flags=["-I" + str(include)])
            self.assertNotEqual(log[-1]["code"], 0)
            self.assertEqual(log[-1]["command"], "source_safety")
            self.assertFalse((root / "candidate.o").exists())

    def test_parse_errors_and_missing_definitions(self):
        with self.assertRaises(ValueError):
            safe_source("int f(int n){ return ;")
        with self.assertRaises(ValueError):
            safe_source("int f(int n);")
        self.assertEqual(safe_source("int f(int n);", declarations=True), "int f(int n);\n")
