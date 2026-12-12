"""Offline import-binding tests with target-code and relocation checks."""

import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import layout_align
import toolchains
from permuter import imports
from source_safety import safe_source


class Bindings(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.tu = {"language": "c++", "source": "src/entry.cpp", "object": "unit_00.o", "header": "include/entry.h"}
        self.goal = {"read_key": {"got"}, "notify": {"plt"}}
        self.current = {key: {"plt"} for key in self.goal}
        self.cc = [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-O2", "-fPIC"]
        (self.root / "entry.h").write_text("#pragma once\n")

    def compile(self, body, helper):
        for name, text in (("helper.cpp", helper), ("entry.cpp", body)):
            safe_source(text, language="c++", controlled_headers={"entry.h"})
            (self.root / name).write_text(text)
        for command in (
            [*self.cc, "-fno-plt", "-emit-llvm", "-c", "helper.cpp", "-o", "forward.bc"],
            [*self.cc, "-fplt", "-Xclang", "-mlink-builtin-bitcode", "-Xclang", "forward.bc",
             "-c", "entry.cpp", "-o", "entry.o"],
            [toolchains.ZIG, "ld.lld", "-shared", "entry.o", "-o", "candidate.so"],
        ):
            result = subprocess.run(command, check=False, cwd=self.root, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr + "\n" + helper + "\n" + body)
        return layout_align.evidence(self.root / "candidate.so")["bindings"]

    def test_linkage_alias_rename_local_and_callee_spelling(self):
        for spelling, namespace, alias, typ, var, local in (
            ("read_key", "", "", "unsigned", "v", ""),
            ("::read_key", "", "", "unsigned", "v", ""),
            ("(read_key)", "", "", "unsigned", "v", ""),
            ("(::read_key)", "", "typedef unsigned Key; using Index = Key;", "Index", "v", ""),
            ("read_key", "", "using Key = unsigned; typedef Key Index;", "Index", "renamed", ""),
            ("read_key", "", "", "unsigned", "v", "int unused = 1;"),
            ("api::read_key", "api", "using Key=unsigned; using Index=Key;", "Index", "arg", "int fresh;"),
        ):
            with self.subTest(callee=spelling, alias=alias, local=local):
                decl = f'extern "C" {typ} read_key({typ} input);'
                if namespace:
                    decl = f"namespace {namespace} {{ {decl} }}"
                body = f"""// 键
{alias}
{decl}
extern "C" unsigned notify(unsigned);
unsigned run({typ} {var}) {{ {local} return {spelling}({var}) + notify({var}); }}
"""
                index = imports.resolve(body, self.tu, self.goal)
                self.assertEqual(index["read_key"].signature, ("read_key", "unsigned int", ("unsigned int",)))
                flags, edited = layout_align.bindings_for_sources([body], [self.tu], self.goal, self.current)
                self.assertEqual(flags, {"unit_00.o": ["-fplt"]})
                self.assertEqual(edited[0].count("__attribute__((noplt))"), 1)
                self.assertIn("__attribute__((noplt)) read_key", edited[0])
                flags, _ = layout_align.bindings_for_sources([body], [self.tu],
                    {k: {"got"} for k in self.goal}, self.current)
                self.assertEqual(flags, {"unit_00.o": ["-fno-plt"]})
                code, helpers, modes = layout_align.inline_imports([body], [self.tu], self.goal, self.current)
                self.assertEqual(modes, {"unit_00.o": ["-fplt"]})
                self.assertEqual(self.compile(code[0], helpers["unit_00.o"]), self.goal)

    def test_invalid_or_ambiguous_calls_are_never_rewritten(self):
        prefix = 'extern "C" int read_key(int);\n'
        for code in (
            prefix + 'int use(int (*read_key)(int), int x){return read_key(x);}',
            prefix + 'int use(int x){auto read_key = [](int y){return y;};return read_key(x);}',
            prefix + '#define CALL(x) read_key(x)\nint use(int x){return CALL(x);}',
            prefix + '#define F read_key\nint use(int x){return F(x);}',
            prefix + '#define ARG 7\nint use(int x){return read_key(ARG);}',
            prefix + 'int use(int x){return read_key(x++);}',
            prefix + 'int use(int x){return read_key(x=42);}',
            prefix + 'extern int effect(); int use(){return read_key(effect());}',
            prefix + 'int use(volatile int &x){return read_key(x);}',
            prefix + 'extern "C" int read_key(int); int use(int x){return read_key(x);}',
            'extern "C" int read_key(int,...); int use(int x){return read_key(x, 3);}',
            'int read_key(long); int read_key(unsigned); int use(int x){return read_key(x);}',
            'static int read_key(int x){return x;} int use(int x){return read_key(x);}',
            'extern "C" int read_key(int) noexcept; int use(int x){return read_key(x);}',
            'int use(int x){return read_key(x);}',
        ):
            with self.subTest(code=code):
                self.assertEqual(layout_align.bindings_for_sources([code], [self.tu], self.goal, self.current),
                                 ({}, [code]))
                self.assertEqual(layout_align.inline_imports([code], [self.tu], self.goal, self.current),
                                 ([code], {}, {}))

    def test_linkage_and_forward_declarations_from_template_references(self):
        code = """namespace protocol { extern "C" unsigned item(unsigned); }
extern "C" int unused();
using Read = decltype(&(::protocol::item));
template<Read p> struct Reader {};
using Owner = Reader<&protocol::item>;
int unrelated(){return 3;}
"""
        header = "\n".join(layout_align.helper_types(code, self.tu))
        self.assertIn("unsigned item", header)
        self.assertNotIn("unused", header)
        self.assertNotIn("unrelated", header)
        self.assertEqual(subprocess.run([*self.cc, "-fsyntax-only", "-x", "c++", "-"],
                                        input=header, text=True, check=False).returncode, 0)

    def test_cpp_qualified_overload_uses_selected_linkage_symbol(self):
        code = """namespace api { unsigned key(unsigned); unsigned key(long); }
extern "C" unsigned notify(unsigned);
unsigned run(unsigned x){ return (api::key)(x)+notify(x); }
"""
        goal = {"_ZN3api3keyEj": {"got"}, "notify": {"plt"}}
        current = {key: {"plt"} for key in goal}
        code, helpers, _ = layout_align.inline_imports([code], [self.tu], goal, current)
        self.assertEqual(self.compile(code[0], helpers["unit_00.o"]), goal)

    def test_reordered_source_keeps_header_context_and_opaque_pointer(self):
        (self.root / "src").mkdir()
        (self.root / "include").mkdir()
        (self.root / self.tu["header"]).write_text("struct Key; using Handle = Key*;\n")
        prefix = '#include "entry.h"\nextern "C" Handle read_key(Handle);\n'
        code = prefix + "Handle run(Handle x){return (::read_key)(x);}"
        (self.root / self.tu["source"]).write_text(code)
        changed = prefix + "int unrelated(){return 2;}\n" + code[len(prefix):]
        edited, helper, _ = layout_align.inline_imports(
            [changed], [self.tu], self.goal, self.current, folder=self.root, profile=toolchains.HOST)
        self.assertIn("so2src_import_read_key", edited[0])
        self.assertIn("so2src_import_read_key", helper[self.tu["object"]])
        self.assertEqual((self.root / self.tu["source"]).read_text(), code)

    def test_c_prototype_and_nontrivial_cpp_argument(self):
        tu = dict(self.tu, language="c")
        for name, prefix, local in (("x", "typedef unsigned Key;", ""),
                                    ("item", "typedef unsigned Id; typedef Id Key;", "int ignored;")):
            code = prefix + f"extern Key read_key(Key); Key use(Key {name}){{{local} return (read_key)({name});}}"
            self.assertEqual(imports.resolve(code, tu, self.goal)["read_key"].signature,
                             ("read_key", "unsigned int", ("unsigned int",)))
        cpp = """struct Item { Item(const Item&); ~Item(); };
extern "C" int read_key(Item); int use(Item a){return read_key(a);}"""
        self.assertEqual(layout_align.inline_imports([cpp], [self.tu], self.goal, self.current), ([cpp], {}, {}))
