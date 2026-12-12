import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from iced_x86 import Code, Instruction, MemoryOperand, Register

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import initializer_alignment
import toolchains
from independent_verify import verify

DRAFT = """extern "C" void notify(unsigned);
extern "C" bool eligible();
extern "C" __attribute__((noreturn)) void abort();
static const bool flag = [] {
    if (eligible()) {
        notify(5);
        abort();
    }
    return true;
}();
__attribute__((used)) static const unsigned tag = 17u;
__attribute__((used)) static const unsigned long other = -7ul;
void other_site() { notify(5); abort(); }
"""

ORIGINAL = """extern "C" void notify(unsigned);
extern "C" bool eligible();
extern "C" __attribute__((noreturn)) void abort();
static const auto result = [] {
    if (eligible()) {
        notify(5);
        __builtin_unreachable();
    }
    struct Marker {}; return Marker{};
}();
__attribute__((used)) static const unsigned tag = [] { return 17u; }();
__attribute__((used)) static const unsigned long other = [] { return -7ul; }();
void other_site() { notify(5); abort(); }
"""


class InitializerAlignment(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.unit = dict(language="c++", source="unit.cpp")
        (self.root / "generated.h").write_text("#pragma once\n")

    def compile(self, name, source):
        path = self.root / (name + ".so")
        (self.root / "unit.cpp").write_text('#include "generated.h"\n' + source)
        subprocess.run(
            [
                toolchains.host_clang(),
                "--target=x86_64-linux-gnu",
                "-O2",
                "-fPIC",
                "-std=c++14",
                "-fno-plt",
                "-c",
                "unit.cpp",
                "-o",
                "unit.o",
            ],
            cwd=self.root,
            check=True,
        )
        subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "unit.o", "-o", path], cwd=self.root, check=True)
        return path

    def test_discard_only_unobserved_zero_after_side_effects(self):
        head = 'extern "C" void observe(int);\n'
        source = head + "static const int marker = (observe(7), observe(9), 0);"
        original = self.compile("original", head + "static const auto start = "
                                "(observe(7), observe(9), [] { struct Token {}; return Token{}; }());")
        draft = self.compile("draft", source)
        (edited,) = initializer_alignment.trial(self.root, [source], [self.unit], (original, draft), {})
        self.assertIn("observe(7), observe(9),", edited)
        self.assertTrue(verify(original, self.compile("rebuilt", edited), self.root / "ledger")["exact"])
        source += "const int *get() { return &marker; }"
        draft = self.compile("used", source)
        self.assertIsNone(initializer_alignment.trial(self.root, [source], [self.unit], (original, draft), {}))

    def test_marker_with_index_assignments_requires_exact_clang_ranges(self):
        source = """static volatile unsigned int slots[113];
static const int marker = (slots[3] = 1, slots[17] = static_cast<unsigned int>(-1), slots[112] = 0, 0);
"""
        target = source.replace("int marker", "auto marker").replace(
            ", 0);", ", [] { struct Empty {}; return Empty{}; }());")
        original = self.compile("original", target.replace("auto marker", "auto initialized"))
        candidate = self.compile("draft", source)
        result, = initializer_alignment.trial(self.root, [source], [self.unit], (original, candidate), {})
        self.assertEqual(result, target)
        self.assertTrue(verify(original, self.compile("rebuilt", result), self.root / "ledger")["exact"])
        for other in (source.replace("0);", "1);"), source.replace("0);", "0), x = 2;"),
                      "#define ZERO 0\n" + source.replace("0);", "ZERO);")):
            candidate = self.compile("other", other)
            self.assertIsNone(initializer_alignment.trial(self.root, [other], [self.unit], (original, candidate), {}))

    def test_bss_store_and_unused_lambda_and_no_return_site(self):
        original = self.compile("original", ORIGINAL)
        candidate = self.compile("draft", DRAFT)
        self.assertFalse(verify(original, candidate, self.root / "before.jsonl")["exact"])
        (edited,) = initializer_alignment.trial(self.root, [DRAFT], [self.unit], (original, candidate), {})
        self.assertEqual(edited.count("__builtin_unreachable()"), 1)
        self.assertIn("void other_site() { notify(5); abort(); }", edited)
        self.assertNotIn("const bool flag", edited)
        self.assertIn("[] { return -7ul; }()", edited)
        rebuilt = self.compile("rebuilt", edited)
        self.assertTrue(verify(original, rebuilt, self.root / "after.jsonl")["exact"])
        self.assertIsNone(
            initializer_alignment.trial(self.root, [edited], [self.unit], (original, rebuilt), {})
        )

    def test_keep_referenced_bool_mismatched_calls_and_values(self):
        draft = DRAFT + "bool read_flag() { return flag; }\n"
        source = ORIGINAL.replace("notify", "alternative").replace("17u", "18u").replace("-7ul", "9ul")
        original = self.compile("original", source)
        candidate = self.compile("draft", draft)
        self.assertIsNone(
            initializer_alignment.trial(self.root, [draft], [self.unit], (original, candidate), {})
        )

    def test_bitfield_aggregate_must_be_trivial_and_match_the_store(self):
        draft = """
extern "C" int observe();
static const int extra = observe();
struct Sample { unsigned x:5, y:27; };
__attribute__((used)) static const Sample data = {3, 9};
"""
        target = draft.replace("{3, 9};", "[] { return Sample{3, 9}; }();")
        original = self.compile("original", target)
        candidate = self.compile("draft", draft)
        (result,) = initializer_alignment.trial(self.root, [draft], [self.unit], (original, candidate), {})
        self.assertEqual(result, target)
        rebuilt = self.compile("rebuilt", result)
        self.assertTrue(verify(original, rebuilt, self.root / "aggregate.jsonl")["exact"])
        for other in (
            draft.replace("3, 9", "3, 8"),
            draft.replace("y:27;", "y:27; constexpr Sample(unsigned a, unsigned b):x(a),y(b){}"),
        ):
            candidate = self.compile("other", other)
            self.assertIsNone(
                initializer_alignment.trial(self.root, [other], [self.unit], (original, candidate), {})
            )

    def test_only_inverse_masked_selection_with_the_same_immediate_pairs(self):
        def select(op, a, b):
            return initializer_alignment._selection(
                [
                    Instruction.create_reg_i32(Code.AND_RM32_IMM32, Register.EDX, a),
                    Instruction.create_reg_i32(Code.OR_RM64_IMM32, Register.RDX, a + 1),
                    Instruction.create_reg_i32(Code.AND_RM32_IMM32, Register.ECX, b),
                    Instruction.create_reg_i32(Code.OR_RM64_IMM32, Register.RCX, b + 1),
                    Instruction.create_reg_reg(Code.TEST_RM8_R8, Register.AL, Register.AL),
                    Instruction.create_reg_reg(op, Register.RCX, Register.RDX),
                    Instruction.create_mem_reg(Code.MOV_RM64_R64, MemoryOperand(Register.RIP), Register.RCX),
                ]
            )

        original = select(Code.CMOVE_R64_RM64, 63, 127)
        self.assertTrue(initializer_alignment._reversed(original, select(Code.CMOVNE_R64_RM64, 127, 63)))
        self.assertFalse(initializer_alignment._reversed(original, select(Code.CMOVE_R64_RM64, 127, 63)))
        self.assertFalse(initializer_alignment._reversed(original, select(Code.CMOVNE_R64_RM64, 127, 31)))

    def test_ternary_spelling_uses_clang_builtin_bool_evidence(self):
        code = """extern bool choose();
#define DEFINE_VALUE(k) [] { bool flag = choose(); return flag ? (k##ul) : (7ul); }()
static const auto value = DEFINE_VALUE(3);
"""
        for ty in ("bool", "int"):
            draft = code.replace("bool flag", ty + " flag").encode()
            (self.root / "unit.cpp").write_bytes(draft)
            variables = initializer_alignment._variables(self.root, self.unit, draft, {})
            var = next(v for v in variables.values() if v["name"] == "value")
            edit = initializer_alignment._conditional_edit(draft, var)
            if ty == "bool":
                self.assertEqual(edit[2], b"!flag ? (7ul) : (k##ul)")
            else:
                self.assertIsNone(edit)


if __name__ == "__main__":
    unittest.main()
