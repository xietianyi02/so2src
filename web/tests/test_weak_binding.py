"""Exercise a weak function which needs both an address test and a PLT call."""

from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import layout_align
import toolchains
import weak_binding


BODY = """extern "C" {
extern "C" __attribute__((weak)) void optional();
int entry(int x) {
    if (optional) optional();
    return x;
}
}"""
PLAN = [dict(language="c++", object="unit_00.o")]
OLD = dict(bindings={"optional": {"got", "plt"}}, weakImports={"optional"})
NEW = dict(bindings={"optional": {"got"}}, weakImports={"optional"})
FILE = "bindings_unit_00.cpp"


def proposal(body=BODY, old=OLD, new=NEW, **layout):
    return weak_binding.trial([body], PLAN, old, new, dict(flags=["-fno-plt"], layout=layout))


class OptionalImport(unittest.TestCase):
    def test_weak_test_stays_with_call_in_plt_helper(self):
        prior = {FILE: "struct Prior {};\n"}
        (body,), config = proposal(helpers=prior, helperMode={FILE: "-fplt"})
        helper = config["layout"]["helpers"][FILE]
        self.assertTrue(helper.startswith(prior[FILE]))
        self.assertEqual(prior[FILE], "struct Prior {};\n")
        self.assertNotIn("if (optional)", body)
        self.assertIn("if (optional) optional();", helper)
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root / FILE).write_text(helper)
            (root / "entry.cpp").write_text(body)
            cc = [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-O2", "-fPIC"]
            subprocess.run([*cc, "-fplt", "-emit-llvm", "-c", FILE, "-o", "helper.bc"], cwd=root, check=True)
            subprocess.run(
                [
                    *cc,
                    "-fno-plt",
                    "-Xclang",
                    "-mlink-builtin-bitcode",
                    "-Xclang",
                    "helper.bc",
                    "-c",
                    "entry.cpp",
                    "-o",
                    "entry.o",
                ],
                cwd=root,
                check=True,
            )
            subprocess.run(
                [toolchains.ZIG, "ld.lld", "-shared", "entry.o", "-o", "entry.so"], cwd=root, check=True
            )
            actual = layout_align.evidence(root / "entry.so")
            self.assertEqual(actual["bindings"], OLD["bindings"])
            self.assertEqual(actual["weakImports"], OLD["weakImports"])

    def test_guarded_block_preserves_sequence_and_else(self):
        src = BODY.replace("if (optional) optional();", "if (optional) { optional(); ++x; optional(); } else --x;")
        (body,), settings = proposal(src)
        self.assertIn("if (so2src_optional_optional_present())", body)
        self.assertIn("_invoke(); ++x; so2src_optional_optional_invoke(); } else --x;", body)
        self.assertIn("return optional != nullptr;", settings["layout"]["helpers"][FILE])
        self.assertIsNone(proposal(src.replace("++x;", "x += optional != nullptr;")))

    def test_qualified_calls_and_attribute_spelling(self):
        src = (BODY.replace("__attribute__((weak))", "[[gnu::weak]]")
               .replace("if (optional) optional();", "int scratch; if (::optional) ::optional ();"))
        (body,), config = proposal(src)
        self.assertIn("int scratch; so2src_optional_optional();", body)
        self.assertEqual(config["layout"]["helperMode"][FILE], "-fplt")
        subprocess.run([toolchains.host_clang(), "--target=x86_64-linux-gnu", "-x", "c++", "-fsyntax-only", "-"],
                       input=body.encode(), check=True)

    def test_requires_weak_import_and_plain_guarded_calls(self):
        self.assertIsNone(proposal(old=dict(OLD, weakImports=set())))
        self.assertIsNone(proposal(new=OLD))
        self.assertIsNone(proposal(old=NEW))
        self.assertIsNone(proposal(helpers={FILE: "existing"}, helperMode={FILE: "-fno-plt"}))
        for body in (
            BODY.replace("__attribute__((weak))", ""),
            BODY.replace('extern "C"', ""),
            BODY.replace("if (optional)", ""),
            BODY.replace("if (optional)", "if (optional && x)"),
            BODY.replace("optional();\n    return", "optional(); else ++x;\n    return"),
            BODY.replace("return x;", "return optional ? x : 1;"),
        ):
            with self.subTest(body=body):
                self.assertIsNone(proposal(body))
