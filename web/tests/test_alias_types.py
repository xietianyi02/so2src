import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import alias_types
from layout_align import evidence
import toolchains

HEADER = """struct Api { struct Request; };
namespace N { struct Data { struct Reply; }; }
"""
DRAFT = """
struct Reader;
struct Builder;
struct Widget {
    __attribute__((visibility("hidden"))) virtual void run(Reader *, Builder *);
};
__attribute__((visibility("hidden"))) void Widget::run(Reader *, Builder *) {}
extern "C" __attribute__((visibility("default"),alias("_ZN6Widget3runEP6ReaderP7Builder")))
void _ZN6Widget3runEPN3Api7RequestEPN1N4Data5ReplyE(Widget *, Reader *, Builder *);
"""
ORIGINAL = """
struct Widget {
    virtual void run(Api::Request *, N::Data::Reply *);
};
void Widget::run(Api::Request *, N::Data::Reply *) {}
"""


class AliasTypes(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = [dict(language="c++")]

    def compile(self, name, body):
        path = self.root / (name + ".so")
        subprocess.run(
            [
                toolchains.host_clang(),
                "--target=x86_64-linux-gnu",
                "-std=c++14",
                "-O2",
                "-fPIC",
                "-x",
                "c++",
                "-c",
                "-",
                "-o",
                "unit.o",
            ],
            input=HEADER + body,
            text=True,
            check=True,
            cwd=self.root,
        )
        subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "unit.o", "-o", path], cwd=self.root, check=True)
        return path

    @staticmethod
    def slot(path):
        with path.open("rb") as fp:
            elf = ELFFile(fp)
            symbols = elf.get_section_by_name(".dynsym")
            address = symbols.get_symbol_by_name("_ZTV6Widget")[0]["st_value"] + 16
            relocations = elf.get_section_by_name(".rela.dyn")
            slot = next(r for r in relocations.iter_relocations() if r["r_offset"] == address)
            return slot["r_info_type"], symbols.get_symbol(slot["r_info_sym"]).name

    def test_preserve_real_vtable_export_by_recovering_nested_parameter_types(self):
        target = self.compile("original", ORIGINAL)
        draft = self.compile("draft", DRAFT)
        self.assertEqual(self.slot(draft)[0], 8)
        self.assertEqual(self.slot(target)[0], 1)
        (edited,) = alias_types.trial([DRAFT], self.project, evidence(target), evidence(draft))
        self.assertIn("using Builder = N::Data::Reply;", edited)
        self.assertNotIn("alias(", edited)
        result = self.compile("result", edited)
        self.assertEqual(self.slot(result), self.slot(target))
        self.assertFalse(evidence(result)["aliases"])

    def test_skip_defined_classes_and_real_alias_pairs(self):
        draft = evidence(self.compile("draft", DRAFT))
        target = evidence(self.compile("original", ORIGINAL))
        self.assertIsNone(alias_types.trial([DRAFT], self.project, draft, draft))
        defined = DRAFT.replace("struct Reader;", "struct Reader { int index; };")
        self.assertIsNone(alias_types.trial([defined], self.project, target, draft))


if __name__ == "__main__":
    unittest.main()
