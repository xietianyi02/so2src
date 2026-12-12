from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import blink_toolchain
from elf_verify import dynamic_contract
from independent_verify import verify
import layout_align
import link_gc
import toolchains


class LinkGarbageCollection(unittest.TestCase):
    def test_keep_observed_inline_destructor_and_collect_extra_sibling(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            cc = [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2"]
            subprocess.run(
                [*cc, "-ffunction-sections", "-fdata-sections", "-x", "c++", "-c", "-", "-o", "unit_00.o"],
                input="""struct Base { __attribute__((used,visibility("hidden"))) virtual ~Base() {} };
                         extern "C" int valid(void) { return 41; }""",
                cwd=root,
                text=True,
                check=True,
            )

            def link(name, *flags):
                subprocess.run(
                    [toolchains.ZIG, "ld.lld", "-shared", "unit_00.o", *flags, "-o", name],
                    cwd=root,
                    check=True,
                )
                return root / name

            original = link("original.so", "--gc-sections", "-u", "_ZN4BaseD2Ev")
            candidate = link("candidate.so")
            old, new = map(layout_align.evidence, (original, candidate))
            profile = dict(kind="host")
            config = dict(flags=["-O2", "-ffunction-sections"], ldflags=[link_gc.ORDER_FILE])
            self.assertFalse(verify(original, candidate, root / "before")["exact"])
            trial = link_gc.trial(original, candidate, profile, config, old, new)
            self.assertEqual(trial["ldflags"].count(link_gc.ORDER_FILE), 1)
            self.assertEqual(trial["flags"].count("-ffunction-sections"), 1)
            self.assertEqual(trial["ldflags"][-2:], ["-u", "_ZN4BaseD2Ev"])
            layout_align.materialize(root, trial["layout"])
            actual = link("actual.so", *trial["ldflags"])
            self.assertTrue(verify(original, actual, root / "after")["exact"])
            self.assertEqual(layout_align.evidence(actual)["order"], old["order"])
            for options in (config, trial):
                sections = link_gc.sections_trial(original, candidate, dict(kind="blink"), options, old, new)
                self.assertFalse(sections["layout"]["textBeforeInit"])
                script = sections["layout"]["linkScript"]
                self.assertIn("SIZEOF_HEADERS", script)
                self.assertIn("CONSTANT(MAXPAGESIZE)", script)
                self.assertNotIn("0x", script)
                (root / "section-order.ld").write_text(script)
                rebuilt = link("script.so", *sections["ldflags"])
                self.assertEqual(dynamic_contract(original), dynamic_contract(rebuilt))
                self.assertTrue(verify(original, rebuilt, root / "script")["exact"])
            with original.open("rb") as stream:
                elf = ELFFile(stream)
                sections = list(elf.iter_sections())
                text = next(s for s in sections if s.name == ".text")
                with patch.object(elf, "iter_sections", return_value=sections):
                    text.name = ".text; }"
                    self.assertIsNone(link_gc.section_script(elf))
                    text.name = ".text"
                    text.header["sh_size"] = original.stat().st_size
                    self.assertIsNone(link_gc.section_script(elf))
            self.assertIsNone(link_gc.trial(original, candidate, profile, trial, old, new))
            self.assertIsNone(link_gc.trial(original, original, profile, config, old, old))
            (root / "unit_00.o").unlink()
            self.assertIsNone(link_gc.trial(original, candidate, profile, config, old, new))

    def test_crt_order_follows_original_text_position_only_for_explicit_trial(self):
        self.assertEqual(blink_toolchain.start_objects({}), ("crti.o", "crtbeginS.o"))
        self.assertEqual(blink_toolchain.start_objects({"textBeforeInit": True}), ("crtbeginS.o", "crti.o"))

    def test_empty_destructor_moves_without_changing_inline_virtual_visibility(self):
        source = """namespace lib {
            struct Base {
                __attribute__((used)) __attribute__((visibility("hidden"))) virtual ~Base() {};
                virtual int id() = 0;
            };
        }
        extern "C" int probe(lib::Base *p) { return p->id(); }
        """
        with TemporaryDirectory() as directory:
            root = Path(directory)

            def compile_shared(name, body):
                out = root / (name + ".so")
                subprocess.run(
                    [
                        toolchains.host_clang(),
                        "--target=x86_64-linux-gnu",
                        "-fPIC",
                        "-O2",
                        "-x",
                        "c++",
                        "-c",
                        "-",
                        "-o",
                        root / "test.o",
                    ],
                    input=body,
                    text=True,
                    check=True,
                )
                subprocess.run([toolchains.ZIG, "ld.lld", "-shared", root / "test.o", "-o", out], check=True)
                return out

            before = compile_shared("early", source)
            evidence = layout_align.evidence(before)
            project = [dict(language="c++")]
            (edited,) = link_gc.defer_members([source], project, evidence, evidence)
            self.assertIn('inline __attribute__((visibility("hidden"))) virtual ~Base();', edited)
            self.assertGreater(edited.index("lib::Base::~Base"), edited.index("int probe"))
            after = compile_shared("late", edited)
            self.assertEqual(dynamic_contract(before), dynamic_contract(after))
            self.assertEqual(
                {name for _, name in evidence["order"][".text"]},
                {name for _, name in layout_align.evidence(after)["order"][".text"]},
            )
            nonempty = source.replace("~Base() {}", "~Base() { id(); }")
            for body in (edited, nonempty):
                self.assertIsNone(link_gc.defer_members([body], project, evidence, evidence))
