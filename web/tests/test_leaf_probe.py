import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import independent_verify
import leaf_probe
import rebuild
import toolchains
from elf_verify import inspect
from executor import Runner


class LeafProbing(unittest.TestCase):
    def test_cpp_is_detected_from_elf_without_a_catalog(self):
        with patch.dict(os.environ):
            os.environ.pop("SO2SRC_TOOLCHAINS", None)
            info = inspect(WEB / "evals/inputs/libmeter_client.so")
            self.assertIn(".dynsym", info["cxxEvidence"])
            profile = toolchains.select(info)
            self.assertEqual(profile["language"], "c++")
            self.assertFalse(profile["flagsKnown"])
            self.assertNotEqual(profile["route"], "input-sha256")

    def test_probe_keeps_types_prototypes_and_callees(self):
        source = b"""typedef int I;
I other(I x){return x+42;}
I twice(I x){return x+x;}
I selected(I x){return twice(x)+1;}
"""
        micro = leaf_probe.translation_unit({"candidate.c": source}, {"selected"}, "c")["candidate.c"]
        self.assertIn(b"I other(I x);", micro)
        self.assertNotIn(b"x+42", micro)
        self.assertIn(b"return x+x", micro)
        self.assertIn(b"return twice(x)+1", micro)

    @unittest.skipUnless(shutil.which("x86_64-linux-gnu-gcc"), "requires Linux x86-64 GCC")
    def test_inferred_flags_clean_replay_and_three_link_limit(self):
        cc = shutil.which("x86_64-linux-gnu-gcc")
        # The caller distinguishes GOT calls and frame setup, the loop distinguishes -Os.
        source = """extern int getpid(void);
int run(int n){ int s=getpid(); for(int i=1;i<n;++i) s=(s^i)*3; return s; }
int fold(const unsigned *p, int n) {
    unsigned acc=17; for(int i=0;i<n;++i) acc=acc*3+p[i]; return acc;
}
"""
        with TemporaryDirectory() as temp, patch.dict(os.environ):
            os.environ.pop("SO2SRC_TOOLCHAINS", None)
            root = Path(temp)
            original = root / "original.so"
            subprocess.run([cc, "-Os", "-fPIC", "-fno-plt", "-fno-omit-frame-pointer",
                            "-shared", "-Wl,-soname,libloops.so", "-x", "c", "-", "-o", original],
                           input=source, text=True, check=True)
            info = inspect(original)
            self.assertGreater(info["compilerHints"]["gotCalls"], 0)
            self.assertGreater(info["compilerHints"]["framePointers"], 0)
            profile = toolchains.select(info)
            self.assertFalse(profile["flagsKnown"])
            runner = Runner.__new__(Runner)
            out = root / "attempt"
            out.mkdir()
            (out / "candidate.c").write_text(source)
            stages = []
            actual_build = runner.build_files

            def build(*args, stage, **kwargs):
                stages.append(stage)
                logs = actual_build(*args, stage=stage, **kwargs)
                if stage == "object":
                    self.assertFalse((args[0] / "candidate.so").exists())
                return logs

            with patch.object(runner, "build_files", side_effect=build):
                logs, trials = runner.compile_attempt(dict(profile=profile), out, info, "-O2", [])
            self.assertEqual(logs[-1]["code"], 0, logs)
            self.assertGreater(stages.count("object"), 3)
            self.assertLessEqual(stages.count("link") + stages.count("full"), 3)
            self.assertEqual(stages[:len(trials)], ["object"] * len(trials))
            self.assertTrue(all(len(t["functions"]) == 2 for t in trials))
            flags = json.loads((out / "toolchain.json").read_text())["selectedFlags"]
            self.assertTrue({"-Os", "-fno-plt", "-fno-omit-frame-pointer"} <= set(flags), flags)
            env = runner.package_inputs({}, out)
            replay = rebuild.rebuild(out, root / "clean", env)
            self.assertFalse(replay["network"])
            audit = independent_verify.verify(original, root / "clean/candidate.so", root / "ledger")
            self.assertTrue(audit["exact"], audit)

    @unittest.skipUnless(shutil.which("x86_64-linux-gnu-gcc"), "requires Linux x86-64 GCC")
    def test_stack_vector_and_cet_hints_come_from_real_instructions(self):
        with TemporaryDirectory() as temp:
            elf = Path(temp) / "libfeatures.so"
            src = """typedef int vec __attribute__((vector_size(32)));
vec add(vec x, vec y){return x+y;}
extern void use(char*);
void buffer(void){char local[32]; use(local);}
"""
            subprocess.run(["x86_64-linux-gnu-gcc", "-O2", "-fPIC", "-mavx2",
                            "-fcf-protection=full", "-fstack-protector-strong", "-shared",
                            "-x", "c", "-", "-o", elf], input=src, text=True, check=True)
            info = inspect(elf)
            hints = info["compilerHints"]
            self.assertEqual(hints["endbrEntries"], 2)
            self.assertGreater(hints["stackCanaries"], 0)
            self.assertGreater(hints["v3Functions"], 0)
            best = next(toolchains.variants(toolchains.select(info)))
            self.assertTrue({"-march=x86-64-v3", "-fcf-protection=full", "-fstack-protector-strong"} <= set(best))
