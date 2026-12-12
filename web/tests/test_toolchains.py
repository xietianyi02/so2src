from concurrent.futures import ThreadPoolExecutor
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
from executor import Runner, ZIG, safe_source
from elf_verify import compare, compare_units, inspect
import independent_verify
import toolchains
from workbench import Workspace


class ToolchainRegression(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_explicit_build_record_requires_matching_compiler(self):
        info = inspect(WEB / "evals/inputs/libquartz_word.so")
        # A known record pins both tools, even when tracing a newer compiler is convenient.
        catalog = self.root / "build-record.json"
        catalog.write_text(json.dumps({"inputs": {info["sha256"]: {
            "profile": "host-clang-lld", "compiler": "original compiler", "linker": "original linker"}}}))
        with patch.dict(os.environ, SO2SRC_TOOLCHAINS=str(catalog)), patch.object(
            toolchains,
            "host_versions",
            return_value={"compiler": "other", "linker": "other"},
        ):
            with self.assertRaisesRegex(ValueError, "构建记录"):
                toolchains.select(info)

    def test_fixed_flags_are_not_swept(self):
        self.assertEqual(list(toolchains.variants({"flagsKnown": True})), [])
        flags = list(toolchains.variants({}))
        self.assertEqual(flags[0], ["-O2"])
        self.assertIn(["-O3", "-fno-omit-frame-pointer", "-fcf-protection=full"], flags)

    def test_independent_decoder_recognizes_control_flow_protection(self):
        result = list(independent_verify.rows(bytes.fromhex("f3 0f 1e fa c3"), 0x1000))
        self.assertEqual([row[0] for row in result], [0x1000, 0x1004])
        self.assertEqual(result[0][2], "endbr64")
        self.assertTrue(all(row[3] for row in result))

    def test_stripped_leaf_is_discovered_from_unwind_evidence(self):
        info = inspect(WEB / "evals/inputs/libsealed_leaf.so")
        self.assertEqual(len(info["units"]), 1)
        self.assertEqual(info["units"][0]["origin"], ".eh_frame")
        self.assertTrue(info["units"][0]["hidden"])

    def test_code_and_explicit_data_share_executable_mapping(self):
        source = self.root / "mixed.s"
        source.write_text(
            ".text\n.globl entry\n.type entry,@function\nentry: ret\n"
            ".type datum,@object\ndatum: .byte 0x0f\n.size datum,.-datum\n.size entry,.-entry\n"
        )
        obj, elf = self.root / "mixed.o", self.root / "mixed.so"
        subprocess.run(
            [
                toolchains.host_clang(),
                "--target=x86_64-unknown-linux-gnu",
                "-c",
                source,
                "-o",
                obj,
            ],
            check=True,
        )
        subprocess.run([ZIG, "ld.lld", "-shared", obj, "-o", elf], check=True)
        ledger = self.root / "audit.jsonl"
        for verdict in (
            compare(elf, elf, ledger),
            independent_verify.verify(elf, elf, ledger),
        ):
            self.assertTrue(verdict["exact"])
            self.assertEqual(verdict["originalInstructions"], 1)
            self.assertEqual(verdict["matchedBytes"], 2)
        self.assertEqual(
            [json.loads(line)["kind"] for line in ledger.read_text().splitlines()],
            ["instruction", "data"],
        )
        entry, = compare_units(elf, elf, inspect(elf)["units"])
        self.assertTrue(entry["encodingEqual"])
        self.assertEqual(entry["classification"], "contains-data")
        self.assertNotIn("matchedAtOffset", entry)

    def test_source_supports_standard_headers_intrinsics_and_abi_attributes(self):
        source = """#include <string.h>
__attribute__((visibility("hidden"))) unsigned flip(unsigned x) { return __builtin_bswap32(x); }
"""
        self.assertEqual(safe_source(source), source)
        with self.assertRaises(ValueError):
            safe_source('#include "/tmp/source.c"\nint f(void) { return 0; }')

    def test_parallel_claim_and_checkpoint_recovery(self):
        directory = self.root / "library"
        directory.mkdir()
        shutil.copyfile(WEB / "evals/inputs/libquartz_word.so", directory / "one.so")
        shutil.copyfile(WEB / "evals/inputs/libsealed_leaf.so", directory / "two.so")
        ws = Workspace(directory, self.root / "workspace")
        ws.create_batch(
            dict(name="并发", libs=[e["id"] for e in ws.library.entries], start=True)
        )
        runner = Runner(ws)
        self.addCleanup(runner.lock.close)
        with ThreadPoolExecutor(2) as pool:
            claims = list(pool.map(lambda _: ws.store.next_job(), range(2)))
        self.assertEqual(len({job["id"] for job in claims}), 2)
        self.assertIsNone(ws.store.next_job())
        runner.lock.close()
        replacement = Runner(ws)
        self.addCleanup(replacement.lock.close)
        self.assertIn(ws.store.next_job()["id"], {job["id"] for job in claims})

    @unittest.skipUnless(shutil.which("x86_64-linux-gnu-gcc"), "需要 x86-64 Linux GCC")
    def test_native_driver_replays_libc_link_in_empty_directory(self):
        import rebuild
        if sys.platform == "linux" and not shutil.which("bwrap"):
            self.skipTest("本机复建需要 bubblewrap")
        cc = shutil.which("x86_64-linux-gnu-gcc")
        profile = dict(kind="native", cc=cc, ld=cc, compiler=toolchains.version([cc, "--version"]),
                       linkDriver=True, allowUndefined=True)
        src = self.root / "src"
        src.mkdir()
        (src / "candidate.c").write_text("#include <string.h>\nunsigned length(const char *p){return strlen(p);}")
        runner = Runner.__new__(Runner)
        logs = runner.build_files(src, "libtest.so", "-O2", profile=profile, needed=["libc.so.6"])
        self.assertEqual(logs[-1]["code"], 0, logs)
        env = runner.package_inputs({}, src)
        replay = rebuild.rebuild(src, self.root / "clean", env)
        self.assertEqual(replay["sha256"], independent_verify.sha256(src / "candidate.so"))

    @unittest.skipUnless(shutil.which("x86_64-linux-gnu-gcc"), "需要 x86-64 Linux GCC")
    def test_sysroot_profile_routes_by_producer_and_locks_target_headers(self):
        import rebuild
        cc = shutil.which("x86_64-linux-gnu-gcc")
        system = subprocess.check_output([cc, "-print-sysroot"], text=True).strip() or "/"
        catalog = self.root / "profiles.json"
        catalog.write_text(json.dumps({"profiles": {"target": {
            "kind": "sysroot", "cc": cc, "sysroot": system, "match": ["sysroot test GCC"]
        }}}))
        with patch.dict(os.environ, SO2SRC_TOOLCHAINS=str(catalog), SO2SRC_SYSROOT=system):
            profile = toolchains.select(dict(sha256="", comments=["sysroot test GCC"], producers=[]))
        self.assertEqual(profile["route"], "elf-fingerprint")
        folder = self.root / "src"
        folder.mkdir()
        (folder / "candidate.c").write_text("#include <string.h>\nunsigned length(const char *p){return strlen(p);}")
        runner = Runner.__new__(Runner)
        logs = runner.build_files(folder, "length.so", "-O2", profile=profile, needed=["libc.so.6"])
        self.assertEqual(logs[-1]["code"], 0, logs)
        env = runner.package_inputs({}, folder)
        manifest = json.loads((folder / "build-manifest.json").read_text())
        self.assertTrue(any(n.endswith("/string.h") for n in manifest["dependencies"]["sysroot"]))
        receipt = rebuild.rebuild(folder, self.root / "clean", env)
        self.assertEqual(receipt["sha256"], independent_verify.sha256(folder / "candidate.so"))
        self.assertFalse(receipt["network"])

    @unittest.skipUnless(shutil.which("x86_64-linux-gnu-gcc"), "需要 x86-64 Linux GCC")
    def test_gcc_elf_routed_built_and_replayed_from_source(self):
        from executor import KUNA

        if not KUNA.is_file():
            self.skipTest("离线端到端评测需要 Kuna")
        cc = shutil.which("x86_64-linux-gnu-gcc")
        ld = subprocess.check_output([cc, "-print-prog-name=ld"], text=True).strip()
        elf = self.root / "libzigzag.so"
        predefined = subprocess.check_output(
            [cc, "-O2", "-fPIC", "-dM", "-E", "-x", "c", "-"], input="", text=True
        )
        # Distributions differ in whether they enable CET by default.
        protection = (
            "-fcf-protection=none"
            if "__CET__" in predefined
            else "-fcf-protection=full"
        )

        subprocess.run(
            [
                cc,
                "-fPIC",
                "-O1",
                protection,
                "-x",
                "c",
                "-c",
                "-",
                "-o",
                self.root / "input.o",
            ],
            input="unsigned zigzag(unsigned x) {return x + 7u;}\n",
            text=True,
            check=True,
        )
        subprocess.run(
            [ld, "-shared", "-soname", elf.name, self.root / "input.o", "-o", elf],
            check=True,
        )
        env = dict(os.environ, SO2SRC_SOURCE_MODE="evidence")
        env.pop("SO2SRC_TOOLCHAINS", None)
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                WEB / "harness.py",
                "--input",
                elf,
                "--output",
                self.root / "results",
            ],
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        row = json.loads((self.root / "results/summary.json").read_text())["cases"][0]
        self.assertTrue(row["independentExact"])
        report = json.loads(
            (self.root / "results" / row["directory"] / "report.json").read_text()
        )
        attempts = [e["payload"] for e in report["events"] if e["stage"] == "compile"]
        self.assertEqual(attempts[-1]["toolchain"]["kind"], "native")
        self.assertTrue(attempts[-1]["trials"])

    @unittest.skipUnless(
        os.environ.get("SO2SRC_TEST_OCI_IMAGE"), "需要预装 GCC 交叉编译器的 OCI 镜像"
    )
    def test_pinned_oci_toolchain_on_new_elf(self):
        image = os.environ["SO2SRC_TEST_OCI_IMAGE"]
        elf = self.root / "libpinned.so"
        # The original is built independently of Runner using the distribution's CRT and linker.
        cmd = [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "-i",
            image,
            "sh",
            "-ec",
            "x86_64-linux-gnu-gcc -x c - -O2 -fPIC -shared -Wl,-soname,libpinned.so -o /tmp/input.so && cat /tmp/input.so",
        ]
        with elf.open("wb") as dest:
            subprocess.run(
                cmd,
                input=b"unsigned next_item(unsigned x){return x + 19u;}\n",
                stdout=dest,
                check=True,
            )
        key = independent_verify.sha256(elf)
        cfg = self.root / "toolchains.json"
        cfg.write_text(
            json.dumps(
                dict(
                    profiles={
                        "release": dict(
                            kind="oci", image=image, cc="x86_64-linux-gnu-gcc"
                        )
                    },
                    inputs={key: dict(profile="release", cflags=["-O2", "-fPIC"])},
                )
            )
        )
        env = dict(
            os.environ, SO2SRC_SOURCE_MODE="evidence", SO2SRC_TOOLCHAINS=str(cfg)
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                WEB / "harness.py",
                "--input",
                elf,
                "--output",
                self.root / "results",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        row = json.loads((self.root / "results/summary.json").read_text())["cases"][0]
        self.assertTrue(row["independentExact"])
        self.assertEqual(row["rebuild"]["sandbox"], "OCI")
        profile = json.loads(
            (
                self.root / "results" / row["directory"] / "src/build-manifest.json"
            ).read_text()
        )["profile"]
        self.assertEqual(profile["route"], "input-sha256")
        self.assertEqual(profile["selectedFlags"], ["-O2", "-fPIC"])

    def test_agent_reads_relocation_from_atlas(self):
        # This path exercises the same read-only lookup passed to the real CLI adapter.
        elf = WEB / "evals/inputs/libmeter_client.so"
        shutil.copyfile(elf, self.root / "original.so")
        unit = inspect(elf)["units"][0] | {"code": "", "address": "0x1320"}

        def model(request, lookup, *, log_path):
            self.assertEqual(log_path, self.root / "model-calls.jsonl")
            key = next(
                key
                for key, item in request["tables"].items()
                if item["name"] == ".rela.plt"
            )
            row = lookup(key, 0, 1)["rows"][0]
            self.assertIn("quartz_slot", str(row))
            with self.assertRaises(ValueError):
                lookup("/etc/passwd", 0, 1)
            return "int f(void) { return 1; }", {
                "model": "fixture",
                "evidenceQueries": [key],
            }

        with patch("model_agent.generate", side_effect=model):
            runner = Runner.__new__(Runner)
            _, call = runner.generate_source(self.root, [unit], "", "", {})
        self.assertEqual(len(call["evidenceQueries"]), 1)
