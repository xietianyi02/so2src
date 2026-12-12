"""Offline delivery regressions. Each original is built independently from test C."""

import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import elf_verify
from executor import Runner
import rebuild
import source_view
import toolchains
from stage_runtime import read_json, write_json
from verifier import delivery
import verify_boundaries


class Delivery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.runner = Runner.__new__(Runner)
        self.runner.root = self.root
        self.runner.store = Mock()
        self.runner.store.detail.return_value = dict(events=[])
        self.state = dict(job="case", turn=1, language="c", status="partial", reason="test")
        self.work = self.runner.folder(self.state)
        self.original = self.work / "original.so"
        self.source = self.runner.attempt(self.state)
        self.export = self.work / "delivery"

    def build(self, folder, code, plan=()):
        folder.mkdir(parents=True)
        (folder / "candidate.c").write_text(code)
        logs = self.runner.build_files(
            folder, "", "-O2", project=plan, profile=dict(toolchains.HOST, allowUndefined=True)
        )
        self.assertEqual(logs[-1]["code"], 0, logs)

    def prepare(self, truth, draft, header=""):
        self.build(self.work / "truth", truth)
        shutil.copyfile(self.work / "truth/candidate.so", self.original)
        self.info = elf_verify.inspect(self.original)
        plan = self.info["translationUnits"]
        # Both fixtures were compiled as one TU, even when hidden symbols led to extra inferred groups.
        plan = [dict(plan[0], addresses=[u["address"] for u in self.info["units"]])]
        plan[0]["headerText"] += header
        self.build(self.source, draft, plan)
        self.src = plan[0]["source"]
        self.header = plan[0]["header"]
        self.report = elf_verify.compare_with_functions(
            self.original,
            self.source / "candidate.so",
            self.info["units"],
            object_path=self.source / "candidate.o",
        )
        self.env = self.runner.package_inputs(self.state, self.source)
        write_json(self.source / "verify.json", self.report)
        write_json(self.work / "index.json", self.info)

    def publish(self):
        status, payload = self.runner.publish(self.state)
        self.assertEqual(status["status"], "partial")
        self.assertIn("boundaries.json", payload["files"])
        return read_json(self.export / "boundaries.json")

    def test_mixed_export_no_dwarf_isolation_prefix_and_replay(self):
        prefix = "struct Record { int first; int unknown; };\n"
        left = "int read_field(struct Record *p){return p->first;}\n"
        self.prepare(
            prefix + left + "int tail(struct Record *p){return ((int*)p)[8];}",
            prefix + left + "int tail(struct Record *p){return 77777;}",
        )
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 1, ledger.get("error"))
        official = (self.export / self.src).read_text()
        self.assertIn("return p->first", official)
        self.assertIn("__builtin_trap()", official)
        self.assertNotIn("77777", official)
        self.assertNotIn("int unknown", official)
        self.assertIn("opaque_4[32]", official)
        self.assertIn("__builtin_offsetof(struct Record, first) == 0", official)
        self.assertIn("77777", (self.source / self.src).read_text())
        self.assertIn("77777", (self.export / "unrecovered" / self.src).read_text())
        self.assertEqual(ledger["memory"]["scanned"], 2)
        self.assertEqual(ledger["memory"]["views"][0]["spans"][-1]["unrecovered"], ["tail"])
        self.assertIn("[32, 36) UNRECOVERED", (self.export / "include/so2src_boundaries.h").read_text())
        self.assertEqual(read_json(self.export / "differences.json")["tail"]["object_exact"], False)
        with ZipFile(self.work / "project.zip") as z:
            self.assertNotIn("candidate.so", z.namelist())
            self.assertEqual(z.read(self.src).decode(), official)
            self.assertFalse(
                any(n.startswith("unrecovered/") for n in json.loads(z.read("build-manifest.json"))["inputs"])
            )
        (self.export / "unrecovered" / self.src).write_text("#error NEVER BUILD THIS")
        self.assertEqual(verify_boundaries.verify(self.original, self.export, self.env)["exactObjects"], 1)
        (self.export / self.src).write_text("int stolen;")
        with self.assertRaisesRegex(ValueError, "摘要"):
            verify_boundaries.verify(self.original, self.export, self.env)

    def test_changed_reference_rejected_even_with_refreshed_hashes(self):
        code = "extern int one(void), two(void); int f(void){return one();} int other(void){return 1;}"
        self.prepare(code, code.replace("return 1;", "return 2;"))
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 1, ledger.get("error"))
        path = self.export / self.src
        path.write_text(path.read_text().replace("return one();", "return two();"))
        manifest = self.export / "build-manifest.json"
        spec = read_json(manifest)
        spec["inputs"][self.src] = rebuild.digest(path)
        write_json(manifest, spec)
        ledger["manifestSha256"] = rebuild.digest(manifest)
        write_json(self.export / "boundaries.json", ledger)
        with self.assertRaisesRegex(ValueError, "重定位"):
            verify_boundaries.verify(self.original, self.export, self.env)

    def test_inlined_caller_demoted_after_isolation(self):
        attr = '__attribute__((visibility("hidden"))) '
        self.prepare(
            attr + "int base(int x){return x+1;} int next(int x){return x+9;}",
            attr + "int base(int x){return x+9;} int next(int x){return base(x);}",
        )
        self.assertTrue(next(u for u in self.report["units"] if u["name"] == "next")["object_exact"])
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 0)
        self.assertEqual(
            next(r for r in ledger["functions"] if r["key"] == "next")["blocker"], "OBJECT_REPLAY_MISMATCH"
        )
        self.assertNotIn("return", (self.export / self.src).read_text())

    def test_isolation_failure_never_releases_candidate_sources(self):
        code = "int f(void){return 12345;} int bad(void){return 3;}"
        self.prepare(code, code.replace("return 3;", "return 4;"), "static inline int maybe(void){return 59999;}")
        with patch.object(delivery, "replay", side_effect=ValueError("拒绝复建")):
            ledger = self.publish()
        self.assertEqual((ledger["exact"], ledger["error"]), (0, "拒绝复建"))
        self.assertFalse((self.export / "build-manifest.json").exists())
        self.assertTrue((self.export / self.src).read_text().startswith("#error"))
        self.assertIn("59999", (self.export / "unrecovered" / self.header).read_text())

    def test_header_and_unknown_implementations_are_removed(self):
        code = "int f(void){return 2;} int g(void){return 7;}"
        self.prepare(
            code,
            code.replace("return 7;", "return 8;") + " static int helper(void){return 693;}",
            "static inline int maybe(void){return 59999;}",
        )
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 1, ledger.get("error"))
        self.assertNotIn("59999", (self.export / self.header).read_text())
        self.assertNotIn("693", (self.export / self.src).read_text())
        self.assertIn("59999", (self.export / "unrecovered" / self.header).read_text())
        self.assertIn("693", (self.export / "unrecovered" / self.src).read_text())

    def test_unlisted_object_body_and_forged_claim_are_rejected(self):
        code = "int f(void){return 1;} int g(void){return 2;}"
        self.prepare(code, code.replace("return 2;", "return 9;"))
        with self.assertRaisesRegex(ValueError, "未隔离"):
            verify_boundaries.audit(self.original, self.source, self.info["units"], {"f"}, partial=True)
        ledger = self.publish()
        proof = next(u["proof"] for u in ledger["functions"] if u["key"] == "f")
        for row in ledger["functions"]:
            row.update(status="EXACT_OBJECT", proof=proof)
        ledger["exact"] = 2
        write_json(self.export / "boundaries.json", ledger)
        with self.assertRaisesRegex(ValueError, "复验失败"):
            verify_boundaries.verify(self.original, self.export, self.env)

    def test_complete_library_keeps_reproducible_sources(self):
        code = "int f(int x){return x*17;}"
        self.prepare(code, code)
        result = delivery.export(
            self.original, self.source, self.export, self.info, self.report, self.env, whole=True
        )
        self.assertTrue(result["wholeLibrary"])
        self.assertEqual(result["exact"], 1)
        self.assertEqual((self.export / self.src).read_bytes(), (self.source / self.src).read_bytes())
        self.assertIn("include/so2src_boundaries.h", (self.export / "CMakeLists.txt").read_text())
        self.assertEqual(verify_boundaries.verify(self.original, self.export, self.env)["exactObjects"], 1)

    def test_source_browser_only_lists_allowed_files_without_extraction(self):
        archive = self.root / "project.zip"
        code = '/* 中文 */ const char *label = "<script>";\n'
        with ZipFile(archive, "w") as z:
            for name in [
                "src/x.c",
                "include/a.h",
                "unrecovered/src/x.c",
                "report.json",
                "foo.so",
                "../escape.c",
                "src/../../x.h",
                "unrecovered/../private.h",
                "src\\file.h",
            ]:
                z.writestr(name, code)
        tree = source_view.browse(archive)
        self.assertEqual(tree["files"], ["include/a.h", "src/x.c", "unrecovered/src/x.c"])
        self.assertIsNone(tree["boundaries"])
        content = source_view.browse(archive, "src/x.c")
        self.assertEqual("".join(value for _, value in content["tokens"]), code)
        for name in ("report.json", "../escape.c", "foo.so", "/etc/hosts"):
            with self.assertRaises(FileNotFoundError):
                source_view.browse(archive, name)
        (self.root / "private.h").symlink_to(archive)
        (self.root / "public.c").write_text(code)
        self.assertEqual(source_view.browse(self.root)["files"], ["public.c"])


if __name__ == "__main__":
    unittest.main()
