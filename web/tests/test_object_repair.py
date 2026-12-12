import os
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
from executor import Runner, write_json
import toolchains
from elf_verify import inspect, compare_with_functions
from function_diff import diagnose
from project_layout import draft
from function_repair import improves, rank, source_map, splice


class ObjectRepairRegression(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def build(self, tag, source, flags=()):
        root = self.root / tag
        root.mkdir()
        (root / "candidate.c").write_text(source)
        cc = toolchains.host_clang()
        subprocess.run(
            [
                cc,
                "--target=x86_64-linux-gnu",
                "-O2",
                "-fPIC",
                *flags,
                "-c",
                "candidate.c",
                "-o",
                "candidate.o",
            ],
            cwd=root,
            check=True,
        )
        subprocess.run(
            [toolchains.ZIG, "ld.lld", "-shared", "candidate.o", "-o", "candidate.so"],
            cwd=root,
            check=True,
        )
        return root / "candidate.so"

    def compare(self, original, candidate):
        return compare_with_functions(
            original,
            candidate,
            inspect(original)["units"],
            object_path=candidate.with_suffix(".o"),
        )

    def test_import_identity_and_constant_content(self):
        source = (
            "extern int lookup(const char*); extern int second(const char*);"
            'int query(void) { return lookup("air"); }'
        )
        original = self.build("old", source)
        base = self.compare(original, original)["units"][0]
        self.assertTrue(base["object_exact"], base.get("object"))
        self.assertEqual(len(base["object"]["relocations"]), 2)
        for label, changed in [
            ("import", source.replace("return lookup", "return second")),
            ("literal", source.replace('"air"', '"sky"')),
        ]:
            modified = self.build(label, changed)
            obj = self.compare(original, modified)["units"][0]["object"]
            self.assertFalse(obj["object_exact"])
            self.assertTrue(any(not r["equal"] for r in obj["relocations"]))

    def test_readonly_pointer_array_checks_every_string(self):
        source = ('static const char *const names[] = {"first","second","last"};'
                  'const char *const *lookup(void) {return names;}')
        original = self.build("array", source, ["-fdata-sections"])
        self.assertTrue(self.compare(original, original)["units"][0]["object_exact"])
        for n, changed in enumerate([source.replace('"last"', '"lost"'), source.replace(',"last"', '')]):
            wrong = self.build("wrong" + str(n), changed, ["-fdata-sections"])
            self.assertFalse(self.compare(original, wrong)["units"][0]["object_exact"])

    def test_hidden_dso_handle_requires_a_real_crt_self_reference(self):
        source = ('extern void *__dso_handle __attribute__((visibility("hidden")));'
                  'void *handle(void) {return &__dso_handle;}')
        for label, init in (("self", "&__dso_handle"), ("null", "0")):
            root = self.root / label
            root.mkdir()
            for name, text in [('candidate', source), ('crt', 'void *__dso_handle '
                               '__attribute__((visibility("hidden"))) = ' + init + ';')]:
                subprocess.run([toolchains.host_clang(), "--target=x86_64-linux-gnu", "-O2", "-fPIC",
                                "-x", "c", "-c", "-", "-o", name + ".o"],
                               input=text, text=True, cwd=root, check=True)
            output = root / "candidate.so"
            subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "crt.o", "candidate.o", "-o", output],
                           cwd=root, check=True)
            result = self.compare(output, output)["units"][0]
            self.assertEqual(result["object_exact"], label == "self", result.get("object"))

    def test_got_and_internal_function_targets(self):
        source = (
            "extern int counter; int read_slot(void) {return counter;}"
            ' __attribute__((visibility("hidden"),noinline)) int first(int x){return x+1;}'
            ' __attribute__((visibility("hidden"),noinline)) int other(int x){return x+2;}'
            " int jump(int x){return first(x);}"
        )
        original = self.build("old", source, ["-ffunction-sections"])
        moved = self.build(
            "new", "int padding(int x){return x*17;}" + source, ["-ffunction-sections"]
        )
        rows = {u["name"]: u for u in self.compare(original, moved)["units"]}
        self.assertTrue(rows["read_slot"]["object_exact"], rows["read_slot"]["object"])
        self.assertTrue(rows["jump"]["object_exact"], rows["jump"]["object"])
        wrong = self.build(
            "wrong",
            source.replace("return first(x)", "return other(x)"),
            ["-ffunction-sections"],
        )
        changed = {u["name"]: u for u in self.compare(original, wrong)["units"]}
        self.assertFalse(changed["jump"]["object_exact"])

    def test_moved_stripped_fde_pairs_from_object_section(self):
        source = (
            "static __attribute__((noinline)) int leaf(int x){return x*3;}"
            " int tail(int x){return leaf(x)+7;}"
        )
        original = self.build("original", source)
        modified = self.build("new", "int padding(int x){return x*x;}" + source)
        strip = shutil.which("x86_64-linux-gnu-strip") or shutil.which("llvm-strip")
        if not strip:
            self.skipTest("需要 ELF strip")
        subprocess.run([strip, "--strip-all", modified], check=True)
        row = next(
            u for u in self.compare(original, modified)["units"] if u["name"] == "leaf"
        )
        self.assertEqual(row["pairing"], "object-section-and-unwind")
        self.assertNotEqual(row["candidateAddress"], row["address"])

    def test_all_rows_and_branch_successors_reach_diff(self):
        old = bytes.fromhex("85 ff 74 03 31 c0 c3 b8 01 00 00 00 c3")
        new = bytes.fromhex("85 ff 75 02 90 c3 31 c0 c3")
        diff = diagnose(old, 0x100, new, 0x200)
        self.assertEqual(diff["byteLengthDelta"], len(new) - len(old))
        self.assertEqual(sum(diff["differences"].values()), len(diff["evidence"]))
        self.assertEqual(sum(r["original"] is not None for r in diff["assembly"]), 6)
        row = next(r for r in diff["assembly"] if r["kind"] == "branch-condition")
        self.assertEqual(row["original"]["fallthrough"], "0x104")
        self.assertEqual(row["candidate"]["target"], "0x206")

    def test_function_progress_precedes_mapping_score(self):
        partial = dict(
            name="f",
            originalBytes=20,
            classification="body-difference",
            matchedAtOffset=3,
            object_exact=False,
            object={},
        )
        exact = dict(
            partial, classification="moved", object_exact=True, matchedAtOffset=8
        )

        def report(u, matched):
            return dict(units=[u], functionSummary=dict(total=1), matchedBytes=matched)

        self.assertGreater(rank(report(exact, 0)), rank(report(partial, 100)))
        self.assertGreater(rank(report(partial, 0), True), rank(report(exact, 100)))
        self.assertFalse(
            improves(
                dict(exact=False, sizeGap=0, matched=2, unmatchedBytes=4),
                dict(exact=False, sizeGap=0, matched=2, unmatchedBytes=4),
            )
        )

    def test_large_repair_keeps_all_instruction_pairs_and_relocations(self):
        from executor import compact_comparison

        ins = dict(instruction="mov eax,3", encoding="b803000000", stackDelta=0, address="0x20")
        pairs = [dict(offset=hex(i), original=ins, candidate=ins if i else None) for i in range(2000)]
        obj = dict(assembly=pairs, relocations=[dict(offset="0x4", symbol="target")])
        row = dict(name="test", evidence=pairs, assembly=pairs, object=obj)
        compact = compact_comparison(row, "repair-comparison")
        self.assertLess(len(json.dumps(compact)), len(json.dumps(row)) // 3)
        self.assertEqual(len(compact["assembly"]), len(pairs))
        self.assertEqual(compact["assembly"][0], ["0x0", ["b803000000", "mov eax,3", 0], None])
        self.assertEqual(compact["object"]["relocations"], obj["relocations"])
        self.assertEqual(compact["fullComparisonTable"], "repair-comparison")
        self.assertEqual(row["object"]["assembly"], pairs)

    def test_frozen_bodies_and_unicode_byte_spans_survive_batch_splice(self):
        src = "/* 单元 */\nint a(void){return 1;}\nint b(void){return 2;}\n"
        (self.root / "candidate.c").write_text(src)
        mapping = source_map(self.root, [dict(name="a"), dict(name="b")], "c")
        raw = {"candidate.c": src.encode()}
        new, adjusted = splice(raw, mapping, {"a": b"int a(void){return 103;}"})
        lo, hi = adjusted["functions"]["b"]["span"]
        self.assertEqual(new["candidate.c"][lo:hi], b"int b(void){return 2;}")

    def test_batch_repair_freezes_rolls_back_and_reuses_hypotheses(self):
        runner = Runner.__new__(Runner)
        runner.root = self.root
        state = dict(
            job="run", turn=1, language="c", profile=toolchains.HOST, opt="-O2"
        )
        work, first = runner.folder(state), runner.attempt(state)
        first.mkdir(parents=True)
        original = self.build(
            "truth",
            "int a(int x){return x+1;} int b(int x){return x+2;} int c(int x){return x+3;}",
        )
        shutil.copyfile(original, work / "original.so")
        info = inspect(original)
        units = info["units"]
        write_json(work / "index.json", info)
        write_json(
            work / "evidence.json",
            [dict(u, code="", address=hex(u["address"])) for u in units],
        )
        baseline = "int a(int x){return x+7;} int b(int x){return x+8;} int c(int x){return x+3;}"
        (first / "candidate.c").write_text(baseline)
        write_json(first / "units.json", [u["name"] for u in units])
        runner.build_files(first, "", "-O2", profile=toolchains.HOST)
        changes, _ = runner.verify(state)
        state.update(changes)
        self.assertEqual(sorted(state["diagnosis"]["names"]), ["a", "b"])
        requests = {}

        def propose(work, units, previous, feedback, profile, interface):
            name = units[0]["name"]
            requests[name] = feedback
            k = 1 if name == "a" else 9 if not feedback["rejectedAttempts"] else 2
            return f"int {name}(int x){{return x+{k};}}", dict(
                hypothesis=f"constant {k}", model="fixture"
            )

        with patch.dict(os.environ, SO2SRC_SOURCE_MODE=""), patch.object(runner, "generate_source", side_effect=propose):
            changes, _ = runner.source(state)
            state.update(changes)
            second = runner.attempt(state)
            self.assertIn("return x+8;", next(data.decode() for name, data in draft(second).items() if name.endswith(".c")))
            (failed,) = state["rejectedAttempts"]["b"]
            self.assertEqual(failed["hypothesis"], "constant 9")
            self.assertEqual(failed["resulting_diff_summary"]["stage"], "object")
            self.assertEqual(len(failed["code_sha256"]), 64)
            self.assertTrue(requests["a"]["comparison"]["assembly"])
            logs, _ = runner.compile_attempt(state, second, info, "-O2", [])
            self.assertEqual(logs[-1]["code"], 0)
            changes, _ = runner.verify(state)
            state.update(changes)
            self.assertEqual(state["diagnosis"]["names"], ["b"])
            self.assertEqual(
                set(json.loads((second / "source-map.json").read_text())["frozen"]),
                {"a", "c"},
            )
            changes, _ = runner.source(state)
            self.assertEqual(requests["b"]["rejectedAttempts"], [failed])
            self.assertIn(
                "return x+2;",
                next(data.decode() for name, data in draft(runner.attempt(dict(state, **changes))).items() if name.endswith(".c")),
            )

    def test_all_exact_objects_trigger_verified_layout_repair(self):
        runner = Runner.__new__(Runner)
        runner.root = self.root
        state = dict(
            job="run", turn=1, language="c", profile=toolchains.HOST, opt="-O2"
        )
        work, first = runner.folder(state), runner.attempt(state)
        first.mkdir(parents=True)
        a = "int first(int x){return x+1;}"
        b = "int second(int x){return x+4;}"
        truth = self.root / "truth"
        truth.mkdir()
        (truth / "candidate.c").write_text(a + "\n" + b + "\n")
        runner.build_files(truth, "", "-O2", profile=toolchains.HOST)
        shutil.copyfile(truth / "candidate.so", work / "original.so")
        info = inspect(work / "original.so")
        write_json(work / "index.json", info)
        write_json(work / "evidence.json", [dict(u, code="") for u in info["units"]])
        (first / "candidate.c").write_text(b + "\n" + a + "\n")
        write_json(first / "units.json", [u["name"] for u in info["units"]])
        runner.build_files(first, "", "-O2", profile=toolchains.HOST)
        changes, report = runner.verify(state)
        self.assertTrue(all(u["object_exact"] for u in report["units"]))
        self.assertEqual(changes["diagnosis"]["action"], "repair-layout")
        state.update(changes)
        changes, _ = runner.source(state)
        state.update(changes)
        logs, _ = runner.compile_attempt(state, runner.attempt(state), info, "-O2", [])
        self.assertEqual(logs[-1]["code"], 0)
        changes, report = runner.verify(state)
        self.assertEqual(changes["status"], "matched")
        self.assertTrue(report["exact"])
