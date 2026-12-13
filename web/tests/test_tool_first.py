"""Offline M5 regressions. All inputs other than the optional Stripe check are synthetic."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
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
import target_paths
import block_diff
import clang_frontend
import elf_verify
from executor import KUNA, Runner, write_json
import function_evidence
from function_diff import decode
from forensics import source_lines
from function_repair import improves, source_map
import independent_verify
import link_gc
import local_search
import model_agent
import project_layout
import run_metrics
import source_batches
from source_safety import safe_source
import toolchains


class ToolFirst(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runner = Runner.__new__(Runner)
        self.runner.root = self.root
        self.enterContext(patch.dict(os.environ, SO2SRC_TOOL_FIRST="1", SO2SRC_LOCAL_TRIALS="4"))

    def test_compiler_accepts_member_pointer_in_batched_cpp(self):
        header = "struct Pool {void init(int);}; struct Mock { void f(void (Pool::*)(int)); };"
        fragment = """void Mock::f(void (Pool::*init_pool)(int)){
           (reinterpret_cast<Pool *>(this)->*init_pool)(42);
        }"""
        name = "_ZN4Mock1fEM4PoolFviE"
        def generate(req, lookup):
            if req["phase"] == "interface":
                return header, {}
            return [dict(source=fragment, symbol=name)], {}
        body, _ = source_batches.assemble([[dict(name=name, address="0x10", code="", asm="")]],
                    dict(toolchain=dict(language="c++")), None, generate, safe_source)
        tu = dict(source="src/t.cpp", language="c++", object="unit_00.o", addresses=[16],
                  header="include/t.h", headerText="#pragma once\n", flags=[])
        project_layout.materialize(self.root, project_layout.snapshot([tu], [body]), [tu])
        logs = self.runner.build_files(self.root, "", "-O2", "c++", project=[tu])
        self.assertEqual(logs[-1]["code"], 0, logs)
        mapping = source_map(self.root, [dict(name=name, address=16)], "c++")
        lo, hi = mapping["functions"][name]["span"]
        self.assertEqual((self.root / tu["source"]).read_bytes()[lo:hi].decode(), fragment)
        for bad in ('asm("nop");', '#include "/etc/passwd"', '__attribute__((naked)) void g();'):
            with self.assertRaises(ValueError):
                safe_source(fragment + "\n" + bad, language="c++")
        for kind in ("NakedAttr", "SectionAttr", "GCCAsmStmt"):
            with self.assertRaises(ValueError):
                clang_frontend.check_policy([dict(kind=kind)])

    def test_usage_retries_and_concurrent_durable_costs(self):
        work = self.root
        run_metrics.begin(work)
        log = work / "model-calls.jsonl"
        data = json.dumps(dict(type="turn.completed", usage=dict(
            input_tokens=17, cached_input_tokens=6, output_tokens=5)))
        answer = work / "answer"
        def success(command, **kwargs):
            answer.write_text("ok")
            return subprocess.CompletedProcess(command, 0, "ignored\n" + data + "\n" + data, "")
        cmd = ["codex", "--model", "test", "--output-last-message", str(answer)]
        with patch("model_agent.subprocess.run", side_effect=success):
            model_agent.invoke(cmd, {}, "", {}, 0, [], 1, 0, log)
        self.assertEqual(run_metrics.snapshot(work)["totalTokens"], 44)
        with patch("model_agent.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd, 1)):
            with self.assertRaises(model_agent.CodexUnavailable):
                model_agent.invoke(cmd, {}, "", {}, 0, [], 1, 1, log)
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda _: run_metrics.record(work, "object"), range(40)))
        for path in (work/"activity.jsonl", log):
            with path.open("ab") as stream:
                stream.write(b'{"partial":')
        run_metrics.begin(work)
        run_metrics.record(work, "link")
        run_metrics.record(work, "full")
        run_metrics.record(work, "frozen", functions=["a", "b"])
        m = run_metrics.snapshot(work, finish=True)
        self.assertEqual(m, run_metrics.read(work))
        self.assertEqual((m["modelCalls"], m["unknownUsageCalls"], m["totalTokens"]), (3, 2, None))
        self.assertEqual((m["inputTokens"], m["cachedInputTokens"], m["reportedTokens"]), (34, 12, 44))
        self.assertEqual((m["compileTrials"], m["linkOnlyTrials"]), (41, 1))
        self.assertEqual((m["frozenRegressionTrials"], m["frozenRegressions"]), (1, 2))
        self.assertGreaterEqual(m["elapsedSeconds"], 0)
        row = dict(metrics=m, name="lib", status="partial", inputSha256="x")
        self.assertIsNone(run_metrics.aggregate([row])["totalTokens"])
        self.assertEqual(run_metrics.aggregate([row, row])["compileTrials"], 82)
        old = dict(row, metrics=dict(m, modelCalls=5, totalTokens=7))
        changes = run_metrics.deltas([row], dict(cases=[old]))[0]
        self.assertEqual(changes["delta"]["modelCalls"], -2)
        self.assertIsNone(changes["delta"]["totalTokens"])

    def test_reordered_calls_are_structural_even_when_counts_and_bytes_match(self):
        ins = decode(bytes.fromhex("e800000000 e800000000 c3"), 0)
        left, right = iter(("a", "b")), iter(("b", "a"))
        score = block_diff.compare(ins, ins, lambda _: next(left), lambda _: next(right))
        self.assertEqual(score["callCountDifferences"], {})
        self.assertEqual(score["firstCallDifference"]["index"], 1)
        self.assertFalse(score["localCandidate"])
        before = dict(exact=False, sizeGap=12, matched=4, unmatchedBytes=70,
                      structuralGap=3, aligned=20, incorrectReferences=0)
        self.assertFalse(improves(before, dict(before, sizeGap=1)))
        self.assertTrue(improves(before, dict(before, aligned=21)))

    def test_indirect_pairs_need_matching_sources_and_known_direct_targets(self):
        def check(a, b):
            return block_diff.compare(decode(bytes.fromhex(a), 0), decode(bytes.fromhex(b), 256),
                                      lambda _: "<unknown>", lambda _: "<unknown>")

        same = check("488b07 ff5010 c3", "488b07 90 ff5010 c3")
        self.assertTrue(same["unknownCalls"])
        self.assertTrue(same["eligibleOperators"]["widening"])
        self.assertEqual(same["indirectCallPairs"][0]["kind"], "memory")
        self.assertTrue(check("ffd3 c3", "ffd3 90 c3")["eligibleOperators"]["_indices"])
        for other in ("488b06 ff5010 c3", "488b07 ff5018 c3", "488b07 ff9010000000 c3",
                      "488b07 ff545010 c3", "488b07 ffd0 c3", "488b07 ff5010 ff5010 c3"):
            self.assertFalse(any(check("488b07 ff5010 c3", other)["eligibleOperators"].values()), other)
        for a, b in (("48897df8 488b45f8 ffd0 c3", "488975f8 488b45f8 ffd0 c3"),
                     ("4889f8 eb00 ffd0 c3", "4889f0 eb00 ffd0 c3")):
            self.assertIn("indirect-site-mismatch", check(a, b)["rejectionReasons"]["widening"])
        for code, reason in (("e800000000 c3", "unresolved-direct-call"),
                             ("85ff 7403 4889f0 ffd0 c3", "ambiguous-indirect-call"),
                             ("ff1500000000 c3", "ambiguous-indirect-call"),
                             ("ffd0 ffd0 c3", "ambiguous-indirect-call")):
            result = check(code, code)
            self.assertFalse(any(result["eligibleOperators"].values()))
            self.assertIn(reason, result["rejectionReasons"]["widening"])

    def test_scalar_gate_can_use_one_block_but_never_an_unknown_direct_call(self):
        def compare(a, b, tail):
            left, right = [decode(bytes.fromhex(body + tail), 0) for body in (a, b)]
            return block_diff.compare(left, right, lambda _: "<unknown>", lambda _: "<unknown>")
        # The join has two reaching definitions for the indirect target.
        a, b = "89f8 85ff 7403 4889f0 ", "4889f8 85ff 7403 4889f0 "
        alignment = compare(a, b, "ffd0 c3")
        self.assertIn("ambiguous-indirect-call", alignment["globalRejections"])
        for op in ("widening", "declarations", "_indices"):
            self.assertTrue(alignment["eligibleOperators"][op])
            self.assertEqual(alignment["localRanges"][op], [alignment["blockPairs"][0]])
        self.assertFalse(alignment["eligibleOperators"]["_branches"])
        self.assertFalse(compare(a, b, "ffd0 e800000000 c3")["localCandidate"])
        self.assertFalse(compare(a, a, "ffd0 c3")["localCandidate"])

    def test_branch_gate_pairs_truth_arms_and_preserves_side_effects(self):
        def check(branch, cleanup=False):
            a = decode(bytes.fromhex("85ff 7406 e800000000 c3 e800000000 c3"), 0)
            b = decode(bytes.fromhex(f"85ff {branch}06 e800000000 c3 e800000000 c3"), 0)
            return block_diff.compare(a, b, lambda r: "x" if r.insn.ip == 4 else "y",
                                      lambda r: "y" if r.insn.ip == 4 else "x", cleanup=cleanup)
        ok = check("75")
        self.assertEqual([op for op, yes in ok["eligibleOperators"].items() if yes], ["_branches"])
        self.assertTrue(ok["branchAnchors"][0]["flipped"])
        for result in (check("74"), check("78"), check("75", cleanup=True)):
            self.assertFalse(any(result["eligibleOperators"].values()))
        raw = b"unsigned long f(unsigned n){if (n) return n; return 0;}"
        self.assertFalse(list(local_search.candidates(raw, "c", {"object": {"alignment": {"localCandidate": True}}})))
        self.assertEqual({op for op, _, _ in local_search.proposals(raw, "c++", {"object": {"alignment": ok}})},
                         {"_branches"})

    def test_local_diamond_stops_at_paired_join_before_unrelated_handler(self):
        def diamond(branch, values, pad):
            yes, no = values
            body = (f"85ff {branch}07 b8{yes}000000 eb05 b8{no}000000 "
                    f"83c003 85c0 7405 e800000000 c3 {pad}")
            return decode(bytes.fromhex(body), 0)
        left = diamond("74", ("01", "02"), "90c3")

        def route(start, values=("02", "01")):
            right = diamond("75", values, "c3")
            regions = ((start, 28, 29, ()),)
            return block_diff.compare(left, right, lambda _: "notify", lambda _: "notify",
                                      cleanup=(regions, regions))
        result = route(23)
        self.assertEqual(result["branchAnchors"][0]["join"], ["0x10", "0x10"])
        self.assertIn("_branches", result["localRanges"])
        self.assertFalse(route(11)["eligibleOperators"]["_branches"])
        self.assertFalse(route(23, ("03", "01"))["eligibleOperators"]["_branches"])
        self.assertFalse(route(16)["eligibleOperators"]["_branches"])

    def test_failed_probe_reuses_only_identical_preprocessed_input(self):
        run_metrics.begin(self.root)
        failures = clang_frontend.SweepFailures()
        (self.root / "candidate.c").write_text(
            "#ifdef __OPTIMIZE__\nint f(){return missing;}\n#else\nint f(){return 1;}\n#endif\n")
        def probe(*flags):
            return self.runner.build_files(self.root, "", "-O2", "c++", flags=list(flags), stage="object",
                                           metrics_dir=self.root, sweep_failures=failures)[-1]
        first = probe("-O2")
        self.assertEqual(first["code"], 1)
        self.assertNotIn("reusedFrontendError", first)
        self.assertTrue(probe("-O3", "-fomit-frame-pointer")["reusedFrontendError"])
        self.assertEqual(probe("-O0")["code"], 0)
        self.assertNotIn("reusedFrontendError", probe("-O2", "-std=c++14"))
        m = run_metrics.snapshot(self.root)
        self.assertEqual((m["compileTrials"], m["reusedFrontendErrors"]), (3, 1))

    def test_namespace_diagnostic_reused_only_until_type_exists(self):
        failures = clang_frontend.SweepFailures()
        (self.root / "candidate.c").write_text(
            "namespace Packet {\n#ifdef KNOWN\nusing Id = unsigned;\n#endif\n}\nPacket::Id get(){return 7;}\n")
        def probe(*flags):
            return self.runner.build_files(self.root, "", "-O2", "c++", flags=list(flags), stage="object",
                                           sweep_failures=failures)[-1]
        self.assertEqual(probe("-O2")["code"], 1)
        self.assertTrue(probe("-O3")["reusedFrontendError"])
        self.assertEqual(probe("-O2", "-DKNOWN")["code"], 0)

    def test_redefinition_requires_target_header_and_exact_generated_guard(self):
        profile = dict(kind="blink", root=str(self.root), cxxIncludes=[("toolchain", "system")])
        guard = "SO2SRC_TYPE_" + sha256(b"std::detail::record").hexdigest()[:24]
        header = (f"#ifndef {guard}\n#define {guard}\nnamespace std {{\nnamespace detail {{\n"
                  "struct __attribute__((packed, aligned(8))) record {\nint x;\n};\n}\n}\n#endif\n")
        tu = dict(language="c++", header="include/unit.h", headerText=header)
        stderr = (f"{self.root.resolve()}/system/exceptions.h:3:7: error: redefinition of 'record'\n"
                  "  class record {};\ninclude/unit.h:5:4: note: previous definition is here\n")
        def check(msg, project):
            return clang_frontend.system_record_guard(dict(code=1, stderr=msg), profile, project)
        self.assertEqual(check(stderr, [tu]), "-D" + guard)
        self.assertIsNone(check(stderr.replace("system/", "other/"), [tu]))
        self.assertIsNone(check(stderr.replace("5:4:", "6:4:"), [tu]))
        self.assertIsNone(check(stderr, [tu, tu]))
        self.assertIsNone(check(stderr, [dict(tu, headerText=header.replace("std", "app"))]))
        self.assertIsNone(check(stderr, [dict(tu, headerText=header.replace(guard, guard + "x"))]))

    def test_local_search_repairs_leaf_without_model_and_preserves_frozen(self):
        sample = "int f(int x){if(x!=0){return 100/x;}return 0;} int frozen(void){return 3;}"
        goal = sample.replace("(x!=0)", "(__builtin_expect((x!=0)?1L:0L,0))")
        r = self.runner
        state = dict(job="work", turn=1, language="c", profile=toolchains.HOST, opt="-O2")
        work = r.folder(state)
        run_metrics.begin(work)
        for n, code in [("truth", goal), ("attempt-1", sample)]:
            path = work/n
            path.mkdir()
            (path/"candidate.c").write_text(code)
            self.assertEqual(r.build_files(path, "", "-O2")[-1]["code"], 0)
        shutil.copyfile(work/"truth/candidate.so", work/"original.so")
        info = elf_verify.inspect(work/"original.so")
        write_json(work/"index.json", info)
        write_json(work/"evidence.json", [dict(u, code="", address=hex(u["address"])) for u in info["units"]])
        write_json(work/"attempt-1/units.json", ["f", "frozen"])
        changes, report = r.verify(state)
        state.update(changes)
        row = next(u for u in report["units"] if u["name"] == "f")
        self.assertTrue(row["object"]["alignment"]["localCandidate"])
        with patch.dict(os.environ, SO2SRC_TOOL_FIRST="0"):
            self.assertFalse(list(local_search.candidates(sample.encode(), "c", row)))
        with patch.object(r, "generate_source", side_effect=AssertionError("unexpected inference")):
            changes, _ = r.source(state)
        state.update(changes)
        self.assertEqual(r.compile_attempt(state, r.attempt(state), info, "-O2", [])[0][-1]["code"], 0)
        self.assertEqual(r.verify(state)[0]["status"], "matched")
        m = run_metrics.snapshot(work)
        self.assertEqual((m["modelCalls"], m["localAccepted"], m["frozenRegressions"]), (0, 1, 0))
        self.assertGreaterEqual(m["compileTrials"], 2)
        self.assertTrue(independent_verify.verify(work/"original.so", r.attempt(state)/"candidate.so",
                                                  work/"ledger.jsonl")["exact"])

    def _local_case(self, goal, draft, opt="-O0", *, legacy=False):
        r = self.runner
        profile = dict(toolchains.HOST, allowUndefined=True, flagsKnown=True, cflags=["-fPIC", opt])
        state = dict(job="local", turn=1, language="c++", profile=profile, opt=opt)
        work = r.folder(state)
        run_metrics.begin(work)
        truth, prior = work / "truth", r.attempt(state)
        truth.mkdir()
        (truth / "candidate.c").write_text(goal)
        log = r.build_files(truth, "", opt, "c++", profile=profile, flags=profile["cflags"])[-1]
        self.assertEqual(log["code"], 0, log)
        shutil.copyfile(truth / "candidate.so", work / "original.so")
        info = elf_verify.inspect(work / "original.so")
        write_json(work / "index.json", info)
        write_json(work / "evidence.json", [dict(u, code="", address=hex(u["address"])) for u in info["units"]])
        prior.mkdir()
        write_json(prior / "units.json", [u.get("key", u["name"]) for u in info["units"]])
        plan = [] if legacy else info["translationUnits"]
        project_layout.materialize(prior, project_layout.snapshot(plan, [draft]), plan)
        log = r.build_files(prior, "", opt, "c++", profile=profile, project=plan, flags=profile["cflags"])[-1]
        self.assertEqual(log["code"], 0, log)
        changes, report = r.verify(state)
        state.update(changes)
        row = next(u for u in report["units"] if "object" in u and not u.get("object_exact"))
        with patch.dict(os.environ, SO2SRC_SOURCE_MODE="evidence"), patch.object(
                r, "generate_source", side_effect=AssertionError("unexpected inference")):
            changes, event = r.source(state)
        if legacy:
            self.assertFalse((prior / "src").exists())
        decision = event["calls"][row["key"]]["decision"]
        if changes.get("turn"):
            state.update(changes)
            log = r.compile_attempt(state, r.attempt(state), info, opt, [])[0][-1]
            self.assertEqual(log["code"], 0, log)
            changes, verified = r.verify(state)
            state.update(changes)
            if decision["reason"] == "object-exact":
                self.assertTrue(next(u for u in verified["units"] if u.get("key") == row["key"])["object_exact"])
            for frozen in (u for u in report["units"] if u.get("object_exact")):
                self.assertTrue(next(u for u in verified["units"] if u.get("key") == frozen["key"])["object_exact"])
        return row, decision, state

    def test_virtual_call_allows_object_measured_widening(self):
        case = ("typedef unsigned Id; using Wide=unsigned long; struct Reader { virtual Id read()=0; };"
                "struct User { Wide get(Reader*,Id); };"
                "Wide User::get(Reader* p,Id request){Id y=p->read(); %s}")
        row, decision, _ = self._local_case(case % "const Wide sum=request+y; return sum;", case % "return request+y;")
        alignment = row["object"]["alignment"]
        self.assertTrue(alignment["unknownCalls"])
        self.assertEqual(alignment["indirectCallPairs"][0]["kind"], "memory")
        self.assertEqual([s["operator"] for s in decision["steps"]], ["widening"])
        self.assertEqual(decision["reason"], "object-exact")

    def _remote_call(self):
        code = ("using U=unsigned; using W=unsigned long; using Target=W(*)(); "
                "void escape(); W f(U x, Target callback) { if(x){%s} escape(); return callback(); }")
        return self._local_case(code % "const W a=x+3u; return a;", code % "return x+3u;")

    def test_distant_ambiguous_call_does_not_block_a_mapped_scalar_trial(self):
        row, decision, _ = self._remote_call()
        alignment = row["object"]["alignment"]
        self.assertIn("ambiguous-indirect-call", alignment["globalRejections"])
        self.assertEqual(len(alignment["localRanges"]["widening"]), 1)
        self.assertGreater(decision["lineEvidence"][0]["points"], 0)
        self.assertEqual(decision["lineEvidence"][0]["version"], alignment["candidateVersion"])
        self.assertEqual((decision["trials"], decision["reason"]), (1, "object-exact"))
        self.assertEqual([s["operator"] for s in decision["steps"]], ["widening"])

    def test_changed_probe_code_cannot_authorize_any_scoped_rewrite(self):
        read = source_lines.read

        def changed(*args):
            return {(name, "stale"): ranges for (name, _), ranges in read(*args).items()}

        with patch.object(source_lines, "read", side_effect=changed):
            _, decision, _ = self._remote_call()
        self.assertEqual(decision["lineEvidence"][0]["points"], 0)
        self.assertEqual((decision["trials"], decision["steps"]), (0, []))

    def test_long_branch_with_imports_only_routes_to_branches(self):
        prefix = "".join(f"p[{i}]=x+{i};" for i in range(20))
        code = ('extern "C" int hot(int); extern "C" int cold(int); int f(int x,volatile int* p){' +
                prefix + 'if(%s){return hot(x)+7;}return cold(x)+1;}')
        row, decision, _ = self._local_case(code % "__builtin_expect((x!=0)?1L:0L,0)", code % "x!=0",
                                           "-O2", legacy=True)
        alignment = row["object"]["alignment"]
        self.assertGreater(alignment["alignedMnemonics"], 30)
        self.assertEqual(alignment["originalCalls"], 2)
        self.assertTrue(any(a["flipped"] for a in alignment["branchAnchors"]))
        self.assertEqual([op for op, eligible in alignment["eligibleOperators"].items() if eligible], ["_branches"])
        self.assertEqual([s["operator"] for s in decision["steps"]], ["_branches"])
        self.assertEqual(decision["reason"], "object-exact")

    def test_early_guard_before_unrelated_raii_reaches_the_compiler(self):
        code = ("struct Hold { Hold(); ~Hold(); }; int left(int); int right(int); "
                "using Key=int; Key f(Key k){ int spare; if(%s){return left(k)+7;} "
                "Hold guard; return right(k)+1; }")
        row, decision, _ = self._local_case(code % "__builtin_expect((k!=0)?1L:0L,0)", code % "k!=0", "-O2")
        alignment = row["object"]["alignment"]
        self.assertTrue(alignment["eligibleOperators"]["_branches"], alignment)
        self.assertIn("_branches", alignment["localRanges"])
        self.assertGreater(decision["lineEvidence"][0]["points"], 0)
        self.assertEqual([s["operator"] for s in decision["steps"]], ["_branches"])
        self.assertEqual(decision["reason"], "object-exact")

    def test_cleanup_arm_is_not_a_cold_branch_trial(self):
        code = ("struct Guard { ~Guard(); }; int hot(int); int cold(int);"
                "int f(int x){ Guard g; if(%s){return hot(x)+7;}return cold(x)+1;}")
        row, decision, _ = self._local_case(code % "__builtin_expect((x!=0)?1L:0L,0)", code % "x!=0", "-O2")
        alignment = row["object"]["alignment"]
        self.assertIn("exception-cleanup-unproven", alignment["rejectionReasons"]["_branches"])
        self.assertEqual(decision["trials"], 0)

    def _two_values(self):
        code = "using U=unsigned; using W=unsigned long; W calc(U x,U y){%s} int frozen(){return 1;}"
        return self._local_case(code % "const W a=x+3u; const W b=y*5u; return a + b;",
                                code % "return W(x+3u) + W(y*5u);")

    def test_two_independent_extensions_chain_through_reparsed_tu(self):
        _, decision, state = self._two_values()
        self.assertEqual(decision["reason"], "object-exact")
        a, b = decision["steps"]
        self.assertEqual((a["operator"], b["operator"]), ("widening", "widening"))
        self.assertEqual((a["candidate"], a["after"]), (b["input"], b["before"]))
        self.assertTrue(all(improves(s["before"], s["after"]) for s in (a, b)))
        metrics = run_metrics.snapshot(self.runner.folder(state))
        self.assertEqual((metrics["localTrials"], metrics["localAccepted"], metrics["frozenRegressions"]), (2, 2, 0))
        self.assertEqual(metrics["localOutcomes"], {"object-exact": 1})
        self.assertEqual(metrics["localOperators"], {"widening": 2})

    def test_local_budget_is_per_function_across_retries(self):
        with patch.dict(os.environ, SO2SRC_LOCAL_TRIALS="1", SO2SRC_SOURCE_MODE="evidence"):
            row, decision, state = self._two_values()
            self.assertEqual((decision["reason"], decision["trials"]), ("budget-exhausted", 1))
            self.assertFalse(decision["steps"][0]["after"]["exact"])
            changes, event = self.runner.source(state)
            self.assertTrue(changes["halt"])
            retry = event["calls"][row["key"]]["decision"]
            self.assertEqual((retry["reason"], retry["trials"], retry["spent"]), ("budget-exhausted", 0, 1))
            metrics = run_metrics.snapshot(self.runner.folder(state))
            self.assertEqual((metrics["modelCalls"], metrics["localTrials"], metrics["localAccepted"]), (0, 1, 1))

    def test_edit_that_changes_inlined_frozen_caller_is_rejected_and_counted(self):
        prefix = '__attribute__((visibility("hidden"))) int f(int x){return x+'
        proposal = prefix + '1;}'
        original = proposal + ' int frozen(int x){return x+7;}'
        draft = prefix + '7;} int frozen(int x){return f(x);}'
        r = self.runner
        state = dict(job="work", turn=1, language="c", profile=toolchains.HOST, opt="-O2")
        work = r.folder(state)
        run_metrics.begin(work)
        for n, code in [("truth", original), ("attempt-1", draft)]:
            path = work/n
            path.mkdir()
            (path/"candidate.c").write_text(code)
            self.assertEqual(r.build_files(path, "", "-O2")[-1]["code"], 0)
        shutil.copyfile(work/"truth/candidate.so", work/"original.so")
        info = elf_verify.inspect(work/"original.so")
        # Both functions were compiled in the same file above. With no DWARF
        # the local symbol and export can be inferred as distinct units.
        info["translationUnits"] = []
        write_json(work/"index.json", info)
        write_json(work/"evidence.json", [dict(u, code="", address=hex(u["address"])) for u in info["units"]])
        write_json(work/"attempt-1/units.json", ["f", "frozen"])
        state.update(r.verify(state)[0])
        self.assertEqual(state["diagnosis"]["names"], ["f"])
        with patch.dict(os.environ, SO2SRC_SOURCE_MODE=""), patch.object(
            r, "generate_source", return_value=(proposal, dict(hypothesis="repair f"))):
            changes, event = r.source(state)
        self.assertEqual(event["functions"], [])
        summary = changes["rejectedAttempts"]["f"][0]["resulting_diff_summary"]
        self.assertEqual(summary["brokenFrozen"], ["frozen"])
        m = run_metrics.snapshot(work)
        self.assertEqual((m["compileTrials"], m["frozenRegressionTrials"], m["frozenRegressions"]), (1, 1, 1))

    def test_local_families_compile_for_both_languages(self):
        source = (b"unsigned long f(int x){int a; int b; if(x){return (unsigned long)(unsigned int)x;}"
                  b"else{return 0;}}")
        evidence = dict(object=dict(alignment=dict(eligibleOperators=dict.fromkeys(block_diff.OPERATORS, True))))
        for lang in ("c", "c++"):
            variants = list(local_search.candidates(source, lang, evidence))
            self.assertEqual({label.split(" · ")[0] for label, _ in variants}, {
                "条件分支预测 0", "条件分支预测 1", "互换条件分支", "交换局部声明", "分离整数扩展",
            })
            for label, code in variants:
                (self.root/"candidate.c").write_bytes(code)
                logs = self.runner.build_files(self.root, "", "-O2", lang, stage="object")
                self.assertEqual(logs[-1]["code"], 0, (label, logs))

    def test_reordering_only_simple_c_operands(self):
        evidence = dict(object=dict(alignment=dict(eligibleOperators=dict.fromkeys(block_diff.OPERATORS, True))))
        def variants(expr, lang="c"):
            code = f"int f(int a, int b){{return {expr};}}".encode()
            return [v for _, v in local_search.candidates(code, lang, evidence)]
        self.assertIn(b"b + a", variants("a + b")[0])
        self.assertFalse(variants("a + b", "c++"))
        for expr in ("a - b", "a++ + b", "a + f(b,a)", "a && b", "a + a"):
            self.assertFalse(variants(expr))

    @unittest.skipUnless(KUNA.is_file(), "requires the Kuna decompiler")
    def test_small_cross_language_elf_without_model(self):
        from workbench import Workspace
        target = WEB/"evals/inputs/libpair.so"
        folder = self.root/"inputs"
        folder.mkdir()
        shutil.copyfile(target, folder/target.name)
        ws = Workspace(folder, self.root/"work")
        runner = Runner(ws)
        self.addCleanup(runner.lock.close)
        ws.create_batch(dict(name="small", start=True, libs=list(ws.library.paths)))
        with patch.dict(os.environ, SO2SRC_SOURCE_MODE="", SO2SRC_TOOLCHAINS=""), patch.object(
            model_agent, "generate", side_effect=AssertionError("unexpected model request")):
            runner.work(until_empty=True)
        job, = ws.store.summaries()
        self.assertEqual(job["state"], "passed", job["reason"])
        work = runner.root/job["id"]
        audit = json.loads((work/"clean/independent.json").read_text())
        self.assertTrue(audit["exact"])
        self.assertEqual(audit["matchedInstructions"], audit["originalInstructions"])
        m = run_metrics.read(work)
        self.assertEqual((m["modelCalls"], m["totalTokens"], m["frozenRegressions"]), (0, 0, 0))

    def test_lsda_bounds_and_action_cycles(self):
        # Implicit LPStart, no type table, one uleb128 call-site and a catch.
        data = bytes.fromhex("ff ff 01 04 00 03 04 01 01 00")
        site, = function_evidence.parse_lsda(data, 0x100, 8)
        self.assertEqual((site["landingPad"], site["filters"]), ("0x104", [1]))
        for damaged in (data[:-1], data[:-1]+b"\x7f", b"", data[:6]+b"\x0f"+data[7:]):
            with self.assertRaises(ValueError):
                function_evidence.parse_lsda(damaged, 0x100, 8)

    def test_stripe_line_and_cleanup_evidence(self):
        target = target_paths.library_dir() / "liborion_cpp_stripe.so"
        if not target.is_file() or independent_verify.sha256(target) != "0cc8fecbd399879bc055586032f49fe91f0173b4e54b49088d1b314ac40df4db":
            self.skipTest("M4 Stripe fixture not installed")
        info = function_evidence.collect(target, elf_verify.inspect(target)["units"])
        row = info["functions"]["0x4230"]
        unlock = [c for c in row["calls"] if "Emitter6unlock" in c["target"]]
        self.assertEqual(sorted(c["line"] for c in unlock), [627]*3 + [650]*3)
        self.assertTrue(all(c.get("inline") for c in unlock))
        self.assertEqual(row["landingPads"]["0x5000"]["calls"], ["_ZN1P9FiberSync6RWLock6unlockEb", "_Unwind_Resume"])
        self.assertEqual(row["landingPads"]["0x5000"]["callSiteIndices"],
                         [i for i, s in enumerate(row["callSites"]) if s["landingPad"] == "0x5000"])

    def test_rx_anchor_and_relative_diagnostics(self):
        cc = [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-O2", "-fPIC", "-x", "c", "-c", "-"]
        def build(name, count, flags=()):
            body = 'const char a[%d] = {1}; int f(int x){return x+3;}' % count
            subprocess.run([*cc, "-o", "one.o"], input=body, cwd=self.root, text=True, check=True)
            subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "one.o", *flags, "-o", name],
                           cwd=self.root, check=True)
            return self.root/name
        orig = build("original.so", 64)
        shifted = build("earlier.so", 32)
        initial = independent_verify.verify(orig, shifted, self.root/"ledger")
        self.assertFalse(initial["exact"])
        self.assertEqual(initial["undecoded"], 0)
        self.assertLess(initial["relativeMappings"][0]["delta"], 0)
        trial = link_gc.anchor_trial(orig, shifted, toolchains.HOST, dict(ldflags=[]))
        self.assertIsNotNone(trial)
        (self.root/"section-order.ld").write_text(trial["layout"]["linkScript"])
        moved = build("anchored.so", 32, trial["ldflags"])
        verdict = independent_verify.verify(orig, moved, self.root/"relinked")
        self.assertTrue(verdict["exact"], verdict)
        self.assertFalse(elf_verify.load_data_checks(orig, moved)["compatible"])
