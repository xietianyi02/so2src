"""Source-coordinate locks and cross-family greedy search against real compiler output."""
import os
import unittest
from unittest.mock import patch

import graph_fixture
import test_tool_first

from function_repair import improves
import run_metrics


class Heterogeneous(unittest.TestCase):
    setUp = test_tool_first.ToolFirst.setUp
    _local_case = test_tool_first.ToolFirst._local_case

    def chain(self, *, alias=False, rename=False, extra=""):
        left, right = ("left", "right") if rename else ("a", "b")
        typ = "Word" if alias else "unsigned"

        def body(reverse, hint):
            decl = [f"{typ} {left} = x / (y|1u);", f"{typ} {right} = y / (x|1u);"]
            if reverse:
                decl.reverse()
            condition = "__builtin_expect((t!=0) ? 1L : 0L, 0)" if hint else "t!=0"
            return ("using Word=unsigned; unsigned f(unsigned x, unsigned y, unsigned s, unsigned t){\n"
                     + ("\n" + extra + "\n").join(decl)
                     + f"\nif({left}==s)return {left};\nif({condition})"
                     + "{return 123/(" + left + "|1u);}return " + right + "+5;\n}")

        initial, result, state = self._local_case(body(False, True), body(True, False), "-O2")
        original = initial["object"]["alignment"]
        self.assertTrue(original["eligibleOperators"]["declarations"])
        self.assertFalse(original["eligibleOperators"]["_branches"])
        return result, run_metrics.snapshot(self.runner.folder(state))

    def assert_chain(self, **kwargs):
        result, metrics = self.chain(**kwargs)
        self.assertEqual(result["reason"], "object-exact")
        a, b = result["steps"]
        self.assertEqual([a["operator"], b["operator"]], ["declarations", "_branches"])
        self.assertEqual(a["after"], b["before"])
        self.assertEqual(a["candidate"], b["input"])
        self.assertTrue(all(improves(s["before"], s["after"]) for s in (a, b)))
        self.assertEqual([e["snapshot"] for e in result["lineEvidence"]], [a["input"], b["input"]])
        self.assertEqual((metrics["localAccepted"], metrics["localTrials"]), (2, 2))

    def test_reorder_then_hint_with_recomputed_line_columns(self):
        self.assert_chain()

    def test_canonical_type_alias(self):
        self.assert_chain(alias=True)

    def test_renamed_locals(self):
        self.assert_chain(rename=True)

    def test_cross_unrelated_local_declaration(self):
        self.assert_chain(alias=True, rename=True, extra="int unrelated;")

    def test_cross_family_trials_share_one_budget(self):
        with patch.dict(os.environ, SO2SRC_LOCAL_TRIALS="1"):
            result, metrics = self.chain()
        self.assertEqual(result["reason"], "budget-exhausted")
        self.assertEqual(metrics["localOperators"], {"declarations": 1})


class Subtrees(graph_fixture.SubtreeFixture, unittest.TestCase):
    def check_window(self, **options):
        from stage_runtime import read_json
        import project_layout
        work, events = self.subtree_job(**options)
        first, second = [e for e in events if e.get("actionKind") == "repair-subtree"]
        self.assertEqual((first["outcome"], second["outcome"]), ("rejected", "committed"))
        self.assertNotEqual(first["actionKey"], second["actionKey"])
        self.assertEqual(first["readSet"], second["readSet"])
        self.assertEqual(first["actualCost"]["compileTrials"], 0)
        self.assertIn(second["actualCost"]["compileTrials"], [1])
        record = first["triggerEvidence"]
        self.assertGreater(record["originalInstructions"], 500)
        self.assertTrue(record["pairedPrefix"] and record["pairedSuffix"])
        binding = record["binding"]
        self.assertEqual(binding["astKind"], "BinaryOperator")
        self.assertTrue(record["columns"])
        old, new = [project_layout.draft(work / f"attempt-{n}") for n in (1, 2)]
        file = binding["file"]
        self.assertEqual(binding["fileSha256"], project_layout.versions(old)[file])
        self.assertEqual({r["file"] for r in record["locks"]}, old.keys())
        lo, hi = binding["byteSpan"]
        self.assertEqual(old[file][:lo], new[file][:lo])
        self.assertEqual(old[file][hi:], new[file][hi:])
        requests = [r for r in self.sent if r["action"] == "repair-subtree"]
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0]["previous"].encode(), old[file][lo:hi])
        self.assertEqual(requests[1]["feedback"]["reason"], first["rejectionReason"])
        self.assertEqual(requests[1]["editableSubtree"], binding)
        self.assertNotIn("interface", requests[0])
        self.assertLessEqual(requests[0]["budget"]["estimatedInputTokens"], 5000)
        self.assertTrue(requests[0]["liveVariables"])
        self.assertGreaterEqual(requests[0]["budget"]["estimatedInputTokens"], 2000)
        for side in ("prefix", "suffix"):
            blocks = requests[0]["adjacentAnchors"][side]
            self.assertTrue(blocks and all(b["proof"] and b["candidate"] and b["original"] for b in blocks))
            self.assertLessEqual(sum(len(b["candidate"]) for b in blocks), 8)
        self.assertEqual(read_json(work / "attempt-2/repair.json")["subtree"]["binding"], binding)
        self.assertEqual(read_json(work / "report.json")["selectedAttempt"], 2)
        self.assertFalse((work / "attempt-3").exists())
        return first["rejectionReason"]

    def test_single_statement_and_read_only_prefix(self):
        self.assertEqual(self.check_window(), "subtree-binding-or-lock-violation")

    def test_stale_target_version_and_alias(self):
        self.assertEqual(self.check_window(variant="alias", bad="version"), "subtree-binding-or-lock-violation")

    def test_renamed_operand_cannot_extend_the_statement(self):
        self.assertEqual(self.check_window(variant="rename", bad="escape"), "patch-not-one-subtree")

    def test_unrelated_local_does_not_widen_edit(self):
        self.check_window(variant="local")

    def test_stable_short_complex_function_and_proven_callee(self):
        work, events = self.subtree_job(variant="calls", count=23, bad="")
        action, = [e for e in events if e.get("actionKind") == "repair-subtree"]
        self.assertLessEqual(action["triggerEvidence"]["originalInstructions"], 500)
        self.assertEqual(action["outcome"], "committed")
        request, = [r for r in self.sent if r["action"] == "repair-subtree"]
        self.assertEqual([v["key"] for v in request["provenIdiomAnchors"]], ["step"])

    def test_nonunique_column_escalates_to_original_full_definition(self):
        from forensics import source_lines
        original = source_lines.read
        def ambiguous(*args):
            return {key: pts + [(a, b, pos + 1) for a, b, pos in pts] for key, pts in original(*args).items()}
        with patch.object(source_lines, "read", side_effect=ambiguous):
            _, events = self.subtree_job()
        action, = [e for e in events if e.get("actionKind") == "locate-subtree"]
        self.assertEqual(action["rejectionReason"], "nonunique-line-column")
        self.assertFalse(any(r["action"] == "repair-subtree" for r in self.sent))
        self.assertEqual(self.sent[-1]["action"], "repair-functions")

    def test_score_gain_still_rolls_back_changed_anchor_and_pages_atlas(self):
        from stage_runtime import read_json
        from function_repair import quality
        work, events = self.regression_job()
        first, second = [e for e in events if e.get("actionKind") == "repair-subtree"]
        before = quality(read_json(work / "attempt-1/verify.json")["units"][0])
        self.assertTrue(improves(before, first["trialQuality"]))
        self.assertEqual(first["rejectionReason"], "anchor-code-or-reference-regression")
        self.assertEqual(first["triggerEvidence"]["binding"]["astKind"], "CompoundStmt")
        self.assertEqual(first["readSet"], second["readSet"])
        self.assertTrue(second["trialQuality"]["exact"])
        self.assertEqual(second["outcome"], "committed")
        requests = [r for r in self.sent if r["action"] == "repair-subtree"]
        self.assertTrue(requests[1]["atlasResults"][0]["result"]["text"].startswith(requests[0]["previous"]))
        self.assertIn("previous", requests[0]["budget"]["paged"])
        self.assertLessEqual(requests[0]["budget"]["estimatedInputTokens"], 5000)
        self.assertEqual(run_metrics.read(work)["atlasCalls"], 2)
        self.assertEqual(read_json(work / "report.json")["selectedAttempt"], 2)


class ScopeProtection(unittest.TestCase):
    def blocked(self, code, reason):
        import clang_frontend
        from permuter.ast_edits import standalone
        from synthesis import subtree_ast
        source = code.encode()
        roots = standalone(source, "c++")
        root, = [r.declaration for r in clang_frontend.definition_nodes(roots, 0, source)
                 if r.declaration["name"] == "test"]
        column = source.index(b"x = ")
        options = [(bounds, n, path) for bounds, n, path in subtree_ast._windows(root, source)
                   if bounds[0] <= column < bounds[1]]
        bounds, node, parents = min(options, key=lambda v: v[0][1]-v[0][0])
        with self.assertRaisesRegex(ValueError, reason):
            subtree_ast._scope(root, source, bounds, node, parents)

    def test_macro_expansion_boundary(self):
        self.blocked("#define MIX(val) ((val)+5)\nint test(int x){ { x = MIX(x); } return x; }", "macro")

    def test_live_cleanup_and_protected_regions(self):
        from synthesis import subtree_anchors
        self.blocked("struct Owner{Owner();~Owner();}; int test(int x){Owner o; { x = x+5; } return x;}",
                     "cleanup")
        self.blocked("int test(int x){try { x = x+1; } catch(...) {return 0;} return x;}", "cleanup")
        self.assertTrue(subtree_anchors._protected([(10, 20, 30, [])], 100, (108, 115)))
        self.assertTrue(subtree_anchors._protected([(10, 20, 30, [])], 100, (130, 132)))

    def test_inline_instance_and_lsda_boundaries(self):
        from types import SimpleNamespace
        from synthesis import subtree_anchors
        edge = {"from": "inlined", "to": "func:k", "evidenceRef": {"ranges": [[4, 12]], "instance": "abstract"}}
        job = SimpleNamespace(graph=dict(edges=[edge], entities={"inlined": dict(kind="InlineNode")}),
                              evidence=dict(k=dict(callEvidence=dict(callSites=[dict(start="0x6", end="0x8",
                                                                                   landingPad="0xa")]))))
        with self.assertRaisesRegex(ValueError, "inline-instance-boundary"):
            subtree_anchors._scopes(job, "k", 2, 8)
        with self.assertRaisesRegex(ValueError, "exception-scope"):
            subtree_anchors._scopes(job, "k", 5, 8)
