"""End-to-end scope and replay counterexamples from the P2 merge audit."""
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from graph_fixture import InterfaceFixture, Loopback
import dependency_graph
import run_metrics
from stage_runtime import read_json
from synthesis import edit_scope, interface_policy, trace, trial_build
import toolchains


class Scope(Loopback, unittest.TestCase):
    def check(self, where, *, frozen=False):
        old = "struct Measure { int first; int last; };"
        new = "struct Measure { int first; int extra; int last; };"
        front = ["frontA", "frontB", "frontC"]
        tail = ["tailA", "tailB"]
        signatures = {name: f"int {name}(const struct Measure *p)" for name in front + tail}
        signatures["standalone"] = "int standalone(int val)"
        prefix = "enum { adjustment = 11 };\n"
        declarations = "\n".join(v + ";" for v in signatures.values())
        truth, draft = {}, {}
        for i, name in enumerate(front):
            truth[name] = signatures[name] + f" {{return p->first + {8+i};}}"
            draft[name] = signatures[name] + f" {{return p->first + sizeof(*p) + {i};}}"
        for i, name in enumerate(tail):
            truth[name] = draft[name] = signatures[name] + f" {{return p->last * {7+i} + {1+i};}}"
        truth["standalone"] = signatures["standalone"] + f" {{return val + {11 if frozen else 13};}}"
        draft["standalone"] = signatures["standalone"] + " {return val + adjustment;}"
        self.compile(prefix + new + "\n" + declarations + "\n" + "\n".join(truth.values()),
                     language="c", debug="lines")
        self.pin()

        def edit(text, location):
            return text.replace("{", "{\n#define adjustment 13\n", 1) if where == location else text

        def reply(request):
            action = request["action"]
            if action == "interface":
                return dict(source=prefix + old + "\n" + declarations)
            if action == "definitions":
                return dict(definitions=[dict(symbol=f["name"], source=draft[f["name"]]) for f in request["functions"]])
            if action == "repair-interface":
                return dict(source=edit(new, "record"))
            name = request["functions"][0]["name"]
            text = draft[name]
            if action == "co-repair" and name == front[0]:
                self.assertTrue(request["interfaceLocked"])
                text = edit(truth[name], "body")
            return dict(hypothesis="restore first field arithmetic", source=text, alternatives=[])

        self.serve(reply)
        work, events = self.execute(passed=False)
        action, = [e for e in events if e.get("actionKind") == "repair-interface"]
        self.assertNotIn("standalone", action["triggerEvidence"]["closure"])
        self.assertEqual("standalone" in read_json(work / "attempt-1/source-map.json")["frozen"], frozen)
        self.assertEqual(action["outcome"], "rejected")
        self.assertEqual(action["rejectionReason"], "preprocessor-directive-in-edit" if where
                         else "strict-dual-gain-required")
        if not where:
            self.assertEqual(action["verdict"]["deltaFunctions"], 0)
            self.assertGreater(action["verdict"]["deltaBytes"], 0)
        self.assertEqual(read_json(work / "report.json")["selectedAttempt"], 1)
        self.assertEqual(run_metrics.read(work)["interfaceUnfrozen"], 0)
        self.assertFalse((work / "attempt-2").exists())

    def test_control_bytes_only(self):
        self.check("")

    def test_adaptation_cannot_buy_an_outside_gain(self):
        self.check("body")

    def test_interface_cannot_buy_an_outside_gain(self):
        self.check("record")

    def test_adaptation_cannot_touch_an_outside_proof(self):
        self.check("body", frozen=True)

    def test_interface_cannot_touch_an_outside_proof(self):
        self.check("record", frozen=True)

    def test_directive_removal_rewrite_and_comments(self):
        plain = b'{ /* #undef word */ const char *s="#pragma"; }'
        edit_scope.check(plain, b"{ // #define word 8\n}")
        for directive in (b"#define word 4", b"#undef word", b"#include <stddef.h>",
                          b"#if 0\n#endif", b"#pragma pack(push,1)", b"%:define word 4"):
            changed = b"{\n" + directive + b"\n}"
            for a, b in ((plain, changed), (changed, plain), (changed, changed.replace(b"word", b"alias"))):
                with self.subTest(directive=directive), self.assertRaisesRegex(ValueError, "directive-in-edit"):
                    edit_scope.check(a, b)

    def test_target_expansion_outside_definition_changes_without_new_directives(self):
        old = b"struct R { int a; }"
        new = b"struct R { int a;\n int b; }"
        edit_scope.check(old, new)
        path = self.root / "unit.i"
        def preprocess(job, source):
            (self.root / "unit.c").write_bytes(source["unit.c"])
            subprocess.run([toolchains.host_clang(), "--target=x86_64-linux-gnu", "-E", "unit.c", "-o", path],
                           cwd=self.root, check=True)
            return {path.name: edit_scope._expanded(path)}

        suffix = b";\nint n = __LINE__;\n"
        job = SimpleNamespace(raw={"unit.c": old + suffix})
        with patch.object(edit_scope, "preprocess", preprocess), self.assertRaisesRegex(
                ValueError, "outside-preprocessed-edit"):
            edit_scope.confirm(job, preprocess(job, job.raw), {"unit.c": new + suffix},
                               [("unit.c", 0, len(old), new)])


class Replay(InterfaceFixture, unittest.TestCase):
    def execute(self, **kwargs):
        return super().execute(passed=False)

    def test_failed_rebuild_has_only_a_selection(self):
        original = trial_build.rebuild

        def rebuild(runner, state, work, prior, folder, *args, **kwargs):
            if folder.name == "attempt-2":
                return [dict(command="fault injection", code=1, stdout="", stderr="failed selected rebuild")]
            return original(runner, state, work, prior, folder, *args, **kwargs)

        with patch.object(trial_build, "rebuild", rebuild):
            work, events = self.interface_job()
        selection, = [r for r in events if r["event"] == "repair-selected"]
        self.assertIn("first", selection["frozenBefore"])
        self.assertNotIn("frozen", selection)
        self.assertNotIn("requeued", selection)
        self.assertEqual(selection["interfaceSelection"]["functions"], ["first"])
        self.assertEqual(read_json(work / "report.json")["selectedAttempt"], 1)
        self.assertFalse((work / "attempt-2/verify.json").exists())
        self.assertFalse(any(o["kind"] == "interface-commit" for o in dependency_graph.read(work)["observations"]))
        self.assertFalse(any(e["event"] == "interfaceUnfrozen" for e in events))
        self.assertEqual(run_metrics.read(work)["interfaceUnfrozen"], 0)

    def test_commit_once_after_verified_freeze(self):
        work, events = self.interface_job()
        selected, = [r for r in events if r["event"] == "repair-selected" and r["turn"] == 2]
        freeze, = [r for r in events if r["event"] == "freeze" and r["turn"] == 2]
        applied, = [r for r in events if r["event"] == "interfaceUnfrozen"]
        self.assertLess(events.index(selected), events.index(freeze))
        self.assertLess(events.index(freeze), events.index(applied))
        self.assertEqual(applied["actionKey"], selected["actionKey"])
        self.assertFalse(set(freeze["functions"]).intersection(applied["functions"]))
        report = read_json(work / "attempt-2/verify.json")
        action, = [r for r in events if r.get("actionKind") == "repair-interface"]
        # A real gain excluded from a proposed closure must still appear in
        # global coverage. It cannot count as permission to thaw a neighbor.
        decision = interface_policy.decide(read_json(work / "index.json")["units"],
            read_json(work / "attempt-1/verify.json"), dict(report, trial=action["initialTrial"]),
            closure={"first", "second"}, targets=["second", "third"], attempted={"first"}, probe_ok=True)
        self.assertEqual(decision["reason"], "outside-consumer-closure")
        self.assertEqual(decision["deltaFunctions"], applied["deltaFunctions"])
        self.assertEqual(decision["deltaBytes"], applied["deltaBytes"])
        trace.stage(work, "verify", 2, {}, report)
        commits = [o for o in dependency_graph.read(work)["observations"] if o["kind"] == "interface-commit"]
        self.assertEqual([o["evidenceRef"]["actionKey"] for o in commits], [selected["actionKey"]])
        self.assertEqual(run_metrics.read(work)["interfaceUnfrozen"], 1)
