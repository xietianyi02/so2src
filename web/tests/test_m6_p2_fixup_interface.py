"""Check loss accounting with several real consumers on each side of a locked interface."""
import unittest

from graph_fixture import Loopback
import project_layout
import run_metrics
from stage_runtime import read_json
from synthesis import interface_policy as policy


class BoundedCooperation(Loopback, unittest.TestCase):
    def experiment(self, before, gained, *, restored=0, rejection=None):
        old = "struct Entry { int first; int last; };"
        new = "struct Entry { int first; int extra; int last; };"
        frozen = [f"front{i}" for i in range(before)]
        blocked = [f"tail{i}" for i in range(gained)]
        signatures = {name: f"int {name}(const struct Entry *p)" for name in frozen + blocked}
        declarations = "\n".join(v + ";" for v in signatures.values())
        truth, draft = {}, {}
        for i, name in enumerate(frozen):
            truth[name] = signatures[name] + f" {{return p->first + {8+i};}}"
            draft[name] = signatures[name] + f" {{return p->first + sizeof(*p) + {i};}}"
        for i, name in enumerate(blocked):
            truth[name] = draft[name] = signatures[name] + f" {{return p->last * {7+i} + {1+i};}}"
        self.compile(new + "\n" + declarations + "\n" + "\n".join(truth.values()), language="c", debug="lines")
        self.pin()

        def reply(request):
            action = request["action"]
            if action == "interface":
                return dict(source=old + "\n" + declarations)
            if action == "definitions":
                return dict(definitions=[dict(symbol=f["name"], source=draft[f["name"]]) for f in request["functions"]])
            if action == "repair-interface":
                return dict(source=new)
            name = request["functions"][0]["name"]
            if action == "co-repair":
                self.assertTrue(request["interfaceLocked"])
                source = truth if name in frozen[:restored] else draft
            elif action == "repair-functions":
                source = draft if rejection else truth
            else:
                raise ValueError(action)
            return dict(hypothesis="adjust size dependence", source=source[name], alternatives=[])

        self.serve(reply)
        work, log = self.execute(passed=not rejection)
        action, = [e for e in log if e.get("actionKind") == "repair-interface"]
        self.assertEqual(action["initialLosses"], frozen)
        self.assertEqual(action["coRepairLimit"], min(6, before))
        self.assertEqual(action["unfreezeLimit"], min(3, before, (before+gained-1)//2))
        self.assertEqual(action["verificationScope"]["maxCoRepair"], action["coRepairLimit"])
        self.assertEqual(action["verificationScope"]["maxUnfrozen"], action["unfreezeLimit"])
        requests = [r["functions"][0]["name"] for r in self.sent if r["action"] == "co-repair"]
        self.assertEqual(requests, frozen if before <= 6 else [])
        self.assertEqual(action["coRepairRounds"], int(bool(requests)))
        metrics = run_metrics.read(work)
        if rejection:
            self.assertEqual(action["rejectionReason"], rejection)
            self.assertFalse((work / "attempt-2").exists())
            self.assertEqual(read_json(work / "report.json")["selectedAttempt"], 1)
            self.assertEqual(metrics["interfaceUnfrozen"], 0)
            self.assertGreater(metrics["frozenRegressionTrials"], 0)
            return action
        event, = [e for e in log if e["event"] == "interfaceUnfrozen"]
        self.assertEqual(event["maxCoRepair"], action["coRepairLimit"])
        self.assertEqual(event["maxUnfrozen"], action["unfreezeLimit"])
        self.assertEqual(event["functions"], frozen[restored:])
        self.assertEqual(event["deltaFunctions"], gained - (before - restored))
        self.assertGreater(event["deltaBytes"], 0)
        self.assertEqual(action["verdict"]["limit"], action["unfreezeLimit"])
        self.assertEqual(action["adapted"], frozen[:restored])
        self.assertEqual(metrics["frozenRegressionTrials"], 0)
        self.assertEqual(metrics["interfaceUnfrozenEvents"][0]["functions"], event["functions"])
        selected = work / "attempt-2"
        self.assertEqual(event["afterSha256"], project_layout.fingerprint(project_layout.draft(selected)))
        self.assertEqual(set(read_json(selected / "source-map.json")["frozen"]), set(blocked + frozen[:restored]))
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], before + gained)
        return action

    def test_two_losses_and_three_gains_are_counted_net(self):
        self.experiment(2, 3)

    def test_three_unfrozen_are_requeued_and_restored(self):
        self.experiment(3, 4)

    def test_six_adaptations_one_round_only_four_retained(self):
        self.experiment(6, 4, restored=4)

    def test_even_a_dual_gain_cannot_exceed_three_unfrozen(self):
        action = self.experiment(4, 5, rejection="unfreeze-limit")
        self.assertGreater(action["verdict"]["deltaBytes"], 0)
        self.assertGreater(action["verdict"]["deltaFunctions"], 0)

    def test_seven_losses_abort_before_adaptation(self):
        self.experiment(7, 8, rejection="co-repair-limit")

    def test_window_uses_unique_pretrial_consumers_only(self):
        scope = {"a", "b", "c", "d"}
        self.assertEqual(policy.limits([*scope, *scope], {"a", "b", "sibling"}),
                         dict(maxUnfrozen=1, maxCoRepair=2))
        self.assertEqual(policy.limits(scope, {"sibling"}), dict(maxUnfrozen=0, maxCoRepair=0))
