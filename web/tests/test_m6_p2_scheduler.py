"""Real serial graph transactions, sibling cache checks and negative isolation evidence."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from graph_fixture import Loopback
import dependency_graph
from executor import Runner
import elf_verify
import project_layout
import run_metrics
from stage_runtime import read_json, write_json
from synthesis import graph_objects, trial_build, versions
from synthesis.action_ledger import Ledger
import toolchains
from verifier import consumers


class Schedule(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory())).resolve()
        run_metrics.begin(self.work)
        (self.work / "schedule.jsonl").touch()

    def test_action_version_covers_evidence_source_config_compiler_and_dependencies(self):
        def attempt(*, evidence="err", header=b"decl", compiler="a", flags="-O2", dep="v1", body=b"x"):
            files = {"include/s.h": header, "src/test.c": body}
            ledger = Ledger(self.work, 2, compiler, dict(flags=[flags], ldflags=[]), dict(lib=dep))
            with ledger.action("repair-function", ["key"], evidence, files) as action:
                return bool(action)
        self.assertTrue(attempt())
        self.assertFalse(attempt())
        for variation in (dict(evidence="new"), dict(header=b"changed"), dict(compiler="b"),
                          dict(flags="-O0"), dict(dep="v2"), dict(body=b"y")):
            self.assertTrue(attempt(**variation))
            self.assertFalse(attempt(**variation))
        rows = list(run_metrics._rows(self.work / "schedule.jsonl"))
        self.assertEqual(len({r["actionKey"] for r in rows}), 7)
        self.assertTrue(all({"ruleVersion", "actionKind", "triggerEvidence", "readSet", "writeSet",
                         "verificationScope", "estimatedCost", "actualCost", "outcome", "rejectionReason"}
                            <= r.keys() for r in rows))

    def test_real_two_hop_header_invalidates_consumers_keeps_only_verified_sibling(self):
        runner = Runner.__new__(Runner)
        runner.root = self.work
        profile = dict(toolchains.HOST, flagsKnown=True)
        prior = self.work / "attempt-1"
        prior.mkdir()
        common = {"include/low.h": b"#pragma once\nstruct Data { int a; int tail; };\n",
                  "include/mid.h": b'#pragma once\n#include "low.h"\nstatic inline int read(const struct Data *p)'
                                   b'{ return p->tail; }\n'}
        plan = [dict(language="c", object=f"unit_0{i}.o", source=f"src/task{i}.c", header=f"include/task{i}.h",
                     headerText='#include "mid.h"\n' if i != 2 else "#pragma once\n", flags=[], addresses=[],
                     extraHeaders={k:v.decode() for k,v in common.items()} if i != 2 else {}, cuOffset=None) for i in range(3)]
        base = project_layout.snapshot(plan, ["int mid(struct Data *p){return read(p);}",
                            "int outer(struct Data *p){return read(p)*3;}", "int other(int v){return v-1;}"])
        project_layout.materialize(prior, base, plan)
        flags = ["-O2", "-fPIC"]
        logs = runner.build_files(prior, "", "-O2", profile=profile, flags=flags, project=plan, metrics_dir=self.work)
        self.assertEqual(logs[-1]["code"], 0, logs)
        original = prior / "candidate.so"
        units = elf_verify.inspect(original)["units"]
        for tu, name in zip(plan, ("mid", "outer", "other"), strict=True):
            tu["addresses"] = [u["address"] for u in units if u["name"] == name]
        project_layout.materialize(prior, base, plan)
        write_json(prior / "units.json", ["mid", "outer", "other"])
        receipt = versions.compiled(self.work, prior)
        self.assertIn("include/low.h", receipt["dependencies"]["src/task1.c"]["local"])
        settings = trial_build.configuration(read_json(prior / "toolchain.json"))
        graph = dependency_graph.build(original, dict(elf_verify.inspect(original), translationUnits=plan), profile=profile)
        facts = consumers.scan(prior, base, profile, units, plan)
        checks, _ = graph_objects.audit(original, prior, graph, units, receipt["selected"], {})
        self.assertEqual({c["status"] for c in checks.values()}, {"OBJECT_PROVEN"})
        anchors = graph_objects.Anchors(self.work, graph)
        mapping = {k: dict(file=v["file"], sha256=receipt["files"][v["file"]], span=[0, len(base[v["file"]])])
                   for k, v in checks.items()}
        anchors.refresh("before", checks, mapping, base, receipt["files"], "cfg", receipt["objects"])
        trial = dict(base)
        trial["include/low.h"] = b"#pragma once\nstruct Data { long a; int tail; };\n"
        scope = trial_build.affected(plan, graph, facts, receipt, base, trial, settings, settings)
        self.assertEqual(scope["translationUnits"], ["src/task0.c", "src/task1.c"])
        self.assertEqual(scope["reused"], ["src/task2.c"])
        layout = dict(unitFlags={"unit_02.o": ["-fno-omit-frame-pointer"]})
        changed = dict(settings, layout=layout)
        flags_only = trial_build.affected(plan, graph, facts, receipt, base, base, settings, changed)
        self.assertEqual(flags_only["translationUnits"], ["src/task2.c"])
        link_only = trial_build.affected(plan, graph, facts, receipt, base, base, settings,
                                         dict(settings, ldflags=["--hash-style=sysv"]))
        self.assertEqual(link_only["translationUnits"], [])
        target = self.work / "trial"
        project_layout.materialize(target, trial, plan)
        args = (runner, dict(profile=profile), self.work, prior, target,
                dict(translationUnits=plan, soname="", dependencies=[]), trial, settings, [], receipt, scope)
        with patch.object(runner, "build_files", wraps=runner.build_files) as build:
            logs = trial_build.rebuild(*args, phase="repair")
            self.assertEqual(logs[-1]["code"], 0, logs)
            self.assertEqual([call.kwargs.get("target_object") for call in build.call_args_list],
                             ["unit_00.o", "unit_01.o", None])
        verified, _ = graph_objects.audit(original, target, graph, units, receipt["selected"], {})
        self.assertEqual({k for k, r in verified.items() if r["status"] == "REPAIR"}, {"mid", "outer"})
        write_json(target / "units.json", receipt["selected"])
        current = versions.compiled(self.work, target)
        self.assertEqual({k for k, v in current["objects"].items() if receipt["objects"][k] != v},
                         {"src/task0.c", "src/task1.c"})
        anchors.refresh("after", verified, mapping, trial, project_layout.versions(trial), "cfg",
                        {t["source"]: versions.version(target / t["object"]) for t in plan})
        self.assertEqual(set(anchors.items), {"other"})
        self.assertTrue(any({"mid", "outer"} <= set(r.get("proofs", {}))
                            for r in run_metrics._rows(self.work / "schedule.jsonl")))
        with self.assertRaisesRegex(ValueError, "compiler options"):
            trial_build.rebuild(*args[:7], changed, *args[8:], phase="repair")
        (prior / "unit_02.o").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "stale"):
            trial_build.rebuild(*args, phase="repair")


class LoadTrapFixture(Loopback):
    def barrier_job(self, *, recover_storage=False):
        head = 'extern "C" int produce(int n);\n'
        hook = '__attribute__((constructor)) static void initialize()'
        stable = 'extern "C" int stable()'
        real = {"_ZL10initializev": hook + "{produce(1);}", "stable": stable + "{return 9;}"}
        self.compile(head + "\n".join(real.values()) + "\nint value=produce(2);")
        self.pin()

        repaired = False

        def reply(request):
            nonlocal repaired
            action = request["action"]
            if action == "interface":
                return dict(source=head + hook + ";\n" + stable + ";\nint value=produce(5);")
            if action == "definitions":
                return dict(definitions=[dict(symbol=r["name"], source=real[r["name"]].replace("(1)", "(6)"))
                                         for r in request["functions"]])
            if action == "repair-cluster":
                value = "produce(2)" if recover_storage and repaired else "produce(5)"
                return dict(edits=[dict(id=x["id"], source=value) for x in request["editableDefinitions"]])
            if action == "repair-functions":
                key = request["functions"][0]["name"]
                repaired = any(item["reason"] == "LOAD_TRAP_CONFLICT" and key in item["affectedProviders"]
                               for item in request.get("isolationFeedback", ()))
                return dict(source=real[key] if repaired else request["previous"],
                            hypothesis="repair the identified constructor", alternatives=[])
            raise ValueError(action)

        self.serve(reply)
        return self.execute(passed=recover_storage)


class SerialLoop(LoadTrapFixture, unittest.TestCase):
    def test_object_benefit_cannot_break_sibling_and_precheck_wakes_provider(self):
        signature = '__attribute__((visibility("hidden"))) int base(int x)'
        helper = signature + " {return x+1;}"
        original = "int next(int x){return x+9;}"
        self.compile(helper + "\n" + original, language="c", debug="lines")
        self.pin()
        def reply(request):
            if request["phase"] == "interface":
                return dict(source=signature + ";\nint next(int x);")
            if request["phase"] == "repair":
                return dict(hypothesis="restore hidden provider", source=helper, alternatives=[])
            symbol = request["functions"][0]["name"]
            body = signature + " {return x+9;}" if symbol == "base" else "int next(int x){return base(x);}"
            return dict(definitions=[dict(symbol=symbol, source=body)])
        self.serve(reply)
        with patch("function_repair.ThreadPoolExecutor", side_effect=AssertionError("flat graph repair")):
            work, events = self.execute(passed=False)
        self.assertTrue(any(r["event"] == "frozen" and r["functions"] == ["next"]
                            and r["diagnostic"]["objectImproved"] and r["diagnostic"]["target"] == "base"
                            for r in events), events[-5:])
        self.assertFalse((work / "attempt-2").exists())
        graph = dependency_graph.read(work)
        row, = [e for e in graph["observations"] if e["kind"] == "precheck"]
        issue, = row["findings"]
        self.assertEqual(issue["reason"], "ISOLATION_OBJECT_CHANGED", issue)
        self.assertEqual(issue["consumers"], ["next"])
        self.assertEqual(issue["affectedProviders"], ["base"])
        self.assertIn("base", issue["traps"])
        self.assertTrue(any(e["event"] == "evidence-ready" and e["functions"] == ["base"] for e in events))
        self.assertEqual(len([r for r in self.sent if r["phase"] == "repair"]), 2)
        self.assertTrue(self.sent[-1]["isolationFeedback"])
        self.assertFalse(list(work.glob("precheck-*")))
        self.assertEqual(read_json(work / "report.json")["selectedAttempt"], 1)
        self.assertEqual(read_json(work / "delivery/boundaries.json")["exact"], 0)
        self.assertFalse((work / "attempt-1/boundaries.json").exists())
        actions = [e for e in events if e["event"] == "action"]
        self.assertEqual(sum(a["actualCost"]["modelCalls"] for a in actions), len(self.sent))
        self.assertTrue(all(len(r["sha256"]) == 64 for a in actions for r in a["readSet"]))

    def test_duplicate_load_trap_wakes_constructor_without_claiming_an_unrecovered_initializer(self):
        work, events = self.barrier_job()
        observed, resolved = [e for e in events if e["event"] == "precheck"]
        issue, = observed["findings"]
        self.assertEqual(issue["reason"], "LOAD_TRAP_CONFLICT")
        self.assertEqual(issue["distinctTraps"], 2)
        self.assertEqual(len({tuple(s["target"]) for s in issue["slots"] if s["pureTrap"]}), 2)
        provider, = issue["affectedProviders"]
        self.assertEqual(provider, "_ZL10initializev")
        startup, = issue["consumers"]
        self.assertTrue(startup.startswith("_GLOBAL__sub_I_"))
        ready, = [e for e in events if e["event"] == "evidence-ready"]
        self.assertEqual(set(ready["functions"]), {provider, startup})
        attempts = [r for r in self.sent if r["action"] == "repair-functions"]
        self.assertEqual(len(attempts), 2)
        self.assertFalse(attempts[0].get("isolationFeedback"))
        self.assertEqual(attempts[1]["isolationFeedback"], [issue])
        self.assertEqual(resolved["findings"], [])
        for action in (e for e in events if e.get("actionKind") == "isolation-precheck"):
            cost = action["actualCost"]
            self.assertGreater(cost["replayTrials"], 0)
            self.assertEqual(cost["compiledUnits"], cost["replayTrials"])
            self.assertEqual(cost["successfulLinks"], cost["replayTrials"])
            self.assertEqual(cost["failedActions"], 0)
        self.assertFalse(list(work.glob("precheck-*")))
        self.assertEqual(read_json(work / "report.json")["status"], "partial")
        receipt = read_json(work / "delivery/boundaries.json")
        self.assertEqual((receipt["exact"], receipt["total"]), (2, 3))
        self.assertFalse(receipt["wholeLibrary"] or receipt["replay"]["network"])
