"""Reconcile the two layout formats produced by real temporary isolation runs."""
from copy import deepcopy
from hashlib import sha256
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from graph_fixture import Loopback
import test_boundaries
import dependency_graph
import elf_verify
import project_layout
from stage_runtime import read_json, write_json
from synthesis import co_repair, shared_causes, trial_build
from verifier import consumers


class NestedLayouts(unittest.TestCase):
    setUp = test_boundaries.Delivery.setUp
    prepare_cpp = test_boundaries.Delivery.prepare_cpp

    def fixture(self, *, aliases=False, name="p", extra=""):
        from synthesis import precheck
        record = "struct Slot { int left; int right; };"
        wrong = "struct Slot { unsigned left; unsigned right; };"
        form = "Slot value;"
        if aliases:
            wrong = "struct Slot { typedef unsigned Scalar; Scalar left; Scalar right; };"
            record = "struct Slot { using Scalar = int; Scalar left; Scalar right; };"
            form = "using Cell=Slot; Cell value;"
        truth = f"""
namespace ns {{struct Frame {{ {record} {form} }};}}
extern "C" int read_it(ns::Frame *{name}){{{extra} return {name}->value.right;}}
extern "C" int read_left(ns::Frame *{name}){{{extra} return {name}->value.left < 0;}}
extern "C" int direct(ns::Frame::Slot *{name}){{{extra} return {name}->left;}}
"""
        self.prepare_cpp(truth, truth.replace(record, wrong), flags=["-g", "-fstandalone-debug"])
        plan = self.info["translationUnits"]
        tu, = plan
        original, = elf_verify.inspect(self.original)["translationUnits"]
        tu["cuOffset"] = original["cuOffset"]
        units, raw = self.info["units"], project_layout.draft(self.source)
        profile = read_json(self.source / "toolchain.json")
        facts = consumers.scan(self.source, raw, profile, units, plan)
        graph = dependency_graph.build(self.original, self.info, profile=profile)
        rows = {r["key"]: r for r in self.report["units"]}
        job = SimpleNamespace(work=self.work, info=self.info, original=self.original, units=units, raw=raw,
                              project=plan, graph=graph, facts=facts, rows=rows, prior=self.source, runner=self.runner,
                              frozen={k for k, r in rows.items() if r.get("object_exact")}, state=self.state,
                              linked=[], built=profile, config=trial_build.configuration(profile))
        issues = precheck.diagnose(job)
        self.assertEqual({v.get("reason") for v in issues}, {"RECORD_LAYOUT_CONFLICT"})
        self.assertEqual({v["type"] for v in issues}, {"ns::Frame", "ns::Frame::Slot"})
        self.assertEqual({v["conflict"] for v in issues}, {"ns::Frame::Slot"})
        group, = shared_causes.aggregate(job, issues)
        self.assertEqual(group["record"]["qualified"], "ns::Frame::Slot")
        self.assertEqual(set(group["closure"]), set(rows))
        self.assertEqual(job.frozen, {"read_it", "direct"})
        return job, group, record

    def verify(self, **options):
        job, group, record = self.fixture(**options)
        # The old unsigned fields have exactly the right size and offsets.
        # The CIndex/DWARF join must still reject them.
        before = trial_build.measured(self.original, self.source, job.units)
        with self.assertRaisesRegex(ValueError, "unresolved nested field"):
            co_repair._repaired(job, group, job.raw, self.source, before, {})
        source = co_repair._replace_record(job, group["record"], record)
        action = SimpleNamespace(details={})
        co_repair._probe(job, group, source, action)
        probe, = action.details["probes"]
        self.assertTrue(probe["ok"])
        self.assertEqual({v["name"] for v in probe["checks"] if v["kind"] == "sizeof"},
                         {"ns::Frame", "ns::Frame::Slot"})
        out = self.work / "trial"
        out.mkdir()
        project_layout.materialize(out, source, job.project)
        logs = self.runner.build_files(out, "", "-O2", "c++", profile=job.built, project=job.project)
        self.assertEqual(logs[-1]["code"], 0, logs[-1])
        after = trial_build.measured(self.original, out, job.units)
        co_repair._repaired(job, group, source, out, after, {})
        self.assertFalse(before["exact"])
        self.assertTrue(after["exact"] and after["abiEqual"] and after["dataChecks"]["compatible"])
        self.assertTrue(all(r["object_exact"] for r in after["units"]))
        self.assertEqual(project_layout.draft(self.source), job.raw)

    def test_outer_and_direct_parameter_map_to_one_inner_repair(self):
        self.verify()

    def test_alias_rename_and_extra_declarations_preserve_the_same_checks(self):
        self.verify(aliases=True, name="frame", extra="int unused;")

    def test_incomplete_or_contradictory_witnesses_fail_closed(self):
        job, group, _ = self.fixture()
        for change in ("missing", "stale", "inconsistent", "unknown-width"):
            with self.subTest(change=change):
                altered = deepcopy(group)
                witness = next(e for e in altered["evidence"] if e["type"] == "ns::Frame")
                debug = witness["dwarfLayouts"]
                if change == "missing":
                    del debug[witness["conflict"]]
                elif change == "stale":
                    cu, die, shape = debug[witness["conflict"]]
                    debug[witness["conflict"]] = (cu, die + 1, shape)
                elif change == "inconsistent":
                    witness["minimum"] = debug[witness["type"]][2][0] + 1
                else:
                    cu, die, (size, align, fields) = debug[witness["conflict"]]
                    invalid = [(name, offset, None, code) for name, offset, _, code in fields]
                    debug[witness["conflict"]] = (cu, die, (size, align, invalid))
                with self.assertRaises(ValueError):
                    shared_causes.requirements(job, altered, group["record"])


class PrecheckRecovery(Loopback, unittest.TestCase):
    def test_draft_stall_reaches_one_nested_repair_and_independent_rebuild(self):
        from evals.refine import DraftRunner
        from workbench import Workspace

        correct = "struct Slot { int left; int right; };"
        wrong = "struct Slot { unsigned left; unsigned right; };"
        record = "namespace ns {struct Frame { " + correct + " Slot value; };}"
        sig = {n: 'extern "C" int ' + n + '(ns::Frame *p)' for n in ("read_it", "read_left")}
        sig["direct"] = 'extern "C" int direct(ns::Frame::Slot *p)'
        expressions = dict(read_it="value.right", read_left="value.left < 0", direct="left")
        bodies = {k: sig[k] + "{return p->" + expr + ";}" for k, expr in expressions.items()}
        source = "\n".join(bodies.values())
        self.compile(record + "\n" + source)
        self.pin()

        def reply(request):
            if request["action"] == "repair-interface":
                return dict(source=correct)
            if request["action"] == "repair-functions":
                return dict(source=bodies[request["functions"][0]["name"]], alternatives=[], hypothesis="retain body")
            raise ValueError(request["action"])

        self.serve(reply)
        info = elf_verify.inspect(self.path)
        plan = info["translationUnits"]
        tu, = plan
        tu["headerText"] = record.replace(correct, wrong) + "\n" + ";\n".join(sig.values()) + ";\n"
        draft = self.root / "synthetic"
        draft.mkdir()
        project_layout.materialize(draft, project_layout.snapshot(plan, [source]), plan)
        write_json(draft / "units.json", [r.get("key", r["name"]) for r in info["units"]])
        ws = Workspace(self.path.parent, self.root / "job")
        runner = DraftRunner(ws)
        self.addCleanup(runner.lock.close)
        runner.headers, runner.draft = "snapshot", draft
        runner.from_archive, runner.archive_digest = False, None
        ws.create_batch(dict(name="synthetic", start=True, libs=list(ws.library.paths)))
        with patch("forensics.stages.KUNA", self.root / "no-decompiler"):
            runner.work(until_empty=True)
        job, = ws.store.summaries()
        self.assertFalse(self.errors)
        self.assertEqual(job["state"], "passed", job["reason"])
        request, = [r for r in self.sent if r["action"] == "repair-interface"]
        self.assertEqual(request["editableRecord"]["type"], "ns::Frame::Slot")
        self.assertEqual(request["previous"], wrong)
        work = runner.root / job["id"]
        events = [json.loads(line) for line in (work / "schedule.jsonl").read_text().splitlines()]
        observed, = [e for e in events if e.get("actionKind") == "isolation-precheck"]
        fix, = [e for e in events if e.get("actionKind") == "repair-interface"]
        self.assertLess(events.index(observed), events.index(fix))
        self.assertEqual(observed["newEvidence"], 2)
        self.assertEqual(fix["outcome"], "selected")
        observations = dependency_graph.read(work)["observations"]
        commit, = [o for o in observations if o["kind"] == "interface-commit"]
        verified, = [o for o in observations if o["kind"] == "verified" and o["turn"] == fix["turn"]]
        self.assertLess(verified["revision"], commit["revision"])
        proof = work / f"attempt-{fix['turn']}/verify.json"
        self.assertEqual(commit["evidenceRef"], dict(artifact=str(proof.relative_to(work)),
                         sha256=sha256(proof.read_bytes()).hexdigest(), actionKey=fix["actionKey"]))
        self.assertEqual(commit["decision"], fix["verdict"])
        self.assertEqual(commit["removed"], [])
        self.assertFalse(any(e["event"] == "interfaceUnfrozen" for e in events))
        self.assertEqual({e["type"] for e in fix["triggerEvidence"]["evidence"]}, {"ns::Frame", "ns::Frame::Slot"})
        self.assertEqual(fix["initialLosses"], [])
        probe, = fix["probes"]
        self.assertTrue(probe["ok"])
        self.assertFalse(list(work.glob("precheck-*")))
        self.assertTrue(read_json(work / "clean/independent.json")["exact"])
        boundaries = read_json(work / "delivery/boundaries.json")
        self.assertEqual(boundaries["exact"], 3)
        self.assertFalse(boundaries["replay"]["network"])
