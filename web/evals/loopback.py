"""Exercise graph scheduling with fixed HTTP replies, then audit the exported project out of process."""
import argparse
from collections import Counter
from pathlib import Path
import subprocess
import sys
import unittest

from receipts import WEB, artifacts, audit, digest, events, identity, metrics, pick, read, save
from offline_matrix import production
import toolchains

sys.path.insert(0, str(WEB / "tests"))
from graph_fixture import InterfaceFixture, JointFixture, SubtreeFixture
from test_m6_p2_scheduler import LoadTrapFixture


CASES = {
    "interface-unfreeze": ("interface_job", {}),
    "interface-adapt": ("interface_job", dict(adapt=True)),
    "subtree-boundary": ("subtree_job", {}),
    "subtree-anchor": ("regression_job", {}),
    "continuous-joint": ("joint_job", {}),
    "binding-joint": ("coupled_job", {}),
    "initialization-joint": ("joint_job", dict(variation="combined")),
    "header-joint": ("cross_job", {}),
    "startup-precheck": ("barrier_job", dict(recover_storage=True)),
}


class Fixture(InterfaceFixture, JointFixture, SubtreeFixture, LoadTrapFixture, unittest.TestCase):
    def check_path(self, name, actions, log):
        if name.startswith("interface-"):
            repair, = [a for a in actions if a["actionKind"] == "repair-interface"]
            self.assertEqual(repair["coRepairRounds"], 1)
            self.assertTrue(repair["probes"] and all(t["ok"] for t in repair["probes"]))
            changes = [e for e in log if e["event"] == "interfaceUnfrozen"]
            if name == "interface-unfreeze":
                event, = changes
                self.assertGreater(event["deltaBytes"], 0)
                self.assertGreater(event["deltaFunctions"], 0)
                self.assertEqual(event["functions"], repair["verdict"]["lost"])
                for key in event["functions"]:
                    self.assertTrue(any(e["line"] > event["line"] and e["event"] == "repair-ready" and
                                        any(key in g for g in e["clusters"]) for e in log))
            else:
                self.assertFalse(changes)
                self.assertEqual(repair["verdict"]["reason"], "restored-and-improved")
        elif name == "startup-precheck":
            preflight, = [e for e in log if e["event"] == "precheck"]
            problem, = preflight["findings"]
            self.assertEqual((problem["reason"], problem["distinctTraps"]), ("LOAD_TRAP_CONFLICT", 2))
            startup, = problem["consumers"]
            provider, = problem["affectedProviders"]
            wake, = [e for e in log if e["event"] == "evidence-ready"]
            self.assertEqual(set(wake["functions"]), {startup, provider})
            body, = [r for r in actions if r["actionKind"] == "repair-function" and r["outcome"] == "committed"]
            self.assertEqual(body["targetScope"], [provider])
            storage, = [r for r in actions if r["actionKind"] == "select-joint" and r["outcome"] == "committed"]
            self.assertLess(preflight["line"], wake["line"])
            self.assertLess(wake["line"], body["line"])
            self.assertLess(body["line"], storage["line"])
            self.assertEqual(body["snapshotSha256"], storage["sourceAndInterfaceSha256"])
        elif name.startswith("subtree-"):
            first, second = [r for r in actions if r["actionKind"] == "repair-subtree"]
            evidence = first["triggerEvidence"]
            self.assertGreater(evidence["originalInstructions"], 500)
            self.assertTrue(evidence["pairedPrefix"] and evidence["pairedSuffix"] and evidence["locks"])
            self.assertEqual(first["readSet"], second["readSet"])
            self.assertEqual((first["outcome"], second["outcome"]), ("rejected", "committed"))
            if name == "subtree-anchor":
                self.assertEqual(first["rejectionReason"], "anchor-code-or-reference-regression")
            self.assertTrue(second["trialQuality"]["exact"])
        else:
            trial, = [e for e in log if e["event"] == "joint-comparison"]
            arms = trial["arms"]
            best, = [r for r in arms if r.get("actionKey") == trial["selected"]]
            self.assertEqual(best["arm"], "combined")
            self.assertTrue(best["matched"] and best["dataCompatible"] and best["abiEqual"])
            self.assertEqual({r["base"] for r in arms}, {trial["base"]})
            controls = [r for r in arms if r["arm"] != "combined" and r["axis"] in (None, best["axis"])]
            self.assertEqual({r["arm"] for r in controls}, {"layout-only", "implementation-only"})
            self.assertTrue(all(not c["matched"] for c in controls))
            if name == "binding-joint":
                self.assertTrue(all(c["rank"] <= trial["before"] for c in controls))
            if name == "continuous-joint":
                for r in (*controls, best):
                    obj, = r["orders"]["emission"].values()
                    section, = obj["sections"]
                    self.assertEqual(len(section["functions"]), 2)

    def benchmark(self, name):
        method, options = CASES[name]
        work, _ = getattr(self, method)(**options)
        log = events(work)
        actions = [e for e in log if e["event"] == "action"]
        self.check_path(name, actions, log)
        report = read(work / "report.json")
        stats = metrics(work)
        self.assertEqual(stats["modelCalls"], len(self.sent))
        self.assertEqual(sum(a["actualCost"]["modelCalls"] for a in actions), len(self.sent))
        original = work / "original.so"
        self.assertEqual(digest(original), digest(self.path))
        project = audit(original, work, work / "dependencies")["project"]
        self.assertTrue(project["accepted"] and project["independent"]["exact"])
        self.assertTrue(project["independent"]["boundariesConfirmed"] and report["boundaries"]["wholeLibrary"])
        self.assertEqual(project["sha256"], report["comparison"]["candidateSha"])
        self.assertEqual(project["exactObjects"], project["total"])
        requests = [dict(action=r["action"], phase=r["phase"], anchors=len(r.get("provenIdiomAnchors", ())),
                         atlasPages=len(r.get("atlasResults", ())),
                         estimatedInputTokens=r.get("budget", {}).get("estimatedInputTokens"),
                         requestSha256=identity(r)) for r in self.sent]
        if name.startswith("subtree-"):
            first = next(r for r in requests if r["action"] == "repair-subtree")
            self.assertTrue(2000 <= first["estimatedInputTokens"] <= 5000)
        trace = []
        for row in log:
            if row["event"] in ("joint-comparison", "interfaceUnfrozen", "freeze", "repair-ready", "repair-selected",
                                "precheck", "evidence-ready"):
                trace.append(row)
            if row["event"] == "action":
                # The joint comparison carries the full result once per arm.
                trace.append({k: v for k, v in row.items() if k != "comparison"})
        attempts = []
        for turn in range(1, report["selectedAttempt"] + 1):
            folder = work / f"attempt-{turn}"
            checked = read(folder / "verify.json")
            attempts.append(dict(turn=turn, frozen=read(folder / "source-map.json")["frozen"],
                **pick(checked, "candidateSha", "score", "instructions", "originalInstructions",
                       "abiEqual", "differenceGroups")))
        return dict(case=name, originalSha256=digest(original), selectedAttempt=report["selectedAttempt"],
                    artifacts=artifacts(work), metrics=stats, loopbackRequests=requests, attempts=attempts,
                    actionCounts=dict(Counter(e["actionKind"] for e in actions)), trace=trace, external=project)


def collect():
    revision = identity(production())
    rows = []
    for name in CASES:
        fixture = Fixture()
        try:
            fixture.setUp()
            row = fixture.benchmark(name)
            rows.append(row)
            print(name, len(row["loopbackRequests"]), row["external"]["independent"]["matchedInstructions"],
                  flush=True)
        finally:
            fixture.doCleanups()
    if revision != identity(production()):
        raise ValueError("source changed during loopback run")
    return dict(schema=1, mode="fixed-loopback-http", scheduler="graph", host="127.0.0.1",
                decompiler=False, externalModelCalls=0, syntheticUsagePerReply=dict(input=100, output=7, cached=20),
                modulesSha256=identity(production()), fixtures={n: digest(WEB / "tests" / n)
                    for n in ("graph_fixture.py", "test_m6_p1_graph.py", "test_m6_p2_scheduler.py")},
                compiler=subprocess.check_output([toolchains.host_clang(), "--version"], text=True).splitlines()[0],
                zig=subprocess.check_output([toolchains.ZIG, "version"], text=True).strip(),
                totals=dict(cases=len(rows), passed=len(rows), requests=sum(len(r["loopbackRequests"]) for r in rows)),
                cases=rows)


def repeat(first, second):
    """Compare inputs, actual request messages, each compiled snapshot and the external receipt."""
    fields = ("case", "originalSha256", "loopbackRequests", "attempts", "selectedAttempt", "actionCounts")
    if any(first[k] != second[k] for k in ("modulesSha256", "fixtures", "compiler", "zig", "totals")):
        raise ValueError("different loopback protocol")
    confirmation = []
    for a, b in zip(first["cases"], second["cases"], strict=True):
        if (any(a[k] != b[k] for k in fields)
                or a["external"]["sha256"] != b["external"]["sha256"]
                or a["external"]["independent"] != b["external"]["independent"]):
            raise ValueError("non-reproducible loopback " + a["case"])
        confirmation.append(dict(case=b["case"], inputsAndOutputsSha256=identity(pick(b, *fields)),
            artifacts=b["artifacts"], independent=b["external"]["independent"]))
    return dict(first, repeat=dict(fields=list(fields), totals=second["totals"], cases=confirmation))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--repeat", action="store_true", help="re-run every case and check deterministic results")
    args = parser.parse_args()
    first = collect()
    save(args.out, repeat(first, collect()) if args.repeat else first)
