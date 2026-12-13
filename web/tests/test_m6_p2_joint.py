"""Independent layout and implementation experiments on one complete compiler snapshot."""
import unittest

import graph_fixture
import dependency_graph
import layout_align
import project_layout
import scheduler
from stage_runtime import read_json


def one(events, kind):
    event, = [v for v in events if v.get("actionKind") == kind]
    return event


class Joint(graph_fixture.JointFixture, unittest.TestCase):
    def compare(self, result):
        work, events = result
        before = read_json(work / "attempt-1/verify.json")
        after = read_json(work / "attempt-2/verify.json")
        old, new = [project_layout.draft(work / f"attempt-{i}") for i in (1, 2)]
        compare, = [r for r in events if r["event"] == "joint-comparison"]
        layout, implementation, combined = compare["arms"]
        self.assertEqual([r["arm"] for r in compare["arms"]], ["layout-only", "implementation-only", "combined"])
        self.assertEqual(compare["before"], before["score"])
        self.assertEqual({r["base"] for r in compare["arms"]}, {compare["base"]})
        self.assertEqual(layout["snapshotSha256"], project_layout.fingerprint(old))
        self.assertEqual(implementation["snapshotSha256"], combined["snapshotSha256"])
        self.assertEqual(combined["snapshotSha256"], project_layout.fingerprint(new))
        self.assertEqual(layout["configurationSha256"], combined["configurationSha256"])
        self.assertNotEqual(layout["configurationSha256"], implementation["configurationSha256"])
        self.assertEqual(layout["orders"]["emission"], before["orders"]["emission"])
        self.assertEqual(combined["orders"]["emission"], after["orders"]["emission"])
        self.assertEqual(layout["scope"]["translationUnits"], [])
        self.assertTrue(layout["scope"]["reused"])
        self.assertEqual(combined["scope"]["reused"], [])
        self.assertFalse(layout["matched"])
        self.assertFalse(implementation["matched"])
        self.assertTrue(combined["matched"])
        self.assertTrue(combined["abiEqual"] and combined["dataCompatible"])
        self.assertEqual(combined["candidateSha256"], after["candidateSha"])
        self.assertEqual(combined["rank"], after["score"])
        self.assertEqual(compare["selected"], combined["actionKey"])
        observed, = [r for r in dependency_graph.read(work)["observations"] if r["kind"] == "joint-comparison"]
        self.assertEqual(observed["selected"], compare["selected"])
        self.assertEqual(read_json(work / "attempt-2/repair.json")["jointComparison"]["selected"], compare["selected"])
        self.assertFalse((work / "attempt-3").exists())
        for arm in compare["arms"]:
            e = one(events, "joint-" + arm["arm"])
            self.assertEqual(e["actionKey"], arm["actionKey"])
            self.assertEqual(e["actualCost"]["linkTrials"], 1)
            self.assertEqual(e["actualCost"]["compileTrials"], int(arm is not layout))
            self.assertEqual(e["readSet"], one(events, "repair-cluster")["readSet"])
            self.assertEqual(arm["orders"]["generation"], before["orders"]["generation"])
            self.assertEqual(arm["orders"]["linkInputs"], before["orders"]["linkInputs"])
            self.assertEqual(arm["orders"]["definitions"], before["orders"]["definitions"])
            self.assertEqual(set(arm["orders"]["linkedFunctions"]), set(before["orders"]["linkedFunctions"]))
            self.assertIn("loadedData", arm["differenceGroups"])
        self.assertEqual(one(events, "select-joint")["outcome"], "committed")
        self.assertEqual(one(events, "repair-cluster")["actualCost"]["modelCalls"], 1)
        return work, before, after, compare

    def continuous(self, **options):
        work, before, after, result = self.compare(self.joint_job(**options))
        layout, implementation, combined = result["arms"]
        self.assertEqual(implementation["objects"], 2)
        self.assertEqual(implementation["instructions"], 0)
        self.assertEqual(layout["objects"], 0)
        self.assertEqual(combined["instructions"], before["originalInstructions"])
        for arm in result["arms"]:
            obj, = arm["orders"]["emission"].values()
            section, = obj["sections"]
            self.assertEqual(section["name"], ".text")
            self.assertEqual(section["functions"], ["alpha", "beta"])
        settings = read_json(work / "attempt-2/repair-build.json")
        self.assertNotIn("-ffunction-sections", settings["flags"])
        self.assertNotIn("unitFlags", settings["layout"])
        self.assertIn("--hash-style=sysv", settings["ldflags"])
        self.assertEqual(after["differenceGroups"]["ordinary"]["differentInstructions"], 0)

    def test_one_continuous_section_only_combined_matches(self):
        self.continuous()

    def test_type_alias(self):
        self.continuous(variation="alias")

    def test_renamed_parameter(self):
        self.continuous(variation="rename")

    def test_irrelevant_local_declaration(self):
        self.continuous(variation="local")

    def test_template_instantiation_binds_the_physical_body(self):
        self.continuous(variation="template")
        req, = [r for r in self.sent if r["phase"] == "cluster"]
        origin, = req["inlineConstraints"]
        self.assertTrue(origin["templateArguments"])
        edit, = req["editableDefinitions"]
        self.assertEqual(edit["owners"][0]["symbol"], origin["linkage"])

    def test_shared_body_and_its_initialization_effect_change_together(self):
        _, before, after, result = self.compare(self.joint_job(variation="combined"))
        self.assertEqual(result["proposal"]["kind"], "shared-initialization")
        req, = [r for r in self.sent if r["phase"] == "cluster"]
        self.assertEqual({v["kind"] for v in req["editableDefinitions"]}, {"initializer", "body"})
        self.assertEqual(len(req["functions"]), 3)
        self.assertEqual(before["differenceGroups"]["initialization"]["objectExact"], 0)
        self.assertEqual(after["differenceGroups"]["initialization"]["objectExact"], 1)

    def test_cross_tu_shared_header_is_one_write(self):
        work, _, _, result = self.compare(self.cross_job())
        layout, implementation, both = result["arms"]
        self.assertEqual(len(layout["scope"]["reused"]), 2)
        self.assertEqual(len(both["scope"]["translationUnits"]), 2)
        request, = [r for r in self.sent if r["action"] == "repair-cluster"]
        edit, = request["editableDefinitions"]
        self.assertEqual(len(edit["owners"]), 2)
        self.assertEqual(len(request["inlineConstraints"]), 2)
        old, new = [project_layout.draft(work / f"attempt-{i}") for i in (1, 2)]
        self.assertEqual([k for k in old if old[k] != new[k]], [edit["file"]])
        self.assertIn(edit["file"], {k for k in new if k.endswith(".hpp")})

    def test_no_improvement_either_way_until_new_binding_and_body_are_joint(self):
        work, events = self.coupled_job()
        comparison, = [e for e in events if e["event"] == "joint-comparison"]
        arms = {r["arm"]: r for r in comparison["arms"] if r["axis"] in ("tu-import-binding", None)}
        for key in ("layout-only", "implementation-only"):
            self.assertFalse(arms[key]["acceptable"])
            self.assertLessEqual(arms[key]["rank"], comparison["before"])
        self.assertEqual(comparison["selected"], arms["combined"]["actionKey"])
        self.assertTrue(arms["combined"]["matched"])
        self.assertEqual(arms["combined"]["scope"]["frozen"], ["stable"])
        requested = [[f["name"] for f in r["functions"]] for r in self.sent if r["phase"] == "definitions"]
        self.assertEqual(arms["combined"]["orders"]["generation"], requested)
        self.assertEqual(arms["combined"]["orders"]["linkedFunctions"], ["alpha", "beta", "stable"])
        opts = read_json(work / "attempt-2/repair-build.json")
        flags, = opts["layout"]["unitFlags"].values()
        self.assertEqual(flags, ["-fno-plt"])
        self.assertEqual(read_json(work / "report.json")["selectedAttempt"], 2)

    def test_compiler_alignment_preserves_input_section(self):
        work, events = self.joint_job(align=True)
        comparison, = [e for e in events if e["event"] == "joint-comparison"]
        selected, = [a for a in comparison["arms"] if a["actionKey"] == comparison["selected"]]
        self.assertEqual((selected["arm"], selected["axis"]), ("combined", "function-alignment"))
        self.assertEqual(sum(r.get("matched", False) for r in comparison["arms"]), 1)
        obj, = selected["orders"]["emission"].values()
        self.assertEqual(len(obj["sections"]), 1)
        self.assertIn("-falign-functions=32", read_json(work / "attempt-2/repair-build.json")["flags"])

    def test_initialization_entry_is_read_only_and_storage_consumers_rechecked(self):
        _, before, after, result = self.compare(self.joint_job(startup=True))
        req, = [r for r in self.sent if r["action"] == "repair-cluster"]
        edit, = req["editableDefinitions"]
        self.assertEqual(edit["kind"], "initializer")
        self.assertEqual(edit["previous"], "adjust(15u)")
        self.assertTrue({"expected", "observed", "witnesses"} <= req["tables"].keys())
        self.assertEqual(result["proposal"]["kind"], "static-initialization")
        self.assertEqual(before["differenceGroups"]["ordinary"]["objectExact"], 2)
        self.assertEqual(result["arms"][-1]["scope"]["frozen"], ["alpha", "beta"])
        for row in (before, after, *result["arms"]):
            groups = row["differenceGroups"]
            self.assertEqual(groups["initialization"]["functions"], 1)
            self.assertEqual(sum(groups[k]["matchedInstructions"] for k in
                                 ("initialization", "ordinary", "runtimeAndUnassigned")), row["instructions"])
            self.assertEqual(sum(groups[k]["originalInstructions"] for k in
                                 ("initialization", "ordinary", "runtimeAndUnassigned")), row["originalInstructions"])
        layout = result["arms"][0]["differenceGroups"]
        self.assertEqual(layout["initialization"]["differentInstructions"], 1)
        self.assertEqual(layout["ordinary"]["differentInstructions"], 0)
        self.assertEqual(after["differenceGroups"]["initialization"]["differentInstructions"], 0)

    def test_shared_plt_sites_and_loaded_sections_tracked_separately(self):
        _, _, after, result = self.compare(self.joint_job(calls=True))
        impl = result["arms"][1]["differenceGroups"]
        self.assertEqual(impl["sharedCalls"]["differentSites"], 2)
        refs = impl["sharedCalls"]["differences"]["invoke"]
        self.assertTrue(all(r["relocation"]["equal"] for r in refs))
        self.assertTrue(all("linked-displacement-or-address" in r["issues"] for r in refs))
        self.assertTrue(impl["loadedData"]["differences"])
        self.assertEqual(after["differenceGroups"]["sharedCalls"]["differentSites"], 0)
        self.assertEqual(after["differenceGroups"]["loadedData"]["differences"], {})

    def test_old_function_must_not_be_unfrozen_by_implementation(self):
        work, events = self.joint_job(bad="regression")
        trial = one(events, "joint-implementation-only")
        self.assertEqual(trial["rejectionReason"]["brokenFrozen"], ["stable"])
        self.assertFalse((work / "attempt-2").exists())
        self.assertFalse(any(e["event"] == "interfaceUnfrozen" for e in events))

    def test_stale_cluster_response(self):
        work, events = self.joint_job(bad="version")
        self.assertEqual(one(events, "repair-cluster")["rejectionReason"], "missing-duplicate-or-unbound-edit")
        self.assertFalse((work / "attempt-2").exists())

    def test_scope_escape(self):
        work, events = self.joint_job(bad="scope")
        self.assertEqual(one(events, "repair-cluster")["rejectionReason"], "changed-cluster-scope-or-signature")
        self.assertFalse((work / "attempt-2").exists())

    def test_no_hidden_per_object_section_splitting(self):
        project = [dict(object="a.o"), dict(object="b.o")]
        old = dict(flags=[])
        split = dict(flags=[], layout=dict(unitFlags={"b.o": ["-ffunction-sections"]}))
        self.assertFalse(layout_align.preserves_contiguous(old, split, project))
        self.assertFalse(layout_align.preserves_contiguous(old, dict(flags=["-ffunction-sections"]), project))
        self.assertTrue(layout_align.preserves_contiguous(split, old, project))


class SpecialMembers(unittest.TestCase):
    def test_a_later_layout_trial_cannot_undo_a_recovered_contract(self):
        job = scheduler.Repair.__new__(scheduler.Repair)
        row = dict(key="old", object_exact=True)
        job.rows, job.frozen = {"old": row}, {"old"}
        job.previous = dict(units=[row], functionSummary=dict(total=1), abiEqual=True,
                            dataChecks=dict(compatible=True))
        self.assertTrue(job.acceptable(job.previous, []))
        self.assertFalse(job.acceptable(dict(job.previous, abiEqual=False), []))
        self.assertFalse(job.acceptable(dict(job.previous, dataChecks=dict(compatible=False)), []))

    def test_weak_lifetime_variants_have_declaration_and_relocation_evidence(self):
        from pathlib import Path
        import subprocess
        from tempfile import TemporaryDirectory
        from elf_verify import dynamic_contract, load_data_checks
        from independent_verify import verify
        from permuter import emission
        import toolchains

        for variant in ("plain", "alias", "renamed", "unrelated"):
            with self.subTest(variant=variant), TemporaryDirectory() as tmp:
                root = Path(tmp)
                cfg = dict(flags=["-O2", "-fPIC", "-Xclang", "-mno-constructor-aliases"], ldflags=[])
                typ = "Word" if variant == "alias" else "unsigned"
                arg = "value" if variant == "renamed" else "x"
                unrelated = "unsigned spare;" if variant == "unrelated" else ""
                draft = (f"using Word=unsigned; struct Item {{ {typ} a; __attribute__((weak)) Item({typ} {arg}); }};\n"
                         f"struct Derived : Item {{ Derived({typ} x): Item(x) {{}} }};\n"
                         f"Item::Item({typ} {arg}): a({arg}) {{{unrelated}}}\n"
                         f'extern "C" unsigned make({typ} x) {{Derived v(x); return v.a;}}\n')
                desired = draft.replace("__attribute__((weak))", "__attribute__((noinline)) inline")
                def build(name, source, flags, *, root=root):
                    (root / "unit.cpp").write_bytes(source)
                    subprocess.run([toolchains.host_clang(), "--target=x86_64-linux-gnu", *flags,
                                    "-c", "unit.cpp", "-o", "unit.o"], cwd=root, check=True)
                    subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "unit.o", "-o", name], cwd=root, check=True)
                    return root / name

                original = build("original.so", desired.encode(), ["-O2", "-fPIC"])
                baseline = build("candidate.so", draft.encode(), cfg["flags"])
                old, new = map(layout_align.evidence, (original, baseline))
                plan = [dict(object="unit.o", source="unit.cpp", language="c++")]
                files = {"unit.cpp": draft.encode()}
                self.assertNotEqual(dynamic_contract(original), dynamic_contract(baseline))
                proposed, settings, evidence = emission.weak_lifetimes(root, plan, files, graph_fixture.toolchains.HOST,
                                                                         old, new, cfg)
                row, = evidence
                self.assertEqual(row["transfer"][0]["target"], row["base"])
                self.assertNotIn(row["symbol"], old["functionBindings"])
                self.assertIn(row["base"], old["functionBindings"])
                self.assertTrue(layout_align.preserves_contiguous(cfg, settings, plan))
                self.assertIn("-mconstructor-aliases", settings["flags"])
                self.assertIsNone(emission.weak_lifetimes(root, plan, files, toolchains.HOST, new, new, cfg))
                target = build("actual.so", proposed["unit.cpp"], settings["flags"])
                self.assertEqual(dynamic_contract(original), dynamic_contract(target))
                self.assertTrue(load_data_checks(original, target)["compatible"])
                self.assertTrue(verify(original, target, root / "independent.jsonl")["exact"])
                # A symbol-only claim cannot authorize the same edit against a different object.
                (root / "unit.cpp").write_bytes(files["unit.cpp"])
                self.assertIsNone(emission.weak_lifetimes(root, plan, files, toolchains.HOST, old, new, cfg))
