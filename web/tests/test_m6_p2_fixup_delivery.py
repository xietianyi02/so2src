"""A real registration can guard removed static storage without any model repair."""
import unittest
from unittest.mock import patch

import test_boundaries as fixture
import project_layout
from verifier import load_barriers, static_init
import verify_boundaries


class StartupBarriers(unittest.TestCase):
    setUp = fixture.Delivery.setUp
    prepare_cpp = fixture.Delivery.prepare_cpp
    publish = fixture.Delivery.publish
    external_proof = fixture.Delivery.external_proof

    def build(self, *, variation="", extra="", first="constructor(101)"):
        typ = "Value" if variation == "alias" else "int"
        var = "element" if variation == "rename" else "x"
        local = "int spare;" if variation == "local" else ""
        code = f"""
typedef int Number;
using Value = Number;
extern "C" {typ} produce({typ});
__attribute__(({first})) static void begin() {{ {local} {typ} {var}=3; produce({var}); }}
__attribute__((constructor(102))) static void keep() {{ produce(4); }}
{extra}
{typ} value = produce(1);
extern "C" {typ} stable({typ} {var}) {{ return {var} + 2; }}
"""
        self.prepare_cpp(code, code.replace("=3;", "=6;").replace("produce(1)", "produce(7)")
                         .replace("produce(9)", "produce(8)"))

    def check(self, **kwargs):
        self.build(**kwargs)
        before = project_layout.draft(self.source)
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 2, ledger.get("error"))
        self.assertEqual(ledger["loadTraps"], ["unit_00.o"])
        self.assertFalse(ledger["wholeLibrary"])
        first, second = ledger["isolationRounds"]
        self.assertEqual(first["selected"], second["selected"])
        self.assertFalse(first["network"] or second["network"])
        self.assertEqual(first["retryWithExistingBarriers"], ["unit_00.o"])
        self.assertNotIn("proved", first)
        proof = second["reusedBarriers"]["unit_00.o"]
        self.assertTrue(proof["linked"])
        self.assertNotEqual(proof["objectBefore"], proof["objectAfter"])
        self.assertEqual(proof["existing"]["symbols"], proof["confirmed"]["symbols"])
        self.assertNotIn(static_init.TRAP_NAME, (self.export / self.src).read_text())
        startup, = [r for r in ledger["functions"] if "guardedBy" in r]
        self.assertEqual(startup["guardedBy"], proof["key"])
        self.assertEqual(startup["status"], "UNRECOVERED")
        self.assertTrue((self.export / startup["reference"]).is_file())
        self.assertEqual(project_layout.draft(self.source), before)
        self.external_proof(2)
        return proof

    def test_keep_real_priority_and_unrelated_verified_constructor(self):
        proof = self.check()
        self.assertEqual(proof["confirmed"]["array"], ".init_array.101")
        self.assertIn(".init_array.102", [s["array"] for s in proof["retained"] if not s["pureTrap"]])

    def test_default_priority(self):
        self.check(first="constructor")

    def test_alias(self):
        self.check(variation="alias")

    def test_rename(self):
        self.check(variation="rename")

    def test_unrelated_declaration(self):
        self.check(variation="local")

    def test_multiple_independent_startup_stubs_are_never_arbitrarily_removed(self):
        self.build(extra="__attribute__((constructor(103))) static void another(){produce(9);}")
        ledger = self.publish()
        self.assertEqual(ledger["exact"], 0)
        self.assertIn("唯一纯陷阱", ledger["error"])
        self.assertFalse((self.export / "build-manifest.json").exists())
        self.assertTrue((self.export / self.src).read_text().startswith("#error"))

    def test_no_claim_if_the_retained_entry_is_not_in_the_linked_table(self):
        self.build()
        with patch.object(load_barriers, "_linked", return_value=False):
            ledger = self.publish()
        self.assertEqual(ledger["exact"], 0)
        self.assertIn("missing linked startup barrier", ledger["error"])
        self.assertFalse((self.export / "build-manifest.json").exists())
        self.assertTrue((self.export / self.src).read_text().startswith("#error"))

    def test_a_claimed_trap_cannot_replace_the_required_barrier(self):
        self.build()
        code = (self.source / self.src).read_bytes().replace(b"produce(x);", b"__builtin_trap();")
        (self.source / self.src).write_bytes(code + static_init.TRAP)
        logs = self.runner.build_files(self.source, "", "-O2", "c++",
                 profile=dict(fixture.toolchains.HOST, allowUndefined=True), project=self.info["translationUnits"])
        self.assertEqual(logs[-1]["code"], 0)
        slots = load_barriers.slots(self.source / "unit_00.o", complete=True)
        traps = [s for s in slots if s["pureTrap"]]
        self.assertEqual(len(traps), 2)
        plan = static_init.Plan(entries={self.src: dict(object="unit_00.o")})
        key = next(s["symbols"][0] for s in traps if s["array"] == ".init_array.101")
        owned = [dict(key=key, name=key, file=self.src, line=2, reference="unrecovered/" + self.src)]
        args = self.source, self.info["translationUnits"], self.info["units"]
        self.assertEqual(load_barriers.reusable(*args, {key}, plan, owned), {})
        self.assertEqual(load_barriers.reusable(*args, set(), plan, []), {})
        with self.assertRaises(ValueError):
            verify_boundaries.require_load_traps(self.source, ["unit_00.o"])
