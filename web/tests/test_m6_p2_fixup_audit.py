"""An offline replay receipt must preserve keys and original registrations, even at equal counts."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "evals"), *sys.path]):
    from fixup import check_retry


class RetryReceipts(unittest.TestCase):
    def setUp(self):
        def slot(index, name, trap):
            return dict(section=index, offset=0, symbols=[name], target=[1, index * 8, 4], pureTrap=trap)

        existing, keep, extra = slot(2, "start", True), slot(3, "keep", False), slot(4, "guard", True)
        original = dict(reason="LOAD_TRAP_CONFLICT", object="input.o", file="src/unit.cpp",
                        affectedProviders=["entry"], objectSha256="before", slots=[existing, keep, extra])
        self.old = dict(schedule=dict(prechecks=[dict(loadTraps=[original])]),
                        delivery=dict(error="duplicate", blockers=dict(ISOLATION_FAILED=2, STORAGE=1)))
        trap = dict(existing, array=".init_array.100")
        self.barrier = dict(file=original["file"], key="entry", symbol="start", linked=True,
                            objectBefore="before", objectAfter="after", existing=trap, confirmed=dict(trap),
                            synthetic=dict(extra, array=".init_array"),
                            retained=[dict(array=trap["array"], symbols=["start"], pureTrap=True),
                                      dict(array=".init_array", symbols=["keep"], pureTrap=False)])
        self.first = dict(selected=["a", "b"], refused="duplicate", retryWithExistingBarriers=["input.o"],
                          network=False, sha256="first")
        self.last = dict(selected=["a", "b"], proved=["a", "b"], reusedBarriers={"input.o": self.barrier},
                         network=False, sha256="last")
        self.item = dict(isolationRounds=[self.first, self.last], blockers=dict(STORAGE=1), loadTraps=["input.o"])
        check_retry(self.old, self.item)

    def test_equal_claim_count_does_not_cover_a_different_key_or_a_duplicate(self):
        for changes in (["a", "c"], ["a", "a"]):
            self.last["proved"] = changes
            with self.assertRaisesRegex(ValueError, "changed scope"):
                check_retry(self.old, self.item)

    def test_empty_retry_receipt_cannot_confirm_reuse(self):
        self.first["retryWithExistingBarriers"] = []
        self.last["reusedBarriers"] = {}
        with self.assertRaisesRegex(ValueError, "changed scope"):
            check_retry(self.old, self.item)

    def test_different_initialization_priority(self):
        self.barrier["confirmed"]["array"] = ".init_array"
        with self.assertRaisesRegex(ValueError, "unconfirmed startup barrier"):
            check_retry(self.old, self.item)

    def test_old_slot_cannot_be_replaced_by_a_similar_trap(self):
        self.barrier["existing"]["target"] = [1, 80, 4]
        with self.assertRaisesRegex(ValueError, "different startup registrations"):
            check_retry(self.old, self.item)

    def test_unrelated_constructor_and_previous_withdrawals_must_survive(self):
        self.item["blockers"] = {"OTHER": 1}
        with self.assertRaisesRegex(ValueError, "changed withdrawals"):
            check_retry(self.old, self.item)
        self.item["blockers"] = {"STORAGE": 1}
        self.barrier["retained"].pop()
        with self.assertRaisesRegex(ValueError, "different retained registrations"):
            check_retry(self.old, self.item)
