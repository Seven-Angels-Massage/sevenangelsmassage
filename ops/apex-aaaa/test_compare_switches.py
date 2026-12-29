from datetime import datetime, timedelta, timezone
from unittest import TestCase

import chat_notify as chat
from controller import ControllerError
from compare_switches import compare, CASES
from switch_receipt import make_receipt, PROVIDERS, PROTECTED


def batch():
    rows = []
    at = datetime(2026, 12, 1, tzinfo=timezone.utc)
    for actor, elapsed in (("actions", 12), ("northflank", 3)):
        for issue, mode in CASES:
            full = {p: {"A": [PROTECTED, "99.83.231.61", "1.1.1.1"], "AAAA": ["2606:4700:4700::1111"]} for p in PROVIDERS}
            off = {p: {"A": [PROTECTED,"99.83.231.61"], "AAAA": []} for p in PROVIDERS}
            start = mode == "START"
            receipt = make_receipt(full if start else off, off if start else full, issue,
                                   "open" if start else "closed", at, elapsed)
            rows.append(dict(actor=actor, event_at=chat.stamp(at), receipt=receipt,
                             cloudflare_seconds=None if issue == 32 else elapsed + 2))
            at += timedelta(minutes=2)
    return rows


class Comparison(TestCase):
    def test_two_complete_restored_cycles_and_distinct_clocks(self):
        values = batch()
        values[-1]["cloudflare_seconds"] = 10
        result = compare(values)
        self.assertEqual([x["seconds_saved"] for x in result], [9, 9, 9, 9, 9, 4])
        self.assertEqual(result[0]["actions_foreground"], 12)
        self.assertEqual(result[2]["actions_foreground"], 14)
        self.assertFalse(result[-1]["northflank_under_10s"])

    def test_holds_on_overlaps_unmatched_data_and_missing_authoritative_time(self):
        for edit in (lambda v: v.pop(), lambda v: v[6].update(actor="actions"),
                     lambda v: v[2].update(cloudflare_seconds=None),
                     lambda v: v[3].update(cloudflare_seconds=float("nan")),
                     lambda v: v[4].update(cloudflare_seconds=3),
                     lambda v: v.__setitem__(5, v[3]),
                     lambda v: v[7]["receipt"]["desec"]["A"].append("9.9.9.9"),
                     lambda v: v[0]["receipt"]["changes"]["cloudflare"]["A"].update(removed=[]),
                     lambda v: v[0]["receipt"].pop("cloudflare")):
            values = batch()
            edit(values)
            with self.assertRaises((ValueError, ControllerError)):
                compare(values)
