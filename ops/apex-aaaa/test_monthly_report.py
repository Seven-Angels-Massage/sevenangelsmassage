import unittest
from datetime import date, datetime, timezone

from monthly_event import due, record_delta
from monthly_report import format_report, period, run_stats, verified_changes


class MonthlyReportTests(unittest.TestCase):
    def test_previous_month_at_year_boundary(self):
        now = datetime(2027, 1, 1, 0, 12, tzinfo=timezone.utc)
        self.assertEqual(period(now), (date(2026, 12, 1), date(2027, 1, 1)))
        self.assertTrue(due(now))
        self.assertFalse(due(now.replace(minute=35)))

    def test_record_changes_are_provider_verified(self):
        self.assertEqual(record_delta({"old"}, {"new"}, True), (1, 1))
        self.assertEqual(record_delta({"old"}, {"new"}, False), (0, 0))
        self.assertEqual(record_delta({"old"}, {"old"}, True), (1, 0))

    def test_rollup_uses_verified_counts_and_reports_partial_coverage(self):
        now = datetime(2027, 1, 1, 0, 12, tzinfo=timezone.utc)
        start, end = period(now)
        runs = {10: {"conclusion": "success", "run_started_at": "2026-12-03T00:01:00Z",
                     "updated_at": "2026-12-03T00:01:10Z"}}
        day = {"apex": run_stats(runs), "dnssec": run_stats({20: {"conclusion": "failure"}}),
               "changes": {"A": [2, 1], "AAAA": [0, 1]}, "changed_runs": 1,
               "statuses": {"CHANGE_DETECTED": 1, "DEGRADED": 2, "RECOVERED": 1}}
        report = format_report(now, start, end, [day])
        for expected in ("1 of 31 UTC days", "Successes: 1", "Errors: 1", "Total changes: 4",
                         "Key/DS change observations: 1", "Recoveries: 1", "DNSSEC writes: 0",
                         "10000.0 ms"):
            self.assertIn(expected, report)

    def test_month_to_date_report_marks_the_partial_day_and_exact_cutoff(self):
        now = datetime(2026, 12, 3, 14, 26, tzinfo=timezone.utc)
        day = {"apex": run_stats({1: {"conclusion": "success"}}),
               "dnssec": run_stats({2: {"conclusion": "success"}}),
               "changes": {"A": [0, 0], "AAAA": [0, 0]}, "changed_runs": 0, "statuses": {}}
        report = format_report(now, date(2026, 12, 1), date(2026, 12, 4), [day], partial=True)
        self.assertIn("MANUAL TEST — MONTH TO DATE", report)
        self.assertIn("2026-12-01 00:00 UTC → 2026-12-03 14:26 UTC", report)
        self.assertIn("1 of 3 UTC days (includes today's partial day)", report)
        self.assertEqual(report.count("Logged runs: 1"), 2)

    def test_apex_events_are_scoped_to_trusted_runs_and_deduplicated(self):
        class Source:
            def artifacts(self, name):
                return [{"workflow_run": {"id": identifier}} for identifier in (1, 2, 1)]

            def event(self, artifact):
                return {"schema": 1, "kind": "apex",
                        "families": {"A": {"Cloudflare": [1, 0], "deSEC": [1, 1]}}}

        self.assertEqual(verified_changes(Source(), {1: {}}, "2026-12-03"),
                         ({"A": [2, 1], "AAAA": [0, 0]}, 1))


if __name__ == "__main__":
    unittest.main()
