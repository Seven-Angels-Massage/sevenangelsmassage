"""One-minute scheduler, managed routine commit bridge, receipt gating."""
from copy import deepcopy
from datetime import datetime, timezone
from unittest import TestCase
from unittest.mock import Mock
import apex_switch
import controller as dns
from publication_watch import BackgroundSample
import test_apex_switch as switch_fixtures
import test_warm_runtime as runtime_fixtures
from test_warm_provider_adapters import STOP
from warm_provider_adapters import live_view
from warm_runtime import Outcome
from warm_reporting import capture, observe_publication
from warm_scheduler import Scheduler


class SchedulerTests(TestCase):
    def test_one_minute_no_catchup_and_same_runtime(self):
        now = [100.0]
        runtime = Mock()
        runtime.tick.return_value = Outcome("idle")
        sched = Scheduler(runtime, clock=lambda: now[0])
        self.assertEqual(sched.poll().status, "idle")
        self.assertEqual(sched.poll().status, "not-due")
        now[0] += 59
        self.assertEqual(sched.poll().status, "not-due")
        now[0] += 601
        self.assertEqual(sched.poll().status, "idle")
        self.assertEqual(sched.poll().status, "not-due")
        self.assertEqual(runtime.tick.call_count, 2)
        runtime.tick.assert_called_with(scheduled=True)
        sched.wake(b"secret", {}, b"", None)
        runtime.wake.assert_called_once()

    def test_busy_cycle_cannot_create_burst(self):
        now = [0]
        runtime = Mock()
        runtime.tick.return_value = Outcome("busy")
        sched = Scheduler(runtime, clock=lambda: now[0])
        self.assertEqual(sched.poll().status, "busy")
        now[0] = 59
        self.assertEqual(sched.poll().status, "not-due")
        self.assertEqual(runtime.tick.call_count, 1)


class IntegrationTests(TestCase):
    def setUp(self):
        self.test = runtime_fixtures.RuntimeTests()
        self.test.setUp()
        self.fixture = self.test.fixture

    def proposal(self, control):
        before = self.fixture.provider.source()
        initial = self.fixture.provider.bulk.snapshot_pair()
        target = live_view(before)
        old = switch_fixtures.SwitchTests.cf["A"][0]
        new = "104.21.65.88"
        row = {**target.pop(old), "content":new}
        target[new] = row
        pair = {k:tuple(s.records) if s else () for k,s in initial.items()}
        pair["A"] = apex_switch.VALIDATE["A"](sorted((set(pair["A"]) - {old}) | {new}))
        batch = {"deletes":[{"id":before[old][0]}],"posts":[row]}
        return before, initial, apex_switch.Plan(batch, target, pair)

    def test_scheduled_ordinary_then_exact_managed_proposal(self):
        self.fixture.modify_ordinary()
        # Synthetic IDs are incremented by Wire. Leave headroom for the
        # subsequent fixture batch instead of starting at the 128-bit max.
        self.fixture.wire.cf.rows["e"*32] = self.fixture.wire.cf.rows.pop("f"*32)
        self.test.runtime.managed_plan = self.proposal
        outcome = Scheduler(self.test.runtime).poll()
        self.assertEqual(outcome.status, "routine-verified")
        self.assertCountEqual(self.fixture.wire.calls[:2], ["recovery","desec"])
        self.assertEqual(self.fixture.wire.calls[2:], ["cloudflare","desec"])
        self.assertIn("104.21.65.88", self.fixture.wire.ds["A"])
        self.assertNotIn("104.21.65.87", self.fixture.wire.ds["A"])
        self.assertIn("8.8.8.8", self.fixture.wire.ds["A"])
        self.test.discover.assert_not_called()

    def test_pending_stop_excludes_managed_routine(self):
        self.test.runtime.managed_plan = Mock(side_effect=AssertionError("must not run"))
        self.test.change(25, "STOP", STOP)
        result = self.test.runtime.tick()
        self.assertEqual(result.status, "api-verified")
        self.assertEqual(result.issue, 25)
        self.test.runtime.managed_plan.assert_not_called()

    def test_stale_or_ordinary_proposal_held_before_mutation(self):
        control = deepcopy(self.fixture.controls)
        before, initial, plan = self.proposal(control)
        ip = switch_fixtures.SwitchTests.ordinary_a
        plan.cloudflare_target.pop(ip)
        plan.cloudflare_batch["deletes"].append({"id":before[ip][0]})
        self.fixture.wire.calls.clear()
        with self.assertRaises(dns.ControllerError):
            self.fixture.runner.managed_normal(before, initial, plan, expected_control=control)
        self.assertEqual(self.fixture.wire.calls, [])

    def test_unknown_desec_deletion_held(self):
        control = deepcopy(self.fixture.controls)
        before, initial, plan = self.proposal(control)
        ip = switch_fixtures.SwitchTests.ordinary_a
        plan.desec_targets["A"] = tuple(x for x in plan.desec_targets["A"] if x != ip)
        self.fixture.wire.calls.clear()
        with self.assertRaises(dns.ControllerError):
            self.fixture.runner.managed_normal(before, initial, plan, expected_control=control)
        self.assertEqual(self.fixture.wire.calls, [])

    def test_managed_report_uses_real_receipt_and_bounded_foreground(self):
        self.test.change(4, "STOP", STOP)
        result = self.test.runtime.tick()
        self.assertEqual(result.status, "api-verified")
        work = result.report
        self.assertTrue(work.publication)
        self.assertEqual(work.receipt["operation"]["issue"], 4)
        self.assertEqual(work.epoch, self.fixture.coordinator.state["last"]["epoch"])
        self.assertEqual(work.receipt["changes"]["cloudflare"]["A"]["removed"],
                         list(switch_fixtures.SwitchTests.cf["A"]))
        auth = Mock(side_effect=[True, BackgroundSample(True, True)])
        send = Mock()
        state = observe_publication(work, still_current=lambda: True, emit=send,
                                    elapsed=0, target_status=lambda:"current", authoritative=auth)
        self.assertEqual(state, "full")
        self.assertEqual([x.args[0] for x in send.call_args_list], ["cloudflare","operational","full"])
        self.assertEqual(auth.call_args_list[0].kwargs["cloudflare_only"], True)
        self.assertEqual(auth.call_args_list[1].kwargs["cloudflare_only"], False)

    def test_ordinary_report_does_not_call_authorities(self):
        self.test.change(32, "STOP", STOP)
        result = self.test.runtime.tick()
        self.assertEqual(result.status, "api-verified")
        self.assertFalse(result.report.publication)
        self.assertEqual(observe_publication(result.report, still_current=Mock(), emit=Mock(),
                            elapsed=0, target_status=Mock(), authoritative=Mock(side_effect=AssertionError)),
                         "api-only")

    def test_tampered_or_replayed_receipt_is_rejected(self):
        self.test.change(4, "STOP", STOP)
        self.test.runtime.tick()
        status = deepcopy(self.fixture.coordinator.state)
        options = dict(prior_epoch=0, control=self.fixture.controls, number=4,
                       state=self.test.states[4], now=datetime(2026,12,13,1,tzinfo=timezone.utc))
        status["last"]["plan"]["journal"]["targets"]["desec"]["A"]["records"].append("8.8.8.8")
        with self.assertRaises(dns.ControllerError):
            capture(status, **options)
        status = deepcopy(self.fixture.coordinator.state)
        options["prior_epoch"] = status["last"]["epoch"]
        with self.assertRaises(dns.ControllerError):
            capture(status, **options)
