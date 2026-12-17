"""Loopback-only service qualification. No credentials, DNS or external HTTP."""
from datetime import datetime, timezone
from copy import deepcopy
from http.client import HTTPConnection
from threading import Event, Thread
from time import monotonic, sleep
from unittest import TestCase
from unittest.mock import Mock,patch
from uuid import uuid4
import hashlib
import hmac
import json

import apex_switch
import controller as dns
import ipv6_witness
import test_warm_runtime as fixtures
import warm_entrypoint as entry
import warm_runtime
import warm_service
import warm_shadow

SECRET=b"synthetic-only-secret"*3
NOW=datetime(2026,12,13,0,0,3,tzinfo=timezone.utc)


def event(number=32,stamp=fixtures.STOP,delivery=None):
    body=json.dumps({"repository":{"full_name":warm_shadow.REPOSITORY,"id":warm_shadow.REPOSITORY_ID},
                     "action":"closed","issue":{"number":number,"id":warm_shadow.ISSUES[number],"state":"closed",
                                          "closed_at":stamp,"updated_at":stamp}}).encode()
    headers={"X-Hub-Signature-256":"sha256="+hmac.new(SECRET,body,hashlib.sha256).hexdigest(),
             "X-GitHub-Event":"issues","X-GitHub-Delivery":delivery or str(uuid4())}
    return headers,body


def await_true(fn,seconds=8):
    until=monotonic()+seconds
    while monotonic()<until:
        if fn():return True
        sleep(.01)
    return bool(fn())


class ServiceTests(TestCase):
    def make(self,runtime=None,rpc=None,actor="actions",reporter=None):
        runtime=runtime or Mock(tick=Mock(return_value=warm_runtime.Outcome("idle")))
        rpc=rpc or Mock(return_value={"owner":actor,"active":None})
        if reporter is None:
            reporter=Mock()
            reporter.switch.pending.return_value=[]
            reporter.drain.return_value=(0,())
            reporter.deliver_switch_page.return_value=0
        service=warm_service.Service(runtime,reporter,rpc=rpc,actor=actor,secret=SECRET,
                                       wall=lambda:NOW,poll=60,report_interval=.1)
        self.addCleanup(service.close)
        return service

    def test_authenticated_http_fast_ack_coalesces_burst_while_controller_busy(self):
        began,release=Event(),Event()
        def tick(*,scheduled):
            if scheduled:began.set();release.wait(5)
            return warm_runtime.Outcome("idle")
        runtime=Mock(tick=Mock(side_effect=tick))
        svc=self.make(runtime)
        self.addCleanup(release.set)
        server=warm_service.Server(("127.0.0.1",0),svc)
        thread=Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        thread.start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        svc.start();self.assertTrue(began.wait(2))
        def request(method,path,headers=None,body=None):
            c=HTTPConnection("127.0.0.1",server.server_port,timeout=2)
            try:
                c.request(method,path,body=body,headers=headers or {})
                r=c.getresponse();r.read();return r.status
            finally:c.close()
        self.assertEqual(request("GET","/health"),204)
        self.assertEqual(request("GET","/not-health"),404)
        heads,body=event()
        self.assertEqual(request("POST",warm_service.WEBHOOK_PATH,{**heads,"X-Hub-Signature-256":"bad"},body),403)
        for _ in range(10):
            self.assertEqual(request("POST",warm_service.WEBHOOK_PATH,heads,body),204)
        self.assertEqual(runtime.tick.call_count,1)  # no waiting for write
        release.set()
        self.assertTrue(await_true(lambda:runtime.tick.call_count==2))
        self.assertEqual(request("POST",warm_service.WEBHOOK_PATH,heads,body),204)
        sleep(.05);self.assertEqual(runtime.tick.call_count,2)
        self.assertEqual([c.kwargs["scheduled"] for c in runtime.tick.call_args_list],[True,False])

    def test_slow_switch_observer_and_heartbeat_cannot_block_control(self):
        released,entered,beat_entered=Event(),Event(),Event()
        reporter=Mock()
        reporter.switch.pending.side_effect=lambda cursor:[1] if cursor==0 else []
        reporter.drain.return_value=(0,())
        def observe(epoch,wait,on_stage):
            entered.set();released.wait(5)
        def beat(_):
            beat_entered.set();released.wait(5)
        reporter.observe_switch.side_effect=observe
        reporter.scheduled.side_effect=beat
        runtime=Mock(tick=Mock(return_value=warm_runtime.Outcome("idle")))
        svc=self.make(runtime,reporter=reporter)
        self.addCleanup(released.set)
        svc.start();self.assertTrue(entered.wait(2));self.assertTrue(beat_entered.wait(2))
        self.assertEqual(svc.admit(*event()),204)
        self.assertTrue(await_true(lambda:runtime.tick.call_count>=2))
        self.assertFalse(released.is_set())
        released.set()

    def test_standby_has_no_report_or_notice_claims(self):
        reporter=Mock()
        runtime=Mock(tick=Mock(return_value=warm_runtime.Outcome("standby")))
        svc=self.make(runtime,rpc=Mock(return_value={"owner":"northflank","active":None}),reporter=reporter)
        svc.start();self.assertTrue(await_true(lambda:runtime.tick.call_count>=1))
        self.assertEqual(svc.admit(*event()),204)
        self.assertTrue(await_true(lambda:runtime.tick.call_count>=2))
        reporter.switch.pending.assert_not_called()
        reporter.collect.assert_not_called();reporter.drain.assert_not_called()

    def test_shutdown_interrupts_publication_wait(self):
        entered=Event()
        reporter=Mock()
        reporter.switch.pending.return_value=[1]
        reporter.drain.return_value=(0,())
        def observe(epoch,wait,on_stage):
            entered.set();wait(300)
        reporter.observe_switch.side_effect=observe
        svc=self.make(reporter=reporter)
        svc.start();self.assertTrue(entered.wait(2))
        self.assertTrue(svc.close(timeout=2));self.assertFalse(svc.alive())
        self.assertEqual(svc.admit(*event()),503)

    def test_switch_completion_interrupts_old_publication_wait(self):
        started=Event();finished=Event()
        svc=self.make()
        def observe():
            started.set()
            svc.publication_wait(60)
            finished.set()
        thread=Thread(target=observe,daemon=True)
        thread.start();self.assertTrue(started.wait(1))
        svc.switch_interrupt.set()
        self.assertTrue(finished.wait(1))
        thread.join(1)

    def test_uncertain_provider_effect_remains_held_across_restart(self):
        t=fixtures.RuntimeTests();t.setUp()
        t.fixture.wire.fail="desec"
        t.change(32,"STOP",fixtures.STOP)
        wrapper=Mock()
        wrapper.switch.pending.return_value=[]
        wrapper.drain.return_value=(0,())
        svc=self.make(t.runtime,t.fixture.coordinator.rpc,reporter=wrapper)
        svc.start()
        self.assertTrue(await_true(lambda:"desec" in t.fixture.wire.calls))
        self.assertTrue(svc.close())
        prior=list(t.fixture.wire.calls)
        self.assertIsNotNone(t.fixture.coordinator.state["active"])
        t.fixture.wire.fail=None
        second=warm_runtime.Runtime(actor="actions",rpc=t.fixture.coordinator.rpc,
            read_states=lambda:deepcopy(t.states),reserved=t.fixture.runner,
            discover_managed=t.discover,managed_history=t.history)
        run=Mock(wraps=second)
        restart=self.make(run,t.fixture.coordinator.rpc,reporter=wrapper)
        restart.start();self.assertTrue(await_true(lambda:run.tick.call_count>=1))
        restart.admit(*event());self.assertTrue(await_true(lambda:run.tick.call_count>=2))
        self.assertTrue(restart.close())
        self.assertEqual(t.fixture.wire.calls,prior)
        self.assertIsNotNone(t.fixture.coordinator.state["active"])

    def test_bounded_replay_and_old_event_ignored(self):
        svc=self.make()
        heads,body=event()
        self.assertEqual(svc.admit(heads,body),204)
        self.assertTrue(svc.control_hint.is_set())
        svc.control_hint.clear()
        self.assertEqual(svc.admit(heads,body),204)
        self.assertFalse(svc.control_hint.is_set())
        svc.wall=lambda:datetime(2026,12,13,1,tzinfo=timezone.utc)
        svc.admit(*event());self.assertFalse(svc.control_hint.is_set())
        svc.wall=lambda:NOW
        for _ in range(warm_service.REPLAY_CAP+5):svc.admit(*event())
        self.assertEqual(len(svc.seen),warm_service.REPLAY_CAP)

    def test_restart_with_real_reserved_runtime_recovers_exact_ordinary_stop(self):
        t=fixtures.RuntimeTests();t.setUp()
        wrap=Mock()
        wrap.switch.pending.return_value=[]
        wrap.drain.return_value=(0,())
        t.change(32,"STOP",fixtures.STOP)
        service=self.make(t.runtime,t.fixture.coordinator.rpc,reporter=wrap)
        service.start()
        self.assertTrue(await_true(lambda:t.fixture.coordinator.state["applied"]["32"]["mode"]=="STOP"))
        self.assertTrue(service.close())
        before=deepcopy(t.fixture.wire.calls)
        # Fresh process-local runtime, same independent fixture coordinator/sinks.
        second=warm_runtime.Runtime(actor="actions",rpc=t.fixture.coordinator.rpc,
          read_states=lambda:deepcopy(t.states),reserved=t.fixture.runner,
          discover_managed=t.discover,managed_history=t.history)
        run=Mock(wraps=second)
        second_service=self.make(run,t.fixture.coordinator.rpc,reporter=wrap)
        second_service.start();self.assertTrue(await_true(lambda:run.tick.call_count>=1))
        second_service.admit(*event())
        self.assertTrue(await_true(lambda:run.tick.call_count>=2))
        self.assertTrue(second_service.close())
        self.assertEqual(t.fixture.wire.calls,before)


class ConfigTests(TestCase):
    def config(self):
        values={n:"fixture-"+str(i) for i,n in enumerate(entry.NAMES)}
        values.update({entry.MODE:entry.ENROLLED,entry.NAMES[5]:"https://example.invalid",
                      entry.NAMES[6]:"a"*64,entry.NAMES[7]:"b"*48,
                      entry.NAMES[8]:"https://chat.googleapis.com/v1/spaces/fixture/messages?key=fixture&token=fixture",
                      entry.NAMES[9]:"https://sm.hetrixtools.net/fixture",
                      ipv6_witness.ENABLE:"true",ipv6_witness.RUNTIME:ipv6_witness.NF_RUNTIME,
                      ipv6_witness.NF_TOKEN_FILE:"/fixture"})
        return values

    def test_configuration_never_infers_legacy_credentials_or_network(self):
        with self.assertRaises(dns.ControllerError):entry.build({})
        env=self.config()
        for override in ({"GITHUB_TOKEN":"legacy"},{"GITHUB_ACTIONS":"true"},
                         {entry.NAMES[1]:env[entry.NAMES[0]]},{ipv6_witness.NF_TOKEN_FILE:""}):
            with self.assertRaises(dns.ControllerError):entry.build({**env,**override})
        with patch("requests.Session.request",side_effect=AssertionError("no network")):
            svc=entry.build(env)
            self.assertFalse(svc.started)
            self.assertFalse(svc.reporter.monthly_authorized())
            for reporter in (svc.reporter,svc.notice_reporter,svc.heartbeat_reporter):
                self.assertFalse(hasattr(reporter,"providers"))
            self.assertEqual(svc.actor,"northflank")

    def test_cloudflare_warm_checkpoint_does_not_restore_old_artifact(self):
        with patch("apex_switch.ipv4.Store",side_effect=AssertionError("legacy artifact")), \
             patch("apex_switch.ipv4.observe",return_value=("hold",(),"fixture",0)) as observe:
            state={"fixture":"durable"}
            self.assertEqual(apex_switch.cloudflare_source("A",True,checkpoint=state),("hold",(),"fixture"))
            self.assertIs(observe.call_args.args[0],state)

class ObservationTests(TestCase):
    def test_uncertain_chat_does_not_stop_foreground_or_background_observation(self):
        from warm_notifications import Reporter
        from warm_reporting import Work
        work=Work(2,{},{"operation":{"event_at":fixtures.BASE,"api_verified_seconds":1}}, {},True)
        item={"delivery":{"api":{"status":"in-flight"}},"observations":{}}
        calls=[]
        def rpc(c):
            calls.append(c)
            if c["op"]=="report-get":return item
            if c["op"]=="report-observe":
                proof={k:c[k] for k in ("stage","seconds","operational")}
                item["observations"][c["stage"]]=proof
                return proof
            raise AssertionError(c)
        chat=Mock(side_effect=AssertionError("notification must not run"))
        r=Reporter(rpc,send_chat=chat,heartbeat=Mock(),read_controls=Mock(),clock=lambda:NOW)
        def observe(work,*,emit,**kwargs):
            emit("cloudflare",2,True);emit("full",3,True);return "full"
        with patch("warm_reporting.recover",return_value=work), \
             patch("warm_reporting.observe_publication",side_effect=observe), \
             patch.object(r,"target_status",return_value="current"):
            self.assertEqual(r.observe_switch(2),"full")
            self.assertEqual(r.deliver_observed(2),"held-uncertain")
            self.assertEqual(r.observe_switch(2),"observed")
        self.assertEqual(list(item["observations"]),["api","cloudflare","full"])
        chat.assert_not_called()


class ScheduledHealthTests(TestCase):
    """Replay recorded dispatch gaps using a virtual clock, never remote probes."""
    def setUp(self):
        self.now=0.0
        self.health=warm_service.CycleHealth(lambda:self.now)
        self.proof=warm_runtime.Outcome("routine-checkpoint-verified",cycle={"epoch":3})

    def verified(self):
        ticket=self.health.begin()
        self.health.finish(ticket,self.proof)
        self.health.receipt(ticket,"acknowledged")
        self.assertEqual(self.health.status(),"ready")
        return ticket

    def test_no_ack_for_unverified_or_standby_even_with_a_delivery_result(self):
        for status in ("standby","held","busy","api-verified","routine-verified"):
            ticket=self.health.begin()
            self.health.finish(ticket,warm_runtime.Outcome(status))
            self.health.receipt(ticket,"acknowledged")
            self.assertNotEqual(self.health.status(),"ready")
        self.health.invalidate(standby=True)
        self.assertEqual(self.health.status(),"standby")
        self.assertIsNone(self.health.transition())

    def test_only_new_proof_and_its_own_receipt_can_clear_an_incident(self):
        old=self.verified()
        self.now=91
        self.assertEqual(self.health.transition(),"cycle-scheduler-stale")
        self.now=713
        self.assertIsNone(self.health.transition())
        fresh=self.health.begin()
        self.health.receipt(old,"acknowledged")
        self.assertEqual(self.health.status(),"verification-pending")
        self.health.finish(fresh,self.proof)
        self.assertEqual(self.health.status(),"heartbeat-pending")
        self.health.receipt(fresh,"held-uncertain")
        self.assertIsNone(self.health.transition())
        self.now+=60
        self.verified()
        self.assertEqual(self.health.transition(),"cycle-recovered")
        self.assertIsNone(self.health.transition())

    def test_late_or_superseded_reply_cannot_make_service_ready(self):
        first=self.health.begin()
        self.health.finish(first,self.proof)
        self.now=60
        self.assertFalse(self.health.current(first))
        self.health.receipt(first,"acknowledged")
        self.assertEqual(self.health.status(),"heartbeat-pending")
        second=self.health.begin()
        self.health.finish(second,self.proof)
        self.health.invalidate()
        self.health.receipt(second,"acknowledged")
        self.assertEqual(self.health.status(),"verification-pending")

    def test_delivery_and_verification_have_distinct_stable_reasons(self):
        for has_proof in (False,True):
            h=warm_service.CycleHealth(lambda:self.now)
            for t in (0,30,60,90,120,240):
                self.now=t
                if t%60==0:
                    ticket=h.begin()
                    h.finish(ticket,self.proof if has_proof else warm_runtime.Outcome("held"))
                reason="cycle-heartbeat-pending" if has_proof else "cycle-verification-pending"
                self.assertEqual(h.transition(),reason if t==90 else None)

    def test_delayed_heartbeat_worker_discards_old_queue_without_remote_call(self):
        reporter=Mock()
        svc=warm_service.Service(Mock(),reporter,rpc=Mock(),actor="northflank",
                                 secret=SECRET,clock=lambda:self.now)
        ticket=svc.cycles.begin()
        svc.cycles.finish(ticket,self.proof)
        svc.beat=(ticket,self.proof)
        self.now=629
        svc.beat_hint=Mock()
        svc.beat_hint.wait.side_effect=[None]
        svc.notice_hint=Mock()
        svc.notice_hint.set.side_effect=svc.stop.set
        svc.heartbeat_loop()
        reporter.scheduled.assert_not_called()
        self.assertIsNone(svc.beat)
        self.assertFalse(svc.beat_busy)

    def test_webhook_cannot_refresh_scheduler_or_clear_stall(self):
        svc=warm_service.Service(Mock(),Mock(),rpc=Mock(),actor="northflank",
                                 secret=SECRET,clock=lambda:self.now,wall=lambda:NOW)
        svc.cycles.begin()
        self.now=629
        self.assertEqual(svc.admit(*event()),204)
        self.assertTrue(svc.control_hint.is_set())
        self.assertEqual(svc.cycles.status(),"scheduler-stale")
        svc.rpc.assert_not_called()

    def test_no_external_ticks_and_process_stalls_do_not_produce_catchup_bursts(self):
        for gap in (713,604,594,428,482,400,374,446,629):
            for stall in (False,True):
                self.now=0
                starts=[]
                def tick(*,scheduled):
                    self.assertTrue(scheduled)
                    starts.append(self.now)
                    if stall and len(starts)==1:
                        self.now+=gap
                    return self.proof
                svc=warm_service.Service(Mock(tick=tick),Mock(),rpc=Mock(),actor="northflank",
                                         secret=SECRET,clock=lambda:self.now)
                def wait(delay):
                    self.assertGreater(delay,0)
                    self.now+=delay
                    if self.now>gap+125:
                        svc.stop.set()
                svc.control_hint=Mock(wait=wait)
                svc.control_loop()
                self.assertEqual(starts,[s for s in range(0,gap+126,60) if s==0 or not stall or s>gap])
                svc.rpc.assert_not_called()

    def test_readiness_is_loopback_only_and_independent_of_liveness(self):
        svc=warm_service.Service(Mock(),Mock(),rpc=Mock(),actor="northflank",
                                 secret=SECRET,clock=lambda:self.now)
        server=warm_service.Server(("127.0.0.1",0),svc)
        listener=Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        listener.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        def get(path):
            c=HTTPConnection("127.0.0.1",server.server_port,timeout=2)
            try:
                c.request("GET",path)
                response=c.getresponse()
                self.assertEqual(response.read(),b"")
                return response.status
            finally:
                c.close()
        with patch.object(svc,"alive",return_value=True):
            self.assertEqual(get("/health"),204)
            self.assertEqual(get("/ready"),503)
            ticket=svc.cycles.begin()
            svc.cycles.finish(ticket,self.proof)
            self.assertEqual(get("/ready"),503)
            svc.cycles.receipt(ticket,"acknowledged")
            self.assertEqual(get("/ready"),204)
            self.now=91
            self.assertEqual(get("/ready"),503)
            self.assertEqual(get("/health"),204)
            with patch.object(server,"server_address",("0.0.0.0",server.server_port)):
                self.assertEqual(get("/ready"),404)
        svc.rpc.assert_not_called()

class DualStackIncidentTests(TestCase):
    def test_replay_paired_failures_then_partial_recovery(self):
        # Manila 21:16:47 -> 21:21:53 and 22:19:45 -> 22:22:28.
        for gap in (306,163):
            now=0
            h=warm_service.CycleHealth(lambda:now)
            h.finish(h.begin(),warm_runtime.Outcome("held"))
            self.assertIsNone(h.transition())
            now=gap
            self.assertEqual(h.transition(),"cycle-scheduler-stale")
            for families,expected in [(("A","AAAA"),"dual-stack-held"),
                                      (("AAAA",),"ipv6-held"),(("A",),"ipv4-held")]:
                ticket=h.begin()
                h.finish(ticket,warm_runtime.Outcome("routine-checkpoint-verified",
                    cycle={"epoch":3},held_families=families))
                h.receipt(ticket,"acknowledged")
                self.assertEqual(h.status(),expected)
                self.assertIsNone(h.transition())
                now+=60
            ticket=h.begin()
            h.finish(ticket,warm_runtime.Outcome("routine-verified",cycle={"epoch":3}))
            self.assertIsNone(h.transition())
            h.receipt(ticket,"acknowledged")
            self.assertEqual(h.transition(),"cycle-recovered")
            self.assertIsNone(h.transition())
