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
            self.assertIsNot(svc.runtime.reserved.providers,svc.reporter.providers)
            self.assertIsNot(svc.reporter.providers,svc.notice_reporter.providers)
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
        r=Reporter(rpc,send_chat=chat,heartbeat=Mock(),read_controls=Mock(),providers=Mock(),clock=lambda:NOW)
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
