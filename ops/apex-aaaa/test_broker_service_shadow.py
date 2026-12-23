"""Actual service/runtime + authenticated SQLite coordinator + synthetic sinks.

Only loopback HTTP; no API credentials or external network. The Node adapter
runs the same atomic network broker transition and durable report SQL.
"""
from copy import deepcopy
from datetime import datetime, timezone, timedelta
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread, RLock, Event
from unittest import TestCase
from uuid import uuid4
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import time
import warm_probe

import apex_ipv4
import apex_switch
import broker_integration_shadow as core
import broker_service_shadow as service_broker
import bunny_watch
import controller as dns
import reconcile_state
from test_broker_integration_shadow import Sink, fixtures
from warm_provider_adapters import checkpoint, digest, live_view
from warm_checkpoint import Durable, validated
from warm_broker_entrypoint import assemble
from warm_routine import ManagedPlanner
from warm_runtime import Runtime
from warm_notifications import Reporter
from warm_service import Service, Server, WEBHOOK_PATH
from warm_shadow import REPOSITORY, REPOSITORY_ID, ISSUES
from publication_watch import BackgroundSample

class LocalCoordinator(core.Coordinator):
    """Exact shadow network transaction with real SQLite and virtual seed age."""
    def __init__(self,path,keys):
        super().__init__(path,keys)
        self.run=secrets.token_hex(16)
        self.clock_lock=RLock()
        self.offset=-65*60*1000
        self.case="service"
        self.expiry=int(time.time()*1000)+15*60*1000

    def now(self): return int(time.time()*1000)+self.offset

    def call(self,op,data=None,*,key=None):
        # CLI fixture timestamp follows transaction-entry order. Real DO uses
        # its own clock; concurrent pre-launch timestamps must not go backward.
        with self.clock_lock:return self._call(op,data,key=key)

    def _call(self,op,data=None,*,key=None):
        now=self.now()
        body=core.raw({"stamp":now,"nonce":secrets.token_hex(16),"run":self.run,
              "case":self.case,"op":op,"data":data})
        envelope={"body":body,"signature":core.mac(key or self.keys["SHADOW_BROKER_KEY"],
                  "sam-private-broker-network-v1\n"+body)}
        env={"PATH":os.environ["PATH"],**self.keys,"SHADOW_RUN":self.run,"SHADOW_EXPIRES":str(self.expiry)}
        cmd=["node",str(Path(__file__).parent/"apex-coordinator/broker_service_sqlite_fixture.mjs"),self.database,str(now)]
        out=subprocess.run(cmd,input=core.raw(envelope),capture_output=True,text=True,env=env,timeout=15,check=True)
        return json.loads(out.stdout)


class ReplayDurable(Durable):
    """No outbound discovery: only replay the already captured synthetic inputs."""
    def budget(self,**kw):return lambda count:True


def fixture_dispatch(task,payload,reserve):
    """Child-only fixture results; never calls DNS, TLS, Globalping or witness."""
    assert not any(k in os.environ for k in ("GITHUB_TOKEN","SAM_APEX_CF_TOKEN","SAM_APEX_COORDINATOR_HMAC"))
    if task in warm_probe.BUDGETED:
        if reserve(4) is not True:raise dns.ControllerError("Synthetic budget refused")
    return payload["synthetic_result"]


class FixtureProbes:
    def __init__(self,fixture,replay=False):
        self.f,self.replay=fixture,replay
        self.supervisor=None if replay else warm_probe.Supervisor(
            fixture.sink.controls,{"PATH":os.environ["PATH"],"GITHUB_TOKEN":"fixture-only",
            "SAM_APEX_CF_TOKEN":"fixture-only","SAM_APEX_COORDINATOR_HMAC":"fixture-only"},
            command=[sys.executable,"-u",str(Path(__file__).resolve()),"--probe-child"])
        if self.supervisor:fixture.addCleanup(self.supervisor.close)
    def prewarm(self):
        self.supervisor.prewarm()
    def ensure_hot(self):
        self.supervisor.ensure_hot()
    def hot_ready(self):
        return self.supervisor.hot_ready()
    def maintain_hot(self):
        self.supervisor.maintain_hot()
    def wake(self):
        if self.supervisor:self.supervisor.wake()
    def close(self):
        if self.supervisor:self.supervisor.close()
    def result(self,task,payload):
        f=self.f
        if task=="bunny-start":return deepcopy(f.bunny)
        if task=="cf-start":return deepcopy(f.cf)
        if task=="bunny":
            state=deepcopy(payload["state"])
            state["surveyed_at"]=f.stamp(f.fixed_now)
            return {"state":state,"checks":{},"alerts":[{"rrtype":"A","kind":"https_failure",
                     "records":["84.17.46.51"],"added":[],"removed":[]}] if f.alert else [],"desired":deepcopy(f.bunny)}
        if task=="A":return {"state":payload["state"],"diagnostics":{"bootstrap_diagnostics":{}},
                         "answer":["sync",list(f.cf["A"]),"DUAL_SYNC",1]}
        if task=="AAAA":return {"state":payload["state"],"diagnostics":{},
                            "answer":["sync",list(f.cf["AAAA"]),"DUAL_SYNC"]}
        if task=="publication":return {"verified":True}
        raise AssertionError(task)
    def run(self,task,payload,*,control,reserve_probe=None):
        assert control==self.f.sink.controls()
        # Independent broker reconstruction consumes only trusted, fixed
        # synthetic results, never a second child or external budget.
        proof=json.loads(core.raw(self.result(task,payload)))
        if self.replay:
            if task in warm_probe.BUDGETED:assert reserve_probe(4)
            return proof
        began=time.monotonic()
        result=self.supervisor.run(task,{"synthetic_result":proof},control=control,reserve_probe=reserve_probe)
        if task in ("cf-start","bunny-start"):
            print("MANAGED_CHILD_SECONDS",task,round(time.monotonic()-began,3),flush=True)
        return result


class IntegratedService(TestCase):
    actor="northflank"
    replay_only=False
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.sink=Sink(Path(tmp.name)/"providers.db")
        # This bridge intentionally holds legacy deSEC-only history. Baseline
        # for this specific test uses a matched synthetic managed inventory.
        self.sink.access(lambda d:d["ds"]["A"]["records"].remove("1.1.1.1"),write=True)
        self.cf=deepcopy(fixtures.SwitchTests.cf);self.bunny=deepcopy(fixtures.SwitchTests.bunny)
        self.alert=False;self.fixed_now=datetime.now(timezone.utc).replace(microsecond=0)
        self.keys={k:secrets.token_hex(32) for k in core.KEYS}
        self.co=self.make_coordinator(Path(tmp.name)/"coordinator.db")
        self.assertTrue(self.co.call("bootstrap",{"control":self.sink.controls(),
                             "ordinaryCheckpoint":checkpoint(self.sink.recovery()[0])})["accepted"])
        self.seed_payload={"A":apex_ipv4.empty(),"AAAA":reconcile_state.empty(),"bunny":bunny_watch.empty(),"alerts":[]}
        for k in ("A","AAAA"):
            ds=list(self.sink.snapshot()[k].records)
            baseline=sorted(ip for ip,(_,r) in self.sink.source().items() if r["type"]==k and ip not in self.cf[k])
            self.seed_payload[k].update(control="open",baseline=baseline,desec_managed=list(self.cf[k]),known_desec=ds,
                       providers={"cloudflare":list(self.cf[k]),"desec":ds})
        self.seed_payload["bunny"]["published"]={ip:{"failures":0,"incident":False} for ips in self.bunny.values() for ip in ips}
        self.seed_payload=validated(self.seed_payload)
        self.probes=FixtureProbes(self,replay=self.replay_only);self.replay_probes=FixtureProbes(self,replay=True)
        self.broker=service_broker.ServiceBroker(self.co,self.sink,self.sink.controls,
                 lambda n:self.cf if n==4 else self.bunny,independent_plan=self.independent_plan,
                 independent_checkpoint=self.independent_checkpoint)
        self.rpc=service_broker.RPC(self.broker,self.actor,self.keys["APEX_ADMISSION_"+self.actor.upper()+"_KEY"])
        self.sent=[];self.beats=[]
        self.components=self.build_components(actor=self.actor)
        self.durable=self.components.durable
        status=self.rpc({"op":"status"})
        self.assertEqual(self.durable.seed(epoch=status["epoch"],control=self.sink.controls(),
                         verified_payload=self.seed_payload,before=self.sink.source())["generation"],1)
        self.assertFalse(self.durable.budget(epoch=status["epoch"],control=self.sink.controls(),scope="routine")(4))
        self.age_probe_seed()
        self.planner=self.components.planner
        self.runner=self.components.runner
        self.runtime=self.components.runtime
        self.reporter=self.components.reporter

    def build_components(self, *, actor="northflank", rpc=None):
        return assemble(actor=actor,rpc=rpc or self.rpc,providers=self.sink.readers,
            read_states=self.states,read_controls=self.sink.controls,probes=self.probes,
            controlled_discover=lambda n,c:self.probes.run("cf-start",{},control=c),
            managed_history=lambda _:(),source_ready=lambda:True,minimum_ttl=lambda:900,
            verify_bunny_mirror=lambda *a,**kw:True,now=lambda:self.fixed_now,start_token="synthetic",
            send_chat=lambda msg:self.sent.append(msg) is None,
            heartbeat=lambda:self.beats.append("beat") is None)

    def make_coordinator(self,path):
        return LocalCoordinator(path,self.keys)
    def age_probe_seed(self):
        self.co.offset=0  # advance fixture clock beyond conservative prior-spend window

    @staticmethod
    def stamp(dt):return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    def states(self):
        return {int(k):dns.MaintenanceState("closed" if v["mode"]=="STOP" else "open",
                   closed_at=v["revision"] if v["mode"]=="STOP" else None,updated_at=v["revision"])
                for k,v in self.sink.controls().items()}
    def make_planner(self,durable,*,replay=False):
        return ManagedPlanner(providers=self.sink.readers,read_states=self.states,load_checkpoints=lambda:None,
          source_ready=lambda:True,minimum_ttl=lambda:900,verify_bunny_mirror=lambda *a,**kw:True,
          now=lambda:self.fixed_now,durable=durable,start_token="synthetic",probes=self.replay_probes if replay else self.probes)
    def independent_plan(self,control):
        # Separate actual planner reconstruction; reads same trusted synthetic
        # probe values, never reserves or spends a second external probe.
        return self.make_planner(ReplayDurable(self.rpc,providers=self.sink.readers,
                                               read_controls=self.sink.controls),replay=True)(control)
    def independent_checkpoint(self,c,state):
        if c["op"]=="checkpoint-seed":
            return c["payload"]==self.seed_payload and c["source"]==digest(live_view(self.sink.source()))
        proposal=self.independent_plan(c["control"])
        return proposal.plan is None and c["payload"]==proposal.durable["payload"] and c["generation"]==proposal.durable["generation"] and c["source"]==digest(live_view(proposal.before))
    def make_reporter(self,send=None):
        return Reporter(self.rpc,send_chat=send or (lambda msg:self.sent.append(msg) is None),
                   heartbeat=lambda:self.beats.append("beat") is None,
                   read_controls=self.sink.controls)
    def change(self,n,mode,i=0):
        dt=self.fixed_now-timedelta(seconds=20-i)
        self.sink.change(n,mode,self.stamp(dt))
    def test_managed_routine_checkpoint_and_outbox(self):
        self.cf["A"]=("104.21.65.88",)
        self.alert=True
        result=self.runtime.tick(scheduled=True)
        self.assertEqual(result.status,"routine-verified")
        self.assertEqual(self.sink.calls(),["cloudflare","desec"])
        self.assertIn("104.21.65.88",self.sink.snapshot()["A"].records)
        self.assertNotIn("104.21.65.87",self.sink.snapshot()["A"].records)
        self.assertEqual(self.reporter.scheduled(result),"acknowledged")
        self.assertEqual(self.reporter.scheduled(result),"no-heartbeat")
        self.assertEqual(len(self.beats),1)
        epochs=self.rpc({"op":"routine-report-list","after":0})["epochs"]
        self.assertEqual(len(epochs),1)
        self.assertEqual(self.rpc({"op":"routine-report-get","epoch":epochs[0]})["completion"]["kind"],"routine")
        self.assertGreater(self.reporter.collect(),0)
        items=self.rpc({"op":"notification-list","after":0})["items"]
        self.assertEqual({x["kind"] for x in items},{"routine","bunny"})
        # A lost acknowledgement must survive client/Node subprocess restart.
        first=items[0]["seq"];r=self.make_reporter(lambda _:False)
        self.assertEqual(r.notice(first),"held-uncertain")
        self.assertEqual(self.make_reporter().notice(first),"in-flight")
        for item in items[1:]:self.assertEqual(self.reporter.notice(item["seq"]),"acknowledged")
        self.assertEqual(len(self.sent),len(items)-1)
        # Monthly summary remains gated: queue a synthetic previous-month item
        # and prove the candidate cannot deliver before separate authorization.
        month=(self.fixed_now.replace(day=1)-timedelta(days=1)).strftime("%Y-%m")
        self.assertEqual(self.rpc({"op":"notification-month","month":month})["days"],[])
        self.assertTrue(self.rpc({"op":"notification-monthly","month":month,"message":"synthetic monthly summary"})["queued"])
        monthly=next(x for x in self.rpc({"op":"notification-list","after":0})["items"] if x["kind"]=="monthly")
        self.assertEqual(self.reporter.notice(monthly["seq"]),"held-monthly-owner")
        self.assertEqual(len(self.sent),len(items)-1)
        self.alert=False
        before=self.sink.calls()
        result=self.runtime.tick(scheduled=True)
        self.assertEqual(result.status,"routine-checkpoint-verified")
        self.assertEqual(self.sink.calls(),before)
        self.assertEqual(len(self.rpc({"op":"routine-report-list","after":0})["epochs"]),1)
        # A standby can read status but cannot mutate the checkpoint or report.
        secondary=service_broker.RPC(self.broker,"actions",self.keys["APEX_ADMISSION_ACTIONS_KEY"])
        self.assertEqual(secondary({"op":"status"})["owner"],"northflank")
        with self.assertRaises(dns.ControllerError):secondary({"op":"checkpoint-get"})
        with self.assertRaises(dns.ControllerError):secondary({"op":"notification-begin","seq":first})
        before=self.sink.calls()
        standby=Runtime(actor="actions",rpc=secondary,read_states=self.states,reserved=None,
                        discover_managed=None,managed_history=lambda _:())
        self.assertEqual(standby.tick(scheduled=True).status,"standby")
        cp=self.rpc({"op":"checkpoint-get"})
        bad=deepcopy(cp["checkpoint"]["payload"]);bad["alerts"].append(
            {"rrtype":"A","kind":"https_failure","records":["8.8.8.8"],"added":[],"removed":[]})
        with self.assertRaises(dns.ControllerError):
            self.rpc({"op":"checkpoint-save","epoch":cp["epoch"],"control":cp["control"],
                "generation":cp["checkpoint"]["generation"],"source":digest(live_view(self.sink.source())),"payload":bad})
        with self.assertRaises(dns.ControllerError):self.rpc({"op":"receipt","epoch":cp["epoch"],"stage":"desec","readback":"a"*64})
        self.assertEqual(self.sink.calls(),before)

    def test_all_six_through_runtime_with_signed_shadow_reports(self):
        initial=live_view(self.sink.source())
        for i,(number,mode) in enumerate((n,m) for n in (32,4,25) for m in ("STOP","START")):
            self.change(number,mode,i)
            began=time.monotonic()
            result=self.runtime.tick(scheduled=False)
            received=time.monotonic()
            self.assertEqual(result.status,"api-verified",(number,mode))
            self.assertIsNotNone(result.report)
            epoch=result.report.epoch
            self.assertIn(epoch,self.rpc({"op":"report-list","after":0})["epochs"])
            item=self.rpc({"op":"report-get","epoch":epoch})
            self.assertEqual(item["completion"]["issue"],str(number))
            done=time.monotonic()
            print("BROKER_RUNTIME",number,mode,round(done-began,3),flush=True)
            print("BROKER_TICK_REPORT_SECONDS",number,mode,round(received-began,3),round(done-received,3),flush=True)
        self.assertEqual(live_view(self.sink.source()),initial)
        # Latest managed receipt is reconstructed and fake authority evidence
        # persists independently of delivery. No actual DNS or Chat traffic.
        self.assertEqual(self.reporter.observe_switch(epoch,authoritative=lambda *a,**kw:
             BackgroundSample(True,True) if kw["full"] else True),"full")
        self.assertEqual(self.reporter.deliver_observed(epoch),"observed-delivered")
        self.assertEqual(self.reporter.deliver_observed(epoch),"observed-delivered")
        self.assertGreaterEqual(len(self.sent),3)

    def test_normal_fanout_does_not_wait_for_delayed_inventory(self):
        self.sink.access(lambda d:d["cf"].append({"id":"f"*32,**fixtures.row("9.9.9.9")}),write=True)
        entered,release=Event(),Event()
        original=self.sink.send
        def delayed(stage,request):
            if stage=="recovery":
                entered.set()
                if not release.wait(10):raise RuntimeError("synthetic inventory timeout")
            return original(stage,request)
        self.sink.send=delayed
        results=[]
        worker=Thread(target=lambda:results.append(self.runner.ordinary_normal()),daemon=True)
        worker.start()
        try:
            self.assertTrue(entered.wait(10))
            deadline=time.monotonic()+10
            while "9.9.9.9" not in self.sink.snapshot()["A"].records and time.monotonic()<deadline:time.sleep(.05)
            self.assertIn("9.9.9.9",self.sink.snapshot()["A"].records)
            self.assertNotIn("9.9.9.9",checkpoint(self.sink.recovery()[0])["records"])
        finally:
            release.set();worker.join(15)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results,[({"recovery":"verified","desec":"verified"},True)])
        self.assertEqual(self.sink.calls(),["desec","recovery"])
        self.assertIn("9.9.9.9",checkpoint(self.sink.recovery()[0])["records"])

    def test_managed_providers_can_each_finish_first(self):
        # Exercise the broker path as well as the direct provider adapter.
        from threading import Barrier
        original = self.sink.send
        initial = live_view(self.sink.source())
        for i, (number, mode) in enumerate(((4,"STOP"),(4,"START"),(25,"STOP"),(25,"START"))):
            self.change(number, mode, i)
            rendezvous = Barrier(2, timeout=10)
            completed = Event()
            first = "desec" if i in (0,3) else "cloudflare"
            def together(stage, request):
                rendezvous.wait()
                if stage == first:
                    original(stage, request)
                    completed.set()
                else:
                    self.assertTrue(completed.wait(10))
                    original(stage, request)
            self.sink.send = together
            try:
                result = self.runtime.tick(scheduled=False)
                self.assertEqual(result.status, "api-verified", (number, mode))
                self.assertEqual(self.sink.calls()[-2], first)
                self.assertCountEqual(self.sink.calls()[-2:], ["cloudflare","desec"])
            finally:
                self.sink.send = original
        self.assertEqual(live_view(self.sink.source()), initial)

    def test_ordinary_switch_parallel_with_recovery_boundaries(self):
        initial=live_view(self.sink.source())
        original=self.sink.send
        for i,mode in enumerate(("STOP","START")):
            entered,release=Event(),Event()
            results=[];errors=[]
            base_calls=len(self.sink.calls())
            # Delay Cloudflare before mutation; deSEC must finish while it waits.
            def delayed(stage,request):
                if stage=="cloudflare":
                    entered.set()
                    if not release.wait(15):raise RuntimeError("synthetic Cloudflare timeout")
                return original(stage,request)
            self.sink.send=delayed
            self.change(32,mode,i)
            def run():
                try:results.append(self.runtime.tick(scheduled=False))
                except Exception as exc:errors.append(type(exc).__name__)
            worker=Thread(target=run,daemon=True);worker.start()
            try:
                self.assertTrue(entered.wait(15))
                deadline=time.monotonic()+15
                while "desec" not in self.sink.calls()[base_calls:] and time.monotonic()<deadline:time.sleep(.1)
                self.assertEqual(self.sink.calls()[base_calls:],["recovery","desec"] if mode=="STOP" else ["desec"])
                self.assertEqual(self.sink.recovery()[0]["phase"],"paused")
            finally:
                release.set();worker.join(25);self.sink.send=original
            self.assertFalse(worker.is_alive());self.assertEqual(errors,[])
            self.assertEqual(results[0].status,"api-verified")
            self.assertEqual(self.sink.calls()[base_calls:],["recovery","desec","cloudflare"] if mode=="STOP" else ["desec","cloudflare","recovery"])
        self.assertEqual(live_view(self.sink.source()),initial)

    initial_heartbeat_timeout=20

    def test_real_webhook_listener_and_same_process(self):
        # Real scheduled normal cycle/heartbeat first, then signed HTTP STOP/START.
        secret=secrets.token_bytes(32)
        service=self.components.service(secret=secret,poll=60,report_interval=60)
        server=Server(("127.0.0.1",0),service)
        thread=Thread(target=server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        service.start();thread.start()
        def wait(mode):
            until=time.monotonic()+20
            while time.monotonic()<until:
                if self.co.state()["applied"]["32"]["mode"]==mode:return
                time.sleep(.08)
            self.fail("resident switch timeout")
        def req(method,path,headers=None,body=None):
            c=HTTPConnection("127.0.0.1",server.server_port,timeout=3)
            try:
                c.request(method,path,body=body,headers=headers or {});r=c.getresponse();r.read();return r.status
            finally:c.close()
        def event(mode,i):
            self.change(32,mode,i)
            row=self.sink.controls()["32"];stopped=mode=="STOP"
            body=json.dumps({"repository":{"full_name":REPOSITORY,"id":REPOSITORY_ID},
                 "action":"closed" if stopped else "reopened",
                 "issue":{"number":32,"id":ISSUES[32],"state":"closed" if stopped else "open",
                   "closed_at":row["revision"] if stopped else None,"updated_at":row["revision"]}}).encode()
            headers={"X-Hub-Signature-256":"sha256="+hmac.new(secret,body,hashlib.sha256).hexdigest(),
                     "X-GitHub-Event":"issues","X-GitHub-Delivery":str(uuid4())}
            self.assertEqual(req("POST",WEBHOOK_PATH,{**headers,"X-Hub-Signature-256":"bad"},body),403)
            began=time.monotonic()
            self.assertEqual(req("POST",WEBHOOK_PATH,headers,body),204)
            wait(mode)
            print("BROKER_WEBHOOK",mode,round(time.monotonic()-began,3),flush=True)
            self.assertEqual(req("POST",WEBHOOK_PATH,headers,body),204)
        try:
            startup=time.monotonic()
            until=startup+self.initial_heartbeat_timeout
            while not self.beats and time.monotonic()<until:time.sleep(.05)
            self.assertEqual(len(self.beats),1)
            print("BROKER_INITIAL_HEARTBEAT",round(time.monotonic()-startup,3),flush=True)
            self.assertEqual(self.sink.calls(),[])
            self.assertEqual(req("GET","/health"),204)
            event("STOP",0);event("START",1)
            self.assertEqual(req("GET","/health"),204)
            self.assertTrue(service.alive())
            calls=self.sink.calls()
            self.assertEqual(calls[0],"recovery")
            self.assertEqual(set(calls[1:3]),{"cloudflare","desec"})
            self.assertEqual(set(calls[3:5]),{"cloudflare","desec"})
            self.assertEqual(calls[5:],["recovery"])
        finally:
            server.shutdown();server.server_close()
            self.assertTrue(service.close())


if __name__=="__main__" and len(sys.argv)==3 and sys.argv[1]=="--probe-child":
    warm_probe.dispatch=fixture_dispatch
    warm_probe.child_main(int(sys.argv[2]))
