"""Isolated Actions receiver and private adapters. All provider I/O is synthetic."""
import base64,json,secrets,sys,time,unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock
import actions_bridge as wake
import broker_providers as bp
import broker_service_shadow as service
from broker_private_plan import PrivatePlanner
import test_broker_service_shadow as fixture
import ordinary_state as store
import warm_routine as routine
from warm_provider_adapters import digest,live_view,require
from qualify_broker_network_shadow import RemoteCoordinator

class AdapterBroker(service.ServiceBroker):
    def independent_reserve(self,state,command):
        expected=super().independent_reserve(state,command)
        planner=PrivatePlanner(lambda c:state if c=={"op":"status"} else None,self.controls,self.private)
        if command["kind"]=="ordinary-normal":
            plan=planner.ordinary_normal()
        elif command["kind"]=="routine":
            p=self.independent_plan(self.controls())
            plan=planner.managed_normal(p.before,p.initial,p.plan,expected_control=self.controls(),
                routine_checkpoint=p.durable,expected_epoch=p.epoch)
        else:
            n=int(command["issue"])
            state_now=self.states()[n]
            desired=self.discovery(n) if n!=32 and state_now.state=="open" else None
            plan=planner.switch(n,state_now,desired=desired,history=())
        require(digest(plan._proposal)==digest(expected),"Independent adapter plan mismatch")
        self.prepared=(plan,expected)
        return expected

    def dispatch_provider(self,claim,request):
        plan,expected=self.prepared
        def guard(c):
            s=self.coordinator.state()
            a=s["active"]
            return (s["owner"]==c["actor"]==a["actor"] and a["epoch"]==c["epoch"]
              and a["stages"][c["stage"]]=="in-flight" and a["plan"]==expected["plan"]
              and self.controls()==a["control"] and self._compile(s,c["stage"])==request)
        plan.execute(claim,owner="actions",reservation=expected,guard=guard)

class IntegratedActions(fixture.IntegratedService):
    actor="actions"
    replay_only=True
    config=None
    def make_coordinator(self,path):
        self.case="service-actions" if self._testMethodName=="switches" else "service-wakes"
        if self.config:
            self.keys=self.config["keys"]
            return RemoteCoordinator(self.config["endpoint"],self.config["run"],self.case,self.keys)
        co=fixture.LocalCoordinator(path,self.keys)
        co.case=self.case
        co.offset=0
        return co

    def age_probe_seed(self):
        self.assertTrue(self.co.call("fixture-known-zero-spend")["accepted"])

    def setUp(self):
        super().setUp()
        self.key=secrets.token_hex(32)
        self.revision=secrets.token_hex(20)
        self.acks=[]
        self.event=None
        self.creds={s:secrets.token_hex(32) for s in bp.STAGES}
        self.grants={s:digest([s,v]) for s,v in self.creds.items()}
        self.registry=dict(self.grants)
        sessions=iter(Mock(request=self.wire(s)) for s in bp.STAGES)
        private=bp.bind(self.creds,attest=lambda s,v:digest([s,v]),enrolled=lambda:self.registry,
                        acknowledge=self.ack,session_factory=lambda:next(sessions))
        def normalize(d):
            d["revision"]=store.blob_sha(store.encode(d["recovery"]))
            for row in d["ds"].values():row["touched"]="seed"
        self.sink.access(normalize,write=True)
        b=AdapterBroker(self.co,self.sink,self.sink.controls,self.broker.discovery,
                   independent_plan=self.independent_plan,independent_checkpoint=self.independent_checkpoint)
        b.private,b.states=private,self.states
        self.rpc.broker=self.broker=b
        self.execute=wake.runtime_executor(self.components,bunny_only=self.bunny_only)

    def wire(self,s):
        def request(method,url,**kw):
            self.assertEqual(kw["headers"]["Authorization"].split()[1],self.creds[s])
            def reply(body,code=200):
                return SimpleNamespace(status_code=code,headers={},json=lambda:body)
            if method!="GET":
                self.sink.send(s,(method,url,kw["json"]))
                if s=="recovery":
                    self.sink.access(lambda d:d.update(revision=store.blob_sha(store.encode(d["recovery"]))),write=True)
                return reply({"success":True})
            if s=="cloudflare":
                rows=self.sink.cf_rows()
                return reply(dict(success=True,result=rows,result_info=dict(total_pages=1,
                     total_count=len(rows),page=1,count=len(rows))))
            if s=="desec":
                return reply([dict(domain=fixture.dns.DOMAIN,subname="",type=k,**v)
                    for k,v in self.sink.access()["ds"].items() if v])
            val,sha=self.sink.recovery()
            return reply(dict(type="file",encoding="base64",sha=sha,
                         content=base64.b64encode(store.encode(val)).decode()))
        return request

    def ack(self,c,g):
        item=dict(claim=c,grant=g)
        if g!=self.registry[c["stage"]] or not self.co.call("ack",item)["accepted"]:return False
        self.acks.append(item)
        return True

    def bunny_only(self):
        control=self.sink.controls()
        loaded=self.durable.load(control)
        inv=routine.Inventory(self.sink.source(),self.sink.snapshot)
        _,alerts,changes,mode,error=fixture.bunny_watch.production_cycle(
            loaded["payload"]["bunny"],self.fixed_now,routine.CFAAAA(inv,lambda:True),
            lambda:self.states()[25].state,verify=lambda *a,**kw:True,
            reserve_probe=self.durable.budget(epoch=loaded["epoch"],control=control,scope="routine"),
            probe_runner=lambda task,payload,**kw:self.probes.run(task,payload,control=control,**kw))
        return not changes and not alerts and error is None and mode=="open" and control==self.sink.controls()

    def receive(self,data):
        def authorize(kind):
            return (self.co.state()["owner"]=="actions" and self.grants==self.registry,self.event)
        def consume(run,nonce,stamp):
            return self.co.call("consume",dict(run=run,nonce=nonce,stamp=stamp))["accepted"]
        raw=wake.encode(data)
        body,sig=wake.receive(raw,wake.mac(self.key,b"wake",raw),key=self.key,revision=self.revision,
              consume=consume,authorize=authorize,execute=self.execute)
        self.assertEqual(sig,wake.mac(self.key,b"receipt",body))
        self.assertEqual(json.loads(body)["request"],wake.hashlib.sha256(raw).hexdigest())
        return json.loads(body)["result"]

    def packet(self,kind,i):
        return dict(run=str(i),nonce=secrets.token_hex(16),stamp=int(time.time()),kind=kind,
                    revision=self.revision,event=wake.event_id(self.event))

    def restart(self):
        if self.config:self.co.reset_and_verify()
        for item in self.acks:
            c=item["claim"]
            self.assertEqual(self.co.call("read-ack",dict(epoch=c["epoch"],stage=c["stage"]))["result"],item)
        self.assertEqual(len(self.acks),len(self.sink.calls()))
        if self.config:print("NETWORK",self.case,self.co.timing())

    def switches(self):
        initial=live_view(self.sink.source())
        for i,(n,m) in enumerate((n,m) for n in (32,4,25) for m in ("STOP","START")):
            self.change(n,m,i)
            v=self.states()[n]
            self.event=(n,v.state,v.updated_at,datetime.fromisoformat(v.updated_at))
            start=time.monotonic()
            self.assertEqual(self.receive(self.packet("switch",i+1))["status"],"api-verified")
            print(n,m,round(time.monotonic()-start,3),len(self.acks),flush=True)
        self.assertEqual(initial,live_view(self.sink.source()))
        self.assertEqual(len(self.rpc({"op":"report-list","after":0})["epochs"]),6)
        self.restart()

    def wakes(self):
        p=self.packet("bunny",1)
        self.registry["desec"]="0"*64
        with self.assertRaises(fixture.dns.ControllerError):self.receive(p)
        self.registry=dict(self.grants)
        self.receive(p)
        self.assertFalse(self.sink.calls() or self.beats)
        self.cf["A"]=("104.21.65.88",)
        self.alert=True
        self.receive(self.packet("routine",2))
        self.assertEqual(self.sink.calls(),["cloudflare","desec"])
        self.assertEqual(self.beats,["beat"])
        self.reporter.collect()
        items=self.rpc({"op":"notification-list","after":0})["items"]
        self.assertEqual({x["kind"] for x in items},{"routine","bunny"})
        self.restart()
        self.assertEqual(self.rpc({"op":"notification-list","after":0})["items"],items)
        for x in items:self.assertEqual(self.reporter.notice(x["seq"]),"acknowledged")
        for replay in (self.packet("bunny",1),dict(self.packet("bunny",3),nonce=p["nonce"])):
            with self.assertRaisesRegex(fixture.dns.ControllerError,"Duplicate wake"):self.receive(replay)
        print("GRANT REPLAY BUNNY ROUTINE HEARTBEAT OUTBOX OK")

if __name__=="__main__":
    if sys.argv[1:]==["remote"]:IntegratedActions.config=json.load(sys.stdin)
    suite=unittest.TestSuite(IntegratedActions(m) for m in ("wakes","switches"))
    sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
