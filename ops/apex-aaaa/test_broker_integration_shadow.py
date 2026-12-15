"""Persistent fake provider operations only: no DNS credentials/network."""
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
import time
from types import SimpleNamespace
import unittest

import broker_integration_shadow as integration
import broker_scope_shadow as scope
import controller as dns
import ordinary_apex as ordinary
import ordinary_state
import test_apex_switch as fixtures
from warm_provider_adapters import checkpoint, digest, live_view, pair

def js_stable(value):
    # JSON.stringify enumerates integer property names before other keys,
    # even when the operator's stable() sorts keys lexicographically.
    if isinstance(value,dict):
        def order(k):
            return (0,int(k)) if k.isdigit() and str(int(k))==k and int(k)<2**32-1 else (1,k)
        return {k:js_stable(value[k]) for k in sorted(value,key=order)}
    if isinstance(value,list): return [js_stable(v) for v in value]
    return value

class Sink:
    def __init__(self, path):
        self.path = str(path)
        self.readers = SimpleNamespace(source=self.source, bulk=SimpleNamespace(snapshot_pair=self.snapshot),
                                       store=SimpleNamespace(read=self.recovery))
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS provider (id INTEGER PRIMARY KEY, body TEXT)")
            if not db.execute("SELECT id FROM provider").fetchone():
                cf, ds, _ = fixtures.SwitchTests().configured()
                rows = cf.list_name(dns.DOMAIN)
                rec = ordinary_state.initial([fixtures.row(fixtures.SwitchTests.ordinary_a,"Render",tags=["provider:render"]),
                                              fixtures.row(fixtures.SwitchTests.ordinary_aaaa,"Fly.io",settings={"ipv6_only":True})])
                data = {"cf":rows,"ds":{k:asdict(v.snapshot()) for k,v in ds.items()},
                        "recovery":rec,"revision":"a"*40,"calls":[],"pending":None,"failure":None,
                        "controls":{k:{"mode":"START","revision":"2026-12-01T00:00:00Z"} for k in ("4","25","32")}}
                db.execute("INSERT INTO provider VALUES(1,?)",(json.dumps(data),))

    def access(self, fn=lambda d:d, *, write=False):
        with sqlite3.connect(self.path,timeout=5) as db:
            if write: db.execute("BEGIN IMMEDIATE")
            data=json.loads(db.execute("SELECT body FROM provider WHERE id=1").fetchone()[0])
            result=fn(data)
            if write: db.execute("UPDATE provider SET body=? WHERE id=1",(json.dumps(data),))
            return result

    def cf_rows(self): return self.access(lambda d:d["cf"])
    def source(self): return ordinary.inventory_rows(self.cf_rows())
    def snapshot(self):
        return self.access(lambda d:{k:None if v is None else dns.Snapshot(tuple(v["records"]),v["ttl"],v["touched"])
                                     for k,v in d["ds"].items()})
    def recovery(self): return self.access(lambda d:(d["recovery"],d["revision"]))
    def controls(self): return self.access(lambda d:d["controls"])
    def change(self,n,mode,revision):
        self.access(lambda d:d["controls"].update({str(n):{"mode":mode,"revision":revision}}),write=True)
    def calls(self): return self.access(lambda d:d["calls"])
    def failure(self,mode): self.access(lambda d:d.update(failure=mode),write=True)

    def apply(self,d,stage,request):
        method,url,p=request
        if stage=="cloudflare":
            assert (method,url)==("POST",scope.dual_controller.CF_URL+"/batch")
            delete={x["id"] for x in p.get("deletes",[])}
            assert delete <= {r["id"] for r in d["cf"]}
            d["cf"]=[r for r in d["cf"] if r["id"] not in delete]
            d["cf"].extend({"id":secrets.token_hex(16),**r} for r in p.get("posts",[]))
        elif stage=="desec":
            assert (method,url)==("PATCH",scope.BULK_URL)
            for row in p:
                assert row["subname"]=="" and row["type"] in ("A","AAAA")
                d["ds"][row["type"]]=None if not row["records"] else {
                    "records":row["records"],"ttl":row["ttl"],"touched":str(len(d["calls"]))}
        else:
            assert stage=="recovery" and (method,url)==("PUT",ordinary_state.URL)
            assert p["sha"]==d["revision"] and p["branch"]==ordinary_state.BRANCH
            d["recovery"]=ordinary_state.decode(base64.b64decode(p["content"]))
            d["revision"]=hashlib.sha1(ordinary_state.encode(d["recovery"])).hexdigest()

    def send(self,stage,request):
        def update(d):
            d["calls"].append(stage)
            mode=d["failure"];d["failure"]=None
            if mode=="delayed": d["pending"]=[stage,request]
            elif mode!="reject": self.apply(d,stage,request)
            return mode
        if self.access(update,write=True): raise RuntimeError("synthetic unknown outcome")

    def settle(self):
        def update(d):
            self.apply(d,*d["pending"]);d["pending"]=None
        self.access(update,write=True)

class Integration(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.sink=Sink(Path(self.tmp.name)/"providers.db")
        self.keys={k:secrets.token_hex(32) for k in integration.KEYS}
        self.signers={role:Ed25519PrivateKey.generate() for role in ("approval","verification")}
        for role,name in (("approval","APPROVAL"),("verification","VERIFIER")):
            self.keys[f"APEX_OPERATOR_{name}_PUBLIC_KEY"]=self.signers[role].public_key().public_bytes_raw().hex()
        self.co=integration.Coordinator(Path(self.tmp.name)/"coordinator.db",self.keys)
        self.broker=integration.Broker(self.co,self.sink,self.sink.controls,
              lambda n:fixtures.SwitchTests.cf if n==4 else fixtures.SwitchTests.bunny)
        self.assertTrue(self.co.call("bootstrap",{"control":self.sink.controls(),
                        "ordinaryCheckpoint":checkpoint(self.sink.recovery()[0])})["accepted"])

    def env(self,cmd,actor="actions",**kw):
        return integration.writer_envelope(actor,self.keys["APEX_ADMISSION_"+actor.upper()+"_KEY"],cmd,**kw)
    def ask(self,cmd,actor="actions",**kw): return self.broker.request(self.env(cmd,actor),**kw)
    def reserve(self,n=None,mode=None,revision="2026-12-02T00:00:00Z"):
        if n is not None:
            self.sink.change(n,mode,revision)
            self.assertTrue(self.ask({"op":"observe","control":self.sink.controls()})["accepted"])
        proposal=self.broker.independent_reserve(self.co.state(),{"kind":"ordinary-normal" if n is None else "switch","issue":str(n)})
        self.assertTrue(self.ask(proposal)["accepted"],proposal)
        return self.co.state()["active"]
    def command(self,a,stage): return {"op":"dispatch","epoch":a["epoch"],"stage":stage,"source":a["plan"]["source"]}
    def dispatch(self,a,stage,**kw):
        r=self.ask(self.command(a,stage),**kw)
        self.assertTrue(r["accepted"],r);self.assertEqual(r["result"]["status"],"verified",r)
    def complete(self,a):
        self.assertTrue(self.ask({"op":"complete","epoch":a["epoch"],"source":a["plan"]["source"]})["accepted"])
    def manual_add(self):
        self.sink.access(lambda d:d["cf"].append({"id":"f"*32,**fixtures.row("9.9.9.9")}),write=True)

    def test_all_six_switches_preserve_order_and_restore(self):
        initial=live_view(self.sink.source()),pair(self.sink.snapshot()),self.sink.recovery()[0]
        started=time.monotonic()
        for n in (32,4,25):
            for mode in ("STOP","START"):
                a=self.reserve(n,mode,"2026-12-02T00:00:00Z" if mode=="STOP" else "2026-12-03T00:00:00Z")
                sequence=("recovery","cloudflare","desec") if n==32 and mode=="STOP" else (
                     ("cloudflare","desec","recovery") if n==32 else ("cloudflare","desec"))
                if mode=="STOP" and n==32:
                    self.assertFalse(self.ask(self.command(a,"desec"))["accepted"])
                if mode=="START" and n==32:
                    self.assertFalse(self.ask(self.command(a,"recovery"))["accepted"])
                if n!=32: self.assertFalse(self.ask(self.command(a,"desec"))["accepted"])
                before=len(self.sink.calls())
                for stage in sequence:self.dispatch(a,stage)
                self.complete(a)
                self.assertEqual(self.sink.calls()[before:],list(sequence))
        self.assertEqual((live_view(self.sink.source()),pair(self.sink.snapshot()),self.sink.recovery()[0]),initial)
        print(f"Integrated six-switch synthetic wall time: {time.monotonic()-started:.3f}s")

    def test_normal_fanout_independent_parallel_and_reduction(self):
        self.manual_add();a=self.reserve()
        claimed=Event();release=Event()
        def hold(): claimed.set();self.assertTrue(release.wait(10))
        with ThreadPoolExecutor(max_workers=2) as pool:
            future=pool.submit(self.ask,self.command(a,"recovery"),after_claim=hold)
            try:
                self.assertTrue(claimed.wait(10))
                self.dispatch(a,"desec")
                self.assertEqual(self.sink.calls(),["desec"])
                self.assertIn("9.9.9.9",pair(self.sink.snapshot())["A"]["records"])
            finally: release.set()
            self.assertEqual(future.result(timeout=10)["result"]["status"],"verified")
        self.complete(a)
        self.sink.access(lambda d:d.update(cf=[r for r in d["cf"] if r["content"]!="9.9.9.9"]),write=True)
        a=self.reserve();self.dispatch(a,"recovery");self.dispatch(a,"desec");self.complete(a)
        self.assertNotIn("9.9.9.9",pair(self.sink.snapshot())["A"]["records"])
        self.assertNotIn("9.9.9.9",checkpoint(self.sink.recovery()[0])["records"])
        before=self.sink.calls()
        from unittest.mock import patch
        with patch.object(self.sink.readers.bulk,"snapshot_pair",side_effect=AssertionError("idle read")):
            idle=self.broker.independent_reserve(self.co.state(),{"kind":"ordinary-normal"})
            self.assertEqual(idle,[{"desec":"standby"},True])
            self.assertIsNone(self.co.state()["active"])
        self.assertEqual(self.sink.calls(),before)

    def test_writer_cannot_bypass_or_tamper_and_standby_denied(self):
        self.manual_add();state=self.co.state()
        proposal=self.broker.independent_reserve(state,{"kind":"ordinary-normal"})
        proposal["plan"]["journal"]["targets"]["desec"]["A"]["records"].append("8.8.8.8")
        proposal["plan"]["targets"]["desec"]=digest(proposal["plan"]["journal"]["targets"]["desec"])
        self.assertFalse(self.ask(proposal)["accepted"])
        a=self.reserve()
        cmd=self.command(a,"desec")
        self.assertFalse(self.ask(cmd,"northflank")["accepted"])
        self.assertFalse(self.broker.request(self.env(cmd,path="/v1/apex-writer"))["accepted"])
        self.assertFalse(self.co.call("inspect",key=self.keys["APEX_ADMISSION_ACTIONS_KEY"])["accepted"])
        self.assertFalse(self.ask({**cmd,"op":"begin-stage"})["accepted"])
        forged={"op":"receipt","epoch":a["epoch"],"stage":"desec","readback":a["plan"]["targets"]["desec"]}
        self.assertFalse(self.ask(forged)["accepted"])
        with ThreadPoolExecutor(max_workers=2) as p:
            results=list(p.map(lambda _:self.ask(cmd),range(2)))
        self.assertEqual(sum(r["accepted"] for r in results),1)
        self.assertEqual(self.sink.calls(),["desec"])
        self.assertFalse(self.ask(cmd)["accepted"])

    def test_source_and_control_change_fail_closed(self):
        self.manual_add();a=self.reserve()
        self.sink.access(lambda d:d["cf"].append({"id":"d"*32,**fixtures.row("8.8.8.8")}),write=True)
        self.assertFalse(self.ask(self.command(a,"desec"))["accepted"])
        self.assertEqual(self.sink.calls(),[])
        self.assertTrue(self.ask({"op":"cancel-unstarted","epoch":a["epoch"]})["accepted"])
        a=self.reserve();self.sink.change(32,"STOP","2026-12-02T00:01:00Z")
        self.assertFalse(self.ask(self.command(a,"desec"))["accepted"])
        self.assertEqual(self.sink.calls(),[])

    def crash(self,after):
        self.manual_add();a=self.reserve();cmd=self.command(a,"desec")
        p=multiprocessing.get_context("fork").Process(target=self.ask,args=(cmd,),
                  kwargs={after:lambda:os._exit(73)})
        p.start();p.join(15)
        if p.is_alive():
            p.terminate();p.join()
        self.assertEqual(p.exitcode,73)
        self.assertEqual(self.co.state()["active"]["stages"]["desec"],"in-flight")
        self.assertFalse(self.ask(cmd)["accepted"])
        self.assertFalse(self.ask(cmd,"northflank")["accepted"])
        self.assertFalse(self.ask({"op":"complete","epoch":a["epoch"],"source":a["plan"]["source"]})["accepted"])
        self.assertEqual(self.sink.calls(),[] if after=="after_claim" else ["desec"])

    def test_crash_after_claim_before_send(self): self.crash("after_claim")
    def test_crash_after_send_before_receipt(self): self.crash("after_send")

    def handoff(self,op):
        s=self.co.state();now=int(time.time()*1000);e={"at":now,"receipt":"4"*64}
        pending=self.sink.access(lambda d:d["pending"])
        baselines={k:digest(self.broker._readback(k)) for k in ("cloudflare","desec","recovery")}
        b={"version":1,"scope":"apex-a-aaaa-only","op":op,"epoch":s["epoch"],"stateDigest":hashlib.sha256(integration.raw(js_stable(s)).encode()).hexdigest(),
           "from":"actions","to":"northflank","stamp":now,"nonce":secrets.token_hex(16),
           "drain":{"writer":"actions","schedulerDisabled":True,"runningJobs":0,"activeProcesses":0,"clientRequests":0,"evidence":e},
           "fences":{k:{"scope":"apex-a-aaaa-only","oldGrant":"123"[i]*64,"oldGrantDenied":True,
                       "newGrant":"456"[i]*64 if op=="activate" else None,"newGrantScoped":op=="activate","evidence":e} for i,k in enumerate(baselines)},
           "settlement":{k:{"stage":s["active"]["stages"].get(k,"not-in-plan") if s["active"] else "not-in-plan",
                          "terminal":not(pending and pending[0]==k),"pending":int(bool(pending and pending[0]==k)),
                          "disposition":"settled","baseline":v,"readback":v,"evidence":e} for k,v in baselines.items()},
           "control":self.sink.controls() if op=="activate" else None,
           "ordinaryCheckpoint":checkpoint(self.sink.recovery()[0]) if op=="activate" else None}
        body=integration.raw(b);h=hashlib.sha256(body.encode()).hexdigest()
        env={"body":body,**{r:key.sign(f"sam-apex-operator-ed25519-v2\n{r}\n{h}".encode()).hex()
                           for r,key in self.signers.items()}}
        return self.co.call("handoff",env)

    def test_delayed_provider_settlement_and_two_step_handoff(self):
        self.manual_add();a=self.reserve();self.dispatch(a,"recovery")
        self.sink.failure("delayed")
        r=self.ask(self.command(a,"desec"));self.assertEqual(r["result"]["status"],"uncertain")
        self.assertFalse(self.handoff("recover")["accepted"])
        self.assertFalse(self.handoff("activate")["accepted"])
        self.assertFalse(self.ask(self.command(a,"desec"))["accepted"])
        self.sink.settle()
        self.assertFalse(self.handoff("recover")["accepted"])
        self.assertFalse(self.handoff("activate")["accepted"])
        self.assertEqual(self.co.state()["active"]["stages"]["desec"],"uncertain")
        self.assertEqual(self.sink.calls(),["recovery","desec"])

    def test_verified_provider_two_step_handoff(self):
        self.manual_add();a=self.reserve()
        for stage in ("recovery","desec"):
            self.dispatch(a,stage)
        self.assertTrue(self.handoff("recover")["accepted"])
        self.assertIsNone(self.co.state()["owner"])
        self.assertTrue(self.handoff("activate")["accepted"])
        self.assertEqual(self.co.state()["owner"],"northflank")
        self.assertFalse(self.ask({"op":"observe","control":self.sink.controls()})["accepted"])
        self.assertTrue(self.ask({"op":"observe","control":self.sink.controls()},"northflank")["accepted"])
        self.assertEqual(self.sink.calls(),["recovery","desec"])
        # Give the new owner a real synthetic change. An unchanged cycle
        # must no longer generate a reservation for either controller.
        self.sink.access(lambda d:d.update(cf=[r for r in d["cf"] if r["content"]!="9.9.9.9"]),write=True)
        proposal=self.broker.independent_reserve(self.co.state(),{"kind":"ordinary-normal"})
        self.assertFalse(self.ask(proposal)["accepted"])
        self.assertTrue(self.ask(proposal,"northflank")["accepted"])
        fresh=self.co.state()["active"]
        for stage in ("recovery","desec"):
            r=self.ask(self.command(fresh,stage),"northflank")
            self.assertEqual(r["result"]["status"],"verified")
        self.assertTrue(self.ask({"op":"complete","epoch":fresh["epoch"],"source":fresh["plan"]["source"]},
                                 "northflank")["accepted"])
        self.assertEqual(self.sink.calls(),["recovery","desec","recovery","desec"])
        self.assertNotIn("9.9.9.9",pair(self.sink.snapshot())["A"]["records"])

    def test_ambiguous_matching_readback_is_not_receipt(self):
        self.manual_add();a=self.reserve()
        self.sink.failure("ambiguous")
        cmd=self.command(a,"desec");env=self.env(cmd)
        r=self.broker.request(env)
        self.assertEqual(r["result"]["status"],"uncertain")
        self.assertEqual(digest(pair(self.sink.snapshot())),a["plan"]["targets"]["desec"])
        self.assertFalse(self.broker.request(env)["accepted"])
        self.assertFalse(self.ask(cmd)["accepted"])
        self.assertEqual(self.sink.calls(),["desec"])

    def test_change_after_claim_blocks_provider_send(self):
        self.manual_add();a=self.reserve()
        r=self.ask(self.command(a,"desec"),after_claim=lambda:self.sink.change(32,"STOP","2026-12-02T00:01:00Z"))
        self.assertEqual(r["result"]["status"],"uncertain")
        self.assertEqual(self.sink.calls(),[])
        self.assertFalse(self.ask(self.command(a,"desec"))["accepted"])

if __name__=="__main__": unittest.main()
