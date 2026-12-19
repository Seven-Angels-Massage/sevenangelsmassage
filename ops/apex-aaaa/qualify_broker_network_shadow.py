"""Bounded resident synthetic qualification; only the exact shadow HTTPS route.

No DNS provider network calls: the test sink is the local SQLite fake provider.
The coordinator transaction is remote, the broker/planner remains in this
Python process. Each named test uses an isolated fixed object in one run.
Keys are provided via stdin, never stored in source or printed.
"""
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import os
import re
import resource
import secrets
import sys
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import requests
import broker_integration_shadow as integration
from test_broker_integration_shadow import Integration, Sink, fixtures, checkpoint

CASES={
    "test_all_six_switches_preserve_order_and_restore":"switches",
    "test_normal_fanout_independent_parallel_and_reduction":"normal",
    "test_writer_cannot_bypass_or_tamper_and_standby_denied":"competition",
    "test_source_and_control_change_fail_closed":"drift",
    "test_crash_after_claim_before_send":"crash-claim",
    "test_crash_after_send_before_receipt":"crash-send",
    "test_delayed_provider_settlement_and_two_step_handoff":"handoff",
    "test_verified_provider_two_step_handoff":"verified-handoff",
    "test_ambiguous_matching_readback_is_not_receipt":"ambiguous",
    "test_change_after_claim_blocks_provider_send":"superseded",
}
SERVICE_CASES={"service-actions","service-wakes","service-switches","service-routine","service-normal","service-manual","service-webhook"}

class RemoteCoordinator(integration.Coordinator):
    def __init__(self, endpoint, run, case, keys):
        super().__init__("/unused",keys)
        u=urlsplit(endpoint)
        if not (u.scheme=="https" and u.netloc==u.hostname and re.fullmatch(
                r"sam-apex-coordinator-shadow\.[a-z0-9-]+\.workers\.dev",u.hostname or "")
                and u.path=="/v1/private-broker-network-shadow" and not u.query and not u.fragment):
            raise ValueError("Only exact isolated workers.dev route permitted")
        if not re.fullmatch(r"[0-9a-f]{32}",run) or case not in set(CASES.values())|SERVICE_CASES:
            raise ValueError("Invalid isolated run/case")
        self.endpoint,self.run,self.case=endpoint,run,case
        self.local=threading.local()
        self.samples=[];self.sample_lock=threading.Lock()
    def session(self):
        if getattr(self.local,"pid",None)!=os.getpid():
            self.local.pid=os.getpid();self.local.session=requests.Session()
            self.local.session.trust_env=False
        return self.local.session
    def envelope(self,op,data,key=None,nonce=None):
        body=integration.raw({"stamp":int(time.time()*1000),"nonce":nonce or secrets.token_hex(16),
            "run":self.run,"case":self.case,"op":op,"data":data})
        return {"body":body,"signature":integration.mac(key or self.keys["SHADOW_BROKER_KEY"],
            "sam-private-broker-network-v1\n"+body)}
    def submit(self,envelope):
        start=time.monotonic()
        try:
            r=self.session().post(self.endpoint,json=envelope,timeout=(4,8),allow_redirects=False)
            if r.status_code in (403,404,409,413,503):return {"accepted":False}
            r.raise_for_status()
            if r.status_code!=200:raise RuntimeError("Unexpected shadow HTTP status")
            v=r.json()
            if type(v.get("accepted")) is not bool:raise RuntimeError("Invalid shadow response")
            return v
        finally:
            with self.sample_lock:self.samples.append((time.monotonic()-start)*1000)
    def call(self,op,data=None,*,key=None):
        return self.submit(self.envelope(op,data,key))
    def reset_and_verify(self):
        before=self.call("instance");assert before["accepted"]
        assert not self.call("restart")["accepted"]
        after=self.call("instance");assert after["accepted"]
        assert after["result"]["instance"]!=before["result"]["instance"]
        assert after["state"]==before["state"]
        return after["state"]
    def timing(self):
        x=sorted(self.samples)
        return {"calls_observed":len(x),"median_ms":round(x[len(x)//2],2),
                "p95_ms":round(x[min(len(x)-1,int(.95*len(x)))],2),"max_ms":round(x[-1],2)} if x else {}

class RemoteTests(Integration):
    config=None
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.sink=Sink(Path(self.tmp.name)/"providers.db")
        self.keys=self.config["keys"]
        if CASES[self._testMethodName] in ("handoff","verified-handoff"):
            # Test-only local signer seeds stay out of the coordinator environment.
            self.signers={}
            for role,name in (("approval","APPROVAL"),("verification","VERIFIER")):
                key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.config["test_signers"][role]))
                self.assertEqual(key.public_key().public_bytes_raw().hex(),self.keys[f"APEX_OPERATOR_{name}_PUBLIC_KEY"])
                self.signers[role]=key
        self.co=RemoteCoordinator(self.config["endpoint"],self.config["run"],CASES[self._testMethodName],self.keys)
        self.broker=integration.Broker(self.co,self.sink,self.sink.controls,
            lambda n:fixtures.SwitchTests.cf if n==4 else fixtures.SwitchTests.bunny)
        assert self.co.call("bootstrap",{"control":self.sink.controls(),
            "ordinaryCheckpoint":checkpoint(self.sink.recovery()[0])})["accepted"]
        self.addCleanup(lambda: print("NETWORK",self._testMethodName,json.dumps(self.co.timing()),flush=True))
    def reserve(self,*a,**kw):
        self._operation_start=time.monotonic()
        return super().reserve(*a,**kw)
    def complete(self,a):
        super().complete(a)
        if a["kind"]=="switch":print("SWITCH",a["issue"],a["mode"],round(time.monotonic()-self._operation_start,4),flush=True)
    def crash(self,after):
        super().crash(after)
        value=self.co.reset_and_verify()
        self.assertEqual(value["active"]["stages"]["desec"],"in-flight")
    def test_all_six_switches_preserve_order_and_restore(self):
        # Test private nonce replay across a true DO restart, then exact six operations.
        env=self.co.envelope("inspect",None)
        assert self.co.submit(env)["accepted"]
        assert not self.co.submit(env)["accepted"]
        self.co.reset_and_verify()
        assert not self.co.submit(env)["accepted"]
        super().test_all_six_switches_preserve_order_and_restore()
        # Hold the same Python process resident through a real minute. No
        # simulated DNS writes during idle checks, no scheduled production work.
        before=self.sink.calls();state=self.co.state()
        start=time.monotonic()
        for _ in range(3):
            time.sleep(20)
            assert self.co.state()==state
        assert self.sink.calls()==before
        print("RESIDENT_IDLE",round(time.monotonic()-start,3),"seconds; no duplicate synthetic writes",flush=True)

def cgroup(name):
    try:return Path("/sys/fs/cgroup",name).read_text().strip()
    except OSError:return None

def main():
    config=json.load(sys.stdin)
    RemoteTests.config=config
    stats_before=cgroup("cpu.stat")
    peak=[0];stop=threading.Event()
    def sample():
        while not stop.is_set():
            try:peak[0]=max(peak[0],int(cgroup("memory.current") or 0))
            except ValueError:pass
            stop.wait(.25)
    thread=threading.Thread(target=sample,daemon=True);thread.start()
    started=time.monotonic()
    try:
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(RemoteTests)
        result=unittest.TextTestRunner(verbosity=2).run(suite)
    finally:stop.set();thread.join()
    print("RESOURCE",json.dumps({"elapsed_s":round(time.monotonic()-started,3),
          "rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,"cgroup_peak_sample_bytes":peak[0],
          "cpu_before":stats_before,"cpu_after":cgroup("cpu.stat"),"memory_events":cgroup("memory.events")}),flush=True)
    return 0 if result.wasSuccessful() else 1
if __name__=="__main__":sys.exit(main())
