"""In-memory signed RC2 rounds with throwaway test keys and no external calls."""
from contextlib import nullcontext
from dataclasses import replace
from threading import Barrier, Lock
from unittest import TestCase
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import parallel_witness as w
import rc2_readers as readers
from test_apex_switch import SwitchTests as _Fixture
CF, BUNNY = _Fixture.cf, _Fixture.bunny
del _Fixture


class Remote(TestCase):
    def setUp(self):
        self.owner = w.Grant("northflank", 8, "r", 25, "active")
        self.keys = {r:Ed25519PrivateKey.generate() for r in ("vm","run","regional")}
        self.claims = set()
        self.lock = Lock()
        self.fault = None
        self.last = {}
        self.barrier = None
        self.reached = []
        def claim(b):
            key = b.request,b.route
            with self.lock:
                if key in self.claims:
                    return False
                self.claims.add(key)
                return True
        def probe(b, guard, deadline):
            self.reached.append(b.route)
            if self.barrier:
                self.barrier.wait()
            return w.native(b,guard,deadline,missing=lambda ip:False,probe=lambda ip:True)
        def make(role):
            def exchange(b, seconds):
                if self.fault=="replay" and role=="run":
                    return self.last[role]
                key = self.keys["vm" if role=="run" and self.fault=="key" else role]
                if self.fault=="deployment" and role=="run":
                    tag = "old"
                else:
                    tag = role
                rows,sig = readers.serve(b,seconds,role=role,deployment=tag,sign=key.sign,
                    authorize=lambda b:b.grant==self.owner and self.fault!="revoked",
                    claim=claim,check_native=probe,check_ph=lambda b,*_:
                    tuple((ip,"ph-pass") for ip in b.addresses if self.fault!="region"))
                if self.fault=="edit" and role=="run":
                    rows=((b.addresses[0],"absent"),)
                self.last[role]=rows,sig
                return rows,sig
            return readers.Binding(role,self.keys[role].public_key().public_bytes_raw(),exchange)
        self.opts=dict(current=lambda n:self.owner, local=probe, vm=make("vm"),
             cloud_run=make("run"),regional=make("regional"),source_ready=lambda:True,
             reserve=lambda *args:nullcontext(True))
        for target,name,result in ((w,"cloudflare_pair",CF),(w,"bunny_pair",BUNNY),
                                   (w.edge,"require_membership",BUNNY)):
            obj=patch.object(target,name,return_value=result)
            obj.start()
            self.addCleanup(obj.stop)

    def test_signed_routes_for_each_host_and_group(self):
        self.barrier=Barrier(4,timeout=3)
        for actor in ("northflank","actions"):
            reader=readers.compose(actor=actor,**self.opts)
            for issue,expected in ((4,CF),(25,BUNNY)):
                self.owner=replace(self.owner,owner=actor,issue=issue)
                self.reached.clear()
                self.assertEqual(reader.qualify(self.owner),expected)
                self.assertCountEqual(self.reached,["local4","vm4","vm6","cloud-run6"])
        self.assertEqual(len(self.claims),14)

    def test_reject_replay_wrong_identity_and_missing_ph(self):
        reader=readers.compose(actor="northflank",**self.opts)
        reader.qualify(self.owner)
        for self.fault in ("replay","deployment","edit","key","region","revoked"):
            with self.subTest(self.fault), self.assertRaises(w.dns.ControllerError):
                reader.qualify(self.owner)
        self.assertRaises(w.dns.ControllerError,readers.compose,actor="northflank",
                          **dict(self.opts,cloud_run=self.opts["vm"]))

    def test_claim_once_and_wrong_service_never_probes(self):
        batch=w.Batch(self.owner,"nonce","vm6","AAAA",BUNNY["AAAA"])
        self.opts["vm"].exchange(batch,5)
        for service in ("vm","cloud_run","regional"):
            self.assertRaises(w.dns.ControllerError,self.opts[service].exchange,batch,5)
        self.assertEqual(self.reached,["vm6"])
