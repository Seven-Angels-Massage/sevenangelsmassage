"""End-to-end shadow admission. SQLite coordinator, temporary keys and synthetic DNS."""
import json
import sqlite3
from contextlib import nullcontext
from dataclasses import replace
from threading import Barrier
from unittest import TestCase
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidSignature

import controller as dns
import parallel_witness as w
import rc2_readers as readers
import test_broker_service_shadow as service
import test_rc2_readers as fixtures
from rc2_planner import DirectPlanner
from warm_broker_entrypoint import assemble


class Rounds(TestCase):
    def setUp(self):
        remote = self.remote = fixtures.Remote()
        remote.setUp()
        self.addCleanup(remote.doCleanups)
        self.actor = "northflank"
        self.epoch = 8
        self.control = {str(n):dict(mode="START", revision="r") for n in (4,25,32)}
        self.pairs = {4:dict(fixtures.CF), 25:dict(fixtures.BUNNY)}
        w.cloudflare_pair.return_value = self.pairs[4]
        w.bunny_pair.return_value = self.pairs[25]
        self.pending, self.spent = {}, set()
        self.now = 0
        self.consume_ok = True
        remote.barrier = Barrier(4, timeout=5)
        self.opts = dict(remote.opts, current=self.current, reserve=self.reserve, local=self.local)
        for service_name in ("vm","cloud_run","regional"):
            binding = remote.opts[service_name]
            def exchange(batch, seconds, original=binding.exchange):
                response = original(batch, seconds)
                self.pending[batch.grant.issue]["signed"][batch.route] = response
                return response
            self.opts[service_name] = replace(binding,exchange=exchange)

    def current(self, n):
        return w.Grant(self.actor, self.epoch, self.control[str(n)]["revision"], n, "fixture")

    def local(self,batch,*args):
        result = self.remote.opts["local"](batch,*args)
        self.pending[batch.grant.issue]["local"] = result
        return result

    def consume(self,grant,nonce):
        if nonce in self.spent or not self.consume_ok:
            return False
        self.spent.add(nonce)
        return True

    def reserve(self,g,nonce,*args):
        self.remote.owner = g
        self.pending[g.issue] = dict(signed={}, authenticated_actor=self.actor,
            proof=readers.PrivateRound(grant=g, request=nonce, control=self.control,
                pair=self.pairs[g.issue], clock=lambda:self.now,
                consume=self.consume, current=self.current,
                **{k:self.remote.opts[k] for k in ("vm","cloud_run","regional")}))
        return nullcontext(True)

    def verify(self,state,n):
        entry = dict(self.pending[n])
        return entry.pop("proof").verify(state,n,**entry)

    def test_private_verifier_rejects_replays_and_substitution(self):
        reader = readers.compose(actor=self.actor,**self.opts)
        for fault in ("ok","peer","missing","signature","actor","grant","epoch","time",
                      "duplicate","issue","busy","consumption","pair"):
            with self.subTest(fault=fault):
                self.now = 0
                self.consume_ok = True
                n = 25
                reader.qualify(self.current(n))
                bundle = self.pending[n]
                signed = bundle["signed"]
                state = dict(epoch=self.epoch,owner=self.actor,observed=self.control,active=None)
                if fault=="peer": signed["vm6"] = signed["cloud-run6"]
                if fault=="missing": del signed["ph"]
                if fault=="signature": signed["cloud-run6"] = signed["cloud-run6"][0], bytes(64)
                if fault=="actor": bundle["authenticated_actor"] = "actions"
                if fault=="grant": self.epoch += 1
                if fault=="epoch": state["epoch"] += 1
                if fault=="time": self.now = 10
                if fault=="duplicate": self.spent.add(bundle["local"].batch.request)
                if fault=="busy": state["active"] = {}
                if fault=="issue": state["observed"] = dict(self.control, **{"4":dict(mode="STOP",revision="s")})
                if fault=="consumption": self.consume_ok = False
                if fault=="pair": signed["vm4"] = ((("8.8.8.8","pass"),),signed["vm4"][1])
                if fault=="ok":
                    self.assertEqual(self.verify(state,n),self.pairs[n])
                else:
                    with self.assertRaises((dns.ControllerError, InvalidSignature)):
                        self.verify(state,n)
                with self.assertRaises(dns.ControllerError):
                    self.verify(state,n)

    def build(self,actor,**history_options):
        f = service.IntegratedService()
        f.actor, f.replay_only = actor, True
        def make(path):
            co = service.LocalCoordinator(path,f.keys)
            co.case = "service-rc2-"+actor
            return co
        f.make_coordinator = make
        # Keep the conservative, exhausted Globalping seed for every switch.
        f.age_probe_seed = lambda:None
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.actor = actor
        self.refresh(f)
        reader = readers.compose(actor=actor,**self.opts)
        f.broker.rc2_evidence = self.verify
        f.broker.discovery = Mock(side_effect=AssertionError("unexpected legacy discovery"))
        comp = assemble(actor=actor,rpc=f.rpc,providers=f.sink.readers,read_states=f.states,
            read_controls=f.sink.controls, probes=f.probes, controlled_discover=None,
            managed_history=lambda n:(),source_ready=lambda:True,minimum_ttl=lambda:60,
            verify_bunny_mirror=None, now=lambda:f.fixed_now, start_token="synthetic",
            send_chat=None, heartbeat=None, witnesses=reader, **history_options)
        f.runtime = comp.runtime
        return f

    def refresh(self,f):
        self.control = f.sink.controls()
        self.epoch = f.co.state()["epoch"]

    def budget(self,f):
        with sqlite3.connect(f.co.database) as db:
            ledger = db.execute("SELECT value FROM kv_fixture WHERE key='globalping-budget-v1'").fetchone()
        return json.loads(ledger[0])

    def test_six_switches_per_owner_against_durable_broker(self):
        for actor in ("northflank","actions"):
            f = self.build(actor)
            initial = f.sink.source()
            exhausted = self.budget(f)
            self.assertEqual(sum(exhausted["minutes"].values()),250)
            self.assertNotIn("authorization",exhausted)
            for i, n in enumerate((32,4,25)):
                for j,mode in enumerate(("STOP","START")):
                    f.change(n,mode,i*2+j)
                    self.refresh(f)
                    self.remote.reached.clear()
                    start = len(f.sink.calls())
                    outcome = f.runtime.tick(scheduled=False)
                    self.assertEqual(outcome.status,"api-verified",(actor,n,mode))
                    expected = ["local4","vm4","vm6","cloud-run6"] if n!=32 and j else []
                    self.assertCountEqual(self.remote.reached,expected)
                    writes = f.sink.calls()[start:]
                    self.assertCountEqual(writes,["cloudflare","desec"]+(["recovery"] if n==32 else []))
                    if n==32:
                        self.assertEqual(writes[0 if mode=="STOP" else -1],"recovery")
            self.assertEqual(self.budget(f),exhausted)
            f.broker.discovery.assert_not_called()
            self.assertEqual(service.live_view(f.sink.source()),service.live_view(initial))
        self.assertEqual(len(self.spent),4)

    def test_corrupt_private_copy_cannot_admit_a_valid_controller_plan(self):
        f = self.build("northflank")
        f.change(25,"STOP",1)
        self.assertEqual(f.runtime.tick(scheduled=False).status,"api-verified")
        f.change(25,"START",2)
        self.refresh(f)
        def corrupt(state,n):
            del self.pending[n]["signed"]["cloud-run6"]
            return self.verify(state,n)
        f.broker.rc2_evidence = corrupt
        before = f.sink.calls()
        self.assertEqual(f.runtime.tick(scheduled=False).status,"held")
        self.assertEqual(before,f.sink.calls())
        self.assertIsNone(f.co.state()["active"])
        self.assertEqual(f.co.state()["applied"]["25"]["mode"],"STOP")

    def test_coordinator_rechecks_private_admission_binding(self):
        f = self.build("actions")
        f.change(4,"STOP",1)
        self.assertEqual(f.runtime.tick(scheduled=False).status,"api-verified")
        f.change(4,"START",2)
        self.refresh(f)
        original = f.broker.reservation_proof
        before = f.sink.calls()
        for field in ("missing","actor","nonce","epoch","digest"):
            def corrupt(*args):
                proof = original(*args)
                if field=="missing":
                    return None
                proof[field] = "wrong"
                return proof
            with patch.object(f.broker,"reservation_proof",side_effect=corrupt):
                self.assertEqual(f.runtime.tick(scheduled=False).status,"held",field)
            self.assertEqual(f.sink.calls(),before)
            self.assertIsNone(f.co.state()["active"])
        self.assertEqual(f.runtime.tick(scheduled=False).status,"api-verified")

    def test_both_automatic_additions_rebuilt_without_extra_measurements(self):
        f = self.build("northflank")
        self.pairs[4]["A"] = ("104.21.65.88",)
        self.pairs[25]["AAAA"] = ("2400:52e0:1a00::1308:1",)
        # A second planner uses private observations against its own fresh
        # checkpoint and reads. It never consumes the controller's proposal.
        private = DirectPlanner(providers=f.sink.readers, durable=service.ReplayDurable(
            f.rpc,providers=f.sink.readers,read_controls=f.sink.controls),
            witnesses=f.runtime.witnesses)
        def rebuild(control):
            with patch.object(w, "cloudflare_pair", return_value=self.pairs[4]), \
                 patch.object(w, "bunny_pair", return_value=self.pairs[25]):
                return private(control)
        f.broker.independent_plan = rebuild
        f.runtime.automatic.clock = lambda:self.now
        for self.now in (0,60,120,180,240):
            self.assertEqual(f.runtime.tick().status, "held-stability")
            self.assertFalse(f.sink.calls())
            self.assertFalse(self.remote.reached)
        self.now = 300
        self.assertEqual(f.runtime.tick().status, "routine-verified")
        self.assertCountEqual(self.remote.reached,["vm4","vm6","local4","cloud-run6"]*2)
        self.assertCountEqual(f.sink.calls(),["cloudflare","desec"])
        self.assertEqual(len(self.spent),2)
        for family,ip in (("A","104.21.65.88"),("A","104.21.65.87"),
                          ("AAAA","2400:52e0:1a00::1308:1"),("AAAA","2400:52e0:1a00::1307:1")):
            self.assertIn(ip,f.sink.snapshot()[family].records)
            self.assertIn(ip,f.sink.source())

    def test_same_absence_failure_rule_rechecked_per_family(self):
        reader = readers.compose(actor=self.actor, **self.opts)
        state = dict(epoch=self.epoch,owner=self.actor,observed=self.control,active=None)
        for routes in (("local4","vm4"), ("vm6","cloud-run6")):
            for outcomes,ok in ((("pass","absent"),True), (("absent","pass"),True),
                                (("pass","fail"),False), (("fail","pass"),False),
                                (("absent","absent"),False)):
                with self.subTest(routes=routes,outcomes=outcomes):
                    reader.qualify(self.current(4))
                    entry = self.pending[4]
                    for route, outcome in zip(routes,outcomes):
                        kind = "A" if route.endswith("4") else "AAAA"
                        addresses = self.pairs[4][kind]
                        rows = tuple((ip,outcome) for ip in addresses)
                        if route=="local4":
                            entry["local"] = replace(entry["local"],results=rows)
                        else:
                            role = "vm" if route.startswith("vm") else "run"
                            b = replace(entry["local"].batch,route=route,family=kind,addresses=addresses)
                            sig = self.remote.keys[role].sign(readers.message(b,role,rows))
                            entry["signed"][route] = rows,sig
                    if ok:
                        self.assertEqual(self.verify(state,4),self.pairs[4])
                    else:
                        with self.assertRaises(dns.ControllerError):
                            self.verify(state,4)


class PrivateTickets(TestCase):
    def setUp(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from contextlib import closing
        self.path = Path(self.enterContext(TemporaryDirectory())) / "private.db"
        with closing(sqlite3.connect(self.path)) as db:
            db.execute(readers.BrokerTickets.schema)
        self.now = 1000
        self.open = lambda: readers.BrokerTickets(self.path, now=lambda:self.now)
        self.g = w.Grant("actions",1,"revision",4,"signed")
        self.nonce = "a"*48

    def test_one_cross_connection_winner_and_no_implicit_reset(self):
        from concurrent.futures import ThreadPoolExecutor
        ledger = self.open()
        g, n = self.g, self.nonce
        self.assertTrue(ledger.issue(g,n,2000))
        self.assertFalse(ledger.consume(replace(g,owner="northflank"),n))
        self.assertFalse(ledger.consume(replace(g,epoch=2),n))
        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(lambda _:self.open().consume(g,n),range(8))),1)
        self.assertFalse(self.open().issue(g,n,3000))
        self.assertFalse(self.open().issue(g,"b"*48,3000))
        self.assertFalse(self.open().issue(replace(g,grant_id="fresh"),n,3000))
        self.path.unlink()
        self.assertFalse(ledger.consume(g,n))
        self.assertFalse(self.path.exists())

    def test_expiry_and_reversal(self):
        ledger=self.open()
        self.assertTrue(ledger.issue(self.g,self.nonce,2000))
        for self.now in (999,2000,2001):
            self.assertFalse(ledger.consume(self.g,self.nonce))

    def test_verified_receipts_require_live_ticket_on_both_owners(self):
        for owner in ("actions","northflank"):
            r=Rounds()
            self.addCleanup(r.doCleanups)
            r.setUp()
            r.actor=owner
            r.consume=self.open().consume
            existing = r.current
            r.current = lambda issue: replace(existing(issue),grant_id=f"{owner}-{issue}-{revoked}")
            r.opts["current"] = r.current
            reader=readers.compose(actor=owner,**r.opts)
            state=dict(epoch=r.epoch,owner=owner,observed=r.control,active=None)
            for issue in (4,25):
                for revoked in (True,False):
                    g=r.current(issue)
                    reader.qualify(g)
                    nonce=r.pending[issue]["local"].batch.request
                    self.assertTrue(self.open().issue(g,nonce,2000))
                    if revoked:
                        self.assertTrue(self.open().revoke(g,nonce))
                        with self.assertRaises(dns.ControllerError):
                            r.verify(state,issue)
                    else:
                        self.assertEqual(r.verify(state,issue),r.pairs[issue])
                    self.assertFalse(self.open().consume(g,nonce))
            r.doCleanups()
