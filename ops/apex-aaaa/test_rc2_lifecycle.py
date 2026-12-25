"""Offline only. All discovery, remote services, grants and providers are fixtures."""
from copy import deepcopy
from dataclasses import replace
from unittest import TestCase

import test_broker_service_shadow as service
import controller as dns
import emergency_desec as emergency
import parallel_witness as w
import rc2_readers as readers
import test_emergency_desec as bypass
import test_rc2_broker as integration
import test_rc2_readers as remote
from rc2_planner import DirectPlanner, FollowupPlanner, Overlap, Supplement


class Lifecycle(TestCase):
    def setUp(self):
        self.rounds = r = integration.Rounds()
        self.addCleanup(r.doCleanups)
        r.setUp()

    def build(self, actor):
        r = self.rounds
        f = r.build(actor)
        f.runtime.automatic.clock = lambda: r.now
        self.private = dict(providers=f.sink.readers,
            durable=service.ReplayDurable(f.rpc,providers=f.sink.readers,read_controls=f.sink.controls),
            witnesses=f.runtime.witnesses)
        f.broker.independent_plan = DirectPlanner(**self.private)
        return f

    def promote(self, f, start):
        r = self.rounds
        calls = list(f.sink.calls())
        for offset in range(0,300,60):
            r.now = start + offset
            self.assertEqual(f.runtime.tick(routine_only=True).status, "held-stability")
            self.assertEqual(f.sink.calls(),calls)
        r.now = start+300
        self.assertEqual(f.runtime.tick(routine_only=True).status,"routine-verified")
        self.assertCountEqual(f.sink.calls()[len(calls):],["cloudflare","desec"])
        r.refresh(f)

    def test_add_then_fresh_stability_then_verified_retirement(self):
        f = self.build("northflank")
        r = self.rounds
        original = f.sink.source()
        old4 = r.pairs[4]["A"][0]
        old6 = r.pairs[25]["AAAA"][0]
        r.pairs[4]["A"] = ("104.21.65.88",)
        r.pairs[25]["AAAA"] = ("2400:52e0:1a00::1308:1",)
        self.promote(f,0)
        both = f.sink.source()
        self.assertTrue(set(original) < set(both))
        self.assertIsNone(f.runtime.managed_plan(self.rounds.control).plan)
        def verified(grant,full,pair):
            return Overlap(grant,full,pair,frozenset(original[ip][0] for ip in (old4,old6)),
                           60,f.runtime.witnesses.clock()+20)
        f.runtime.managed_plan.overlap = verified
        f.broker.independent_plan.overlap = verified
        self.promote(f,360)
        self.assertEqual(set(f.sink.source()),set(both)-{old4,old6})
        for k,s in f.sink.snapshot().items():
            self.assertEqual(set(s.records),{ip for ip,(_,row) in f.sink.source().items() if row["type"]==k})
            self.assertEqual(s.ttl,60)

    def test_stale_or_mismatched_overlap_never_removes(self):
        f = self.build("actions")
        r = self.rounds
        old = r.pairs[4]["A"][0]
        r.pairs[4]["A"] = ("104.21.65.88",)
        self.promote(f,0)
        prior = f.sink.source()
        p = f.runtime.managed_plan
        def proof(g,full,pair):
            return Overlap(g,full,pair,frozenset([prior[old][0]]),60,p.witnesses.clock()+20)
        for mutation in [dict(ttl=900),dict(expires=0),dict(inventory={}),dict(grant=None),dict(desired={})]:
            p.overlap=lambda *args:replace(proof(*args),**mutation)
            with self.assertRaises(dns.ControllerError):
                p(r.control)
        p.overlap=lambda *args:replace(proof(*args),direct_ids=frozenset())
        self.assertIsNone(p(r.control).plan)
        self.assertEqual(prior,f.sink.source())

    def test_separate_background_additions_are_requalified_on_both_routes(self):
        f = self.build("actions")
        r = self.rounds
        initial = f.sink.source()
        extra = "84.17.46.52"
        original = deepcopy(r.pairs[25])
        def result(grant, direct):
            self.assertEqual(direct,original)
            return Supplement(grant,direct,{"A":[extra,extra,*direct["A"]],"AAAA":[]},
                              f.runtime.witnesses.clock()+30,"fixture-free")
        # Broker and host receive the verified note independently. Reserve the
        # exact combined pair without modifying direct discovery or probe quota.
        fresh = dict(original,A=tuple(sorted((*original["A"],extra))))
        def reserve(*args):
            r.pairs[25]=fresh
            try:
                return r.reserve(*args)
            finally:
                r.pairs[25]=original
        f.runtime.witnesses.reserve=reserve
        host=f.runtime.managed_plan
        self.assertIsNone(host(r.control).plan)
        budget=r.budget(f)
        f.runtime.managed_plan=FollowupPlanner(providers=host.providers,durable=host.durable,
                                              witnesses=host.witnesses,read_verified=result)
        f.broker.independent_plan=FollowupPlanner(**self.private,read_verified=result)
        self.promote(f,0)
        self.assertEqual(r.budget(f),budget)
        self.assertEqual(set(f.sink.source()),set(initial)|{extra})
        self.assertIn(extra,f.sink.snapshot()["A"].records)
        self.assertCountEqual(r.remote.reached,["vm4","vm6","local4","cloud-run6"])
        self.assertIn("regional",r.remote.last)
        self.assertIsNone(host(r.control).plan)

    def test_background_rejects_stale_unbudgeted_or_wrong_owner(self):
        f=self.build("actions")
        r=self.rounds
        note=Supplement(r.current(25),r.pairs[25],{"A":["84.17.46.52"],"AAAA":[]},
                        f.runtime.witnesses.clock()+30,"fixture-free")
        for mutation in [dict(expires=0),dict(grant=r.current(4)),dict(published={}),
                         dict(reservation=""),dict(extra={"A":["::1"],"AAAA":[]})]:
            follow=FollowupPlanner(**self.private,read_verified=lambda *_:replace(note,**mutation))
            with self.assertRaises(dns.ControllerError):
                follow(r.control)
        self.assertFalse(f.sink.calls())
        self.assertFalse(r.remote.reached)

    def test_control_reversal_cancels_pending_retirement_or_addition(self):
        f=self.build("northflank")
        r=self.rounds
        r.pairs[4]["A"]=("104.21.65.88",)
        for r.now in (0,60,120,180,240):
            self.assertEqual(f.runtime.tick(routine_only=True).status,"held-stability")
        f.change(4,"STOP",1)
        r.refresh(f)
        r.now=300
        self.assertEqual(f.runtime.tick(routine_only=True).status,"switch-pending")
        self.assertFalse(f.sink.calls())
        self.assertFalse(r.remote.reached)
        self.assertFalse(f.runtime.automatic.progress)

    def test_background_lost_or_new_ecs_cannot_block_direct(self):
        f=self.build("northflank")
        r=self.rounds
        follow=FollowupPlanner(**self.private,read_verified=lambda *_:None)
        with self.assertRaises(dns.ControllerError):
            follow(r.control)
        r.pairs[25]["A"]=("84.17.46.52",)
        with self.assertRaises(dns.ControllerError):
            follow(r.control)
        self.promote(f,0)
        self.assertIn("84.17.46.52",f.sink.source())


    def test_supplemental_withdrawal_requires_positive_health_proof(self):
        from rc2_planner import SupplementalWithdrawal, WithdrawalPlanner
        f = self.build("northflank")
        r = self.rounds
        old = r.pairs[25]["A"][0]
        r.pairs[25]["A"] = ("84.17.46.52",)
        self.promote(f,0)
        before = f.sink.source()
        self.assertIsNone(f.runtime.managed_plan(r.control).plan)
        ids = frozenset([before[old][0]])
        edits = {}
        def evidence(g,full,pair):
            proof = SupplementalWithdrawal(g,full,pair,60,f.runtime.witnesses.clock()+30,
                                           "fixture",ids,ids,True,ids,
                                           frozenset([before[r.pairs[25]["A"][0]][0]]))
            return replace(proof,**edits)
        host = f.runtime.managed_plan
        plan = WithdrawalPlanner(providers=host.providers,durable=host.durable,
                                 witnesses=host.witnesses,read_verified=evidence)
        for edits in [dict(complete=False),dict(expires=0),dict(ttl=900),
                      dict(previous_failed=frozenset()),dict(passing=frozenset()),dict(passing=ids),
                      dict(failed_ids=frozenset()),dict(reservation=""),
                      dict(inventory={}),dict(direct={}),dict(supplemental_ids=frozenset())]:
            with self.assertRaises(dns.ControllerError):
                plan(r.control)
        for ip in (r.pairs[25]["A"][0], r.pairs[4]["A"][0]):
            wrong = frozenset([before[ip][0]])
            edits = dict(supplemental_ids=wrong,failed_ids=wrong)
            with self.assertRaises(dns.ControllerError):
                plan(r.control)
        self.assertEqual(f.sink.source(),before)
        edits = {}
        f.runtime.managed_plan = plan
        f.broker.independent_plan = WithdrawalPlanner(**self.private, read_verified=evidence)
        self.promote(f,360)
        self.assertEqual(set(f.sink.source()),set(before)-{old})
        self.assertNotIn(old,f.sink.snapshot()["A"].records)
        self.assertEqual(f.sink.snapshot()["A"].ttl,60)


class Independent(TestCase):
    def test_emergency_start_losing_exclusion_during_probes_cannot_send(self):
        f=bypass.Emergency()
        self.addCleanup(f.doCleanups)
        f.setUp()
        r=remote.Remote()
        self.addCleanup(r.doCleanups)
        r.setUp()
        f.vector["25"]["mode"]="START"
        f.audit["eligible"]=("25",emergency.digest(f.inv["25"]))
        r.owner=w.Grant("northflank",1,"1",25,f.grant,True)
        original=r.opts["local"]
        def revoked(*args):
            result=original(*args)
            f.audit["normal_writers_excluded"]=False
            return result
        reader=readers.compose(actor="northflank",**dict(r.opts,local=revoked))
        with self.assertRaises(emergency.Held):
            emergency.execute(*f.request("25"),witnesses=reader,**f.options)
        self.assertFalse(f.calls)

    def test_signed_emergency_rounds_without_normal_controller_dependencies(self):
        f=bypass.Emergency()
        self.addCleanup(f.doCleanups)
        f.setUp()
        r=remote.Remote()
        self.addCleanup(r.doCleanups)
        r.setUp()
        original=emergency.snapshot(f.pair)
        reader=readers.compose(actor="northflank",**r.opts)
        for i,(issue,mode) in enumerate([(k,m) for m in ("STOP","START") for k in ("4","25","32")],1):
            f.run=str(i)
            f.vector[issue]=dict(mode=mode,revision=str(i))
            r.reached.clear()
            r.owner=w.Grant("northflank",1,str(i),int(issue),f.grant,True)
            f.audit["eligible"]=(issue,emergency.digest(f.inv[issue]))
            self.assertEqual(emergency.execute(*f.request(issue),witnesses=reader,**f.options),
                             "desec-only-verified")
            self.assertCountEqual(r.reached,["local4","vm4","vm6","cloud-run6"]
                                  if mode=="START" and issue!="32" else [])
        self.assertEqual(emergency.snapshot(f.pair),original)
        f.run="7"
        f.audit.update(writers=[],emergency_revoked=True,reconciled=True)
        self.assertEqual(emergency.execute(*f.request(None),**f.options),"ready-for-reviewed-handback")
        self.assertEqual(len(f.calls),6)
