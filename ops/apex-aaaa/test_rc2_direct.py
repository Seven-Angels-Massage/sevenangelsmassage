"""Private controller qualification against isolated JS, SQL and HTTP fixtures."""
from dataclasses import asdict
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
from time import time, monotonic
from unittest import TestCase
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import controller as dns
import ordinary_state
import parallel_witness as w
import rc2_direct
import rc2_history
import rc2_readers as readers
import rc2_storage as storage
import test_rc2_readers as remote
import test_warm_provider_adapters as adapters


class Direct(TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.key = Ed25519PrivateKey.generate()
        self.wall = time
        self.release = "1"*40
        self.allow = self.published = True
        self.f = adapters.AdaptersTests()
        self.f.setUp()
        self.r = remote.Remote()
        self.r.setUp()
        self.addCleanup(self.r.doCleanups)
        self.r.barrier = Barrier(4, timeout=4)
        self.raw = ordinary_state.encode(self.f.wire.store)
        self.host("northflank")

    def host(self, actor):
        self.actor = actor
        self.f.coordinator.state["owner"] = actor
        path = Path(self.directory.name)/actor
        self.connect = lambda: sqlite3.connect(path)
        db = self.connect()
        with db:
            db.execute(storage.SCHEMA)
            db.execute("INSERT INTO apex_host VALUES (?,?,?)",
                       storage.seed(actor, self.release, self.f.controls, self.raw))
        db.close()
        self.reopen()

    def reopen(self):
        local = self.local = storage.Local(self.connect, self.actor, self.release)
        def current(n):
            revision = local.snapshot()["controls"][str(n)]["revision"]
            self.r.owner = w.Grant(self.actor, self.f.coordinator.state["epoch"], revision, n, "issued")
            return self.r.owner
        witness = readers.compose(actor=self.actor, **dict(self.r.opts, current=current))
        self.p = rc2_direct.Normal(local, wall=lambda:self.wall(), key=self.key.public_key(),
            mts=lambda c:self.f.coordinator.call(self.actor,c),
            authorize=lambda a,r,op,plan,c:self.allow and a==self.actor and r==self.release,
            published=lambda p:self.published, cloudflare=self.f.provider.cf, bulk=self.f.provider.bulk,
            witnesses=witness, managed_history=lambda n:(), history_key=self.key.public_key())

    def signed(self, n, mode, **extra):
        body = dict(actor=self.actor, release=self.release, issue=str(n), mode=mode,
                    revision=adapters.STOP if mode=="STOP" else adapters.START,
                    previous=storage.digest(self.local.snapshot()["controls"]), issued=int(time()))
        body.update(extra)
        return body, self.key.sign(storage.command_bytes(body))

    def switches(self):
        with patch("warm_admission.read_states", side_effect=AssertionError("GitHub dependency")):
            for n in (32,4,25):
                for mode in ("STOP","START"):
                    self.f.wire.calls.clear()
                    outcome = self.p.command(*self.signed(n,mode))
                    self.assertEqual(outcome.status, "api-verified", (n, mode, self.f.wire.calls))
                    self.assertCountEqual(self.f.wire.calls, ["cloudflare","desec"])
                    self.reopen()
                    self.assertIsNone(self.local.snapshot()["pending"])
        self.assertEqual(len(self.r.reached), 8)

    def test_northflank(self):
        self.switches()

    def test_actions(self):
        self.host("actions")
        self.switches()

    def test_standby_idle_and_commands_pinned(self):
        self.f.coordinator.state["owner"] = "actions"
        self.assertEqual(self.p.schedule.poll().status, "standby")
        for fault in [dict(actor="actions"),dict(release="2"*40),dict(previous="x"),
                      dict(issued=0),dict(revision="2099-01-01T00:00:00Z")]:
            self.assertRaises(dns.ControllerError, self.p.command,*self.signed(4,"STOP",**fault))
        body, sig = self.signed(4,"STOP")
        self.assertRaises(dns.ControllerError,self.p.command,dict(body,issue="32"),sig)
        self.assertEqual(self.p.command(body,sig).status,"standby")
        self.assertRaises(dns.ControllerError,self.p.command,body,sig)
        self.assertFalse(self.r.reached or self.f.wire.calls)

    def test_unknown_write_survives_restart(self):
        self.f.wire.fail = "desec"
        self.p.command(*self.signed(32,"STOP"))
        self.assertCountEqual(self.f.wire.calls, ["cloudflare","desec"])
        self.reopen()
        self.assertEqual(self.p.tick().status, "held-unsettled")
        self.assertEqual(len(self.f.wire.calls),2)

    def test_exclusion_and_publication(self):
        self.allow = False
        self.p.command(*self.signed(4,"STOP"))
        self.assertFalse(self.f.wire.calls)
        self.allow, self.published = True, False
        self.p.tick()
        self.assertTrue(self.local.snapshot()["pending"])
        self.assertEqual(self.p.tick().status,"held-unsettled")

    def test_ordinary_normal(self):
        self.f.modify_ordinary()
        self.assertTrue(self.p.primary.reserved.ordinary_normal()[1])
        self.assertEqual(self.f.wire.calls,["desec"])
        self.assertIn("8.8.8.8",self.f.wire.ds["A"])
        self.assertIn("8.8.8.8",[r["content"] for r in self.local.read()[0]["records"]])

    def test_release(self):
        refs = dict.fromkeys(("actions","northflank","vm","cloud_run","regional","ownership"),self.release)
        self.assertEqual(storage.release_check(self.release,refs,self.raw,self.raw,60), self.f.wire.store)
        for bad in [dict(refs,vm="0"*40),{},dict(refs,extra=self.release)]:
            self.assertRaises(dns.ControllerError,storage.release_check,self.release,bad,self.raw,self.raw,60)
        self.assertRaises(dns.ControllerError,storage.release_check,self.release,refs,self.raw,self.raw,900)
        old = self.raw.replace(b'"ttl":60',b'"ttl":900')
        self.assertNotEqual(old,self.raw)
        self.assertRaises(dns.ControllerError,storage.release_check,self.release,refs,old,old,60)
        self.assertRaises(dns.ControllerError,storage.release_check,self.release,refs,self.raw,old,60)

    def incident(self):
        import test_emergency_desec as bypass
        import emergency_desec as e
        import rc2_emergency
        f = bypass.Emergency()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.vector = self.local.snapshot()["controls"]
        f.audit.update(release=self.release, normal_vector=e.digest(f.vector),
                       recovery=e.digest(self.f.wire.store),
                       excluded_normal={"actions":"revoked","northflank":"revoked"})
        reader = readers.compose(actor=self.actor, **self.r.opts)
        def dispatch(issue):
            opts = {k:v for k,v in f.options.items() if k not in ("inventory","revision")}
            return rc2_emergency.dispatch(self.local,*f.request(issue), witnesses=reader,
                managed=lambda:{k:f.inv[k] for k in ("4","25")}, **opts)
        return f, dispatch

    def test_emergency_both_normal_writers_excluded_revoked_handback_stays_held(self):
        import emergency_desec as e
        f, dispatch = self.incident()
        before = e.snapshot(f.pair)
        for i,(n,mode) in enumerate(((k,m) for m in ("STOP","START") for k in ("4","25","32")),1):
            f.run = str(i)
            stamp = adapters.STOP if mode=="STOP" else adapters.START
            f.vector[n] = dict(mode=mode,revision=stamp)
            f.audit["eligible"] = (n,e.digest(f.inv[n]))
            self.r.owner = w.Grant(self.actor,1,stamp,int(n),f.grant,True)
            self.assertEqual(dispatch(n),"desec-only-verified")
            self.reopen()
            self.assertEqual(self.p.tick().status,"held-unsettled")
        self.assertEqual(e.snapshot(f.pair),before)
        f.run = "7"
        self.assertRaises(e.Held,dispatch,None)
        f.audit.update(writers=[],emergency_revoked=True,reconciled=True)
        self.assertEqual(dispatch(None),"ready-for-reviewed-handback")
        self.reopen()
        self.assertEqual(self.p.tick().status,"held-unsettled")
        self.assertRaises(e.Held,dispatch,None)
        self.assertEqual(len(f.calls),6)
        self.assertFalse(self.f.wire.calls)

    def test_emergency_lost_ack_and_stale_recovery(self):
        import emergency_desec as e
        f, dispatch = self.incident()
        f.vector["32"] = dict(mode="STOP",revision=adapters.STOP)
        f.audit["excluded_normal"]["actions"] = "unknown"
        self.assertRaises(e.Held, dispatch,"32")
        f.audit["excluded_normal"]["actions"] = "revoked"
        saved = f.audit["recovery"]
        f.audit["recovery"] = "0"*64
        self.assertRaises(e.Held,dispatch,"32")
        self.assertFalse(f.calls)
        f.audit["recovery"] = saved
        f.options["send"] = lambda *args:f.send(*args) and False
        self.assertRaises(e.Held,dispatch,"32")
        self.reopen()
        self.assertRaises(e.Held,dispatch,"32")
        self.assertEqual(len(f.calls),1)
        self.assertEqual(self.p.tick().status,"held-unsettled")

    def test_local_signed_retirement_reopened(self):
        import apex_switch
        now = int(time())
        full = dict(remote.BUNNY, A=remote.BUNNY["A"]+("84.17.46.52",))
        grant = w.Grant(self.actor,1,adapters.BASE,25,"grant")
        rows = {ip:(ip,dict(type=k,comment=apex_switch.MANAGED[25][k]))
                for k in full for ip in full[k]}
        old = "84.17.46.52"
        def survey(i):
            return dict(seq=i,at=now+60*(i-2),reservation=str(i),budget_verified=True,
                        complete=True,health={ip:"fail" if ip==old else "pass" for ip in rows})
        body = dict(at=now,grant=asdict(grant),published=True,cloudflare=full,desec=full,
                    direct=remote.BUNNY,ids={ip:ip for ip in rows},ttl=60,
                    origin={ip:"supplement" if ip==old else "direct" for ip in rows},
                    surveys=[survey(1),survey(2)])
        opts = dict(key=self.key.public_key(),grant=grant,full=full,direct=remote.BUNNY,
                    rows=rows,clock=monotonic)
        sig = self.key.sign(rc2_history.message(body))
        self.local.publish(body,sig,**opts)
        self.reopen()
        self.assertRaises(dns.ControllerError,self.local.publish,body,sig,**opts)
        def verify(t):
            reader = rc2_history.Published(read=self.local.history,key=opts["key"],
                                           clock=monotonic,wall=lambda:t)
            return reader.withdrawal(grant,full,remote.BUNNY,rows)
        self.assertEqual(verify(now).failed_ids,{old})
        self.assertRaises(dns.ControllerError,verify,now+60)
        rows[old] = ("replaced", rows[old][1])
        self.assertRaises(dns.ControllerError,verify,now)

    def test_automatic_observations_do_not_shorten_stability(self):
        import apex_ipv4
        import reconcile_state
        import bunny_watch
        payload = dict(A=apex_ipv4.empty(),AAAA=reconcile_state.empty(),
                       bunny=bunny_watch.empty(),alerts=[])
        def mts(c):
            if c["op"]=="checkpoint-get":
                return dict(epoch=self.f.coordinator.state["epoch"],active=False,
                            control=self.f.controls,checkpoint=dict(control=self.f.controls,
                            generation=1+int(t>300),savedAt=1000+t,payload=payload))
            return self.f.coordinator.call(self.actor,c)
        self.p.mts = mts
        self.p.primary.automatic.clock = lambda:t
        # Retirement requires exact dual-provider parity, unlike additions.
        self.f.wire.ds["A"].remove("1.1.1.1")
        updated = dict(remote.CF,A=("104.21.65.88",))
        with patch.object(w,"cloudflare_pair",return_value=updated):
            for t in range(0,300,60):
                self.assertEqual(self.p.tick().status,"held-stability")
                self.assertFalse(self.f.wire.calls)
            t = 300
            self.assertEqual(self.p.tick().status,"routine-verified")
            self.assertCountEqual(self.f.wire.calls,["cloudflare","desec"])
            self.assertIn(remote.CF["A"][0],self.f.wire.ds["A"])
            self.assertIn(updated["A"][0],self.f.wire.ds["A"])
            # Fixture time advances independently of the wall-clock TTL.
            import apex_switch
            self.f.wire.calls.clear()
            rows = self.f.provider.source()
            full = {k:tuple(sorted(ip for ip,(_,r) in rows.items() if r["type"]==k))
                    for k in updated}
            ids = {ip:i for ip,(i,r) in rows.items()}
            owned = {i:"direct" for i,r in rows.values()
                     if r.get("comment")==apex_switch.MANAGED[4][r["type"]]}
            grant = self.p.primary.witnesses.current(4)
            now = int(time())
            self.wall = lambda:now+t
            for t in range(360,661,60):
                body = dict(at=now+t,grant=asdict(grant),cloudflare=full,desec=full,direct=updated,
                            origin=owned,ids=ids,published=True,ttl=60)
                self.local.publish(body,self.key.sign(rc2_history.message(body)),
                    key=self.key.public_key(),grant=grant,full=full,direct=updated,rows=rows,
                    clock=monotonic,wall=lambda:now+t)
                answer = self.p.tick().status
                if t<660:
                    self.assertEqual(answer,"held-stability")
                    self.assertFalse(self.f.wire.calls)
            self.assertEqual(answer,"routine-verified")
            self.assertNotIn(remote.CF["A"][0],self.f.wire.ds["A"])
            self.assertIn(updated["A"][0],self.f.wire.ds["A"])

    def test_revoked_at_final_guard_cannot_send(self):
        self.p.authorize = lambda actor,release,op,plan,c: op != "guard"
        self.p.command(*self.signed(4,"STOP"))
        self.assertFalse(self.f.wire.calls)
        self.reopen()
        self.assertEqual(self.p.tick().status,"held-unsettled")
        self.assertFalse(self.f.wire.calls)


class StandbyReview(TestCase):
    def setUp(self):
        from copy import deepcopy
        f = adapters.AdaptersTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.raw = ordinary_state.encode(f.wire.store)
        self.controls = f.controls
        self.rev = "1"*40
        self.signers = {k:Ed25519PrivateKey.generate() for k in storage.HOT_ROLES}
        self.pins = {k:v.public_key().public_bytes_raw() for k,v in self.signers.items()}
        self.before = {k:dict(at=99,since=80,process=k+"-1",role=k,release=self.rev,
            ready=True,resident=True,capacity=True,pending=False,epoch=6,www_clear=True,
            independent=True,controls=storage.digest(f.controls),
            recovery=ordinary_state.blob_sha(self.raw)) for k in self.signers}
        self.current = deepcopy(self.before)
        for row in self.current.values():
            row["at"] = 101

    def signed(self, rows):
        return {k:(v,self.signers[k].sign(storage.readiness_bytes(v))) for k,v in rows.items()}

    def review(self):
        return storage.review_standby(self.rev,self.raw,self.raw,60,epoch=6,
            controls=self.controls,pins=self.pins,before=self.signed(self.before),
            current=self.signed(self.current),requested_at=100,now=102)

    def test_complete_pair_no_authority(self):
        self.assertEqual(ordinary_state.encode(self.review()), self.raw)

    def test_all_roles_required_and_already_resident(self):
        for k in self.signers:
            orig = self.current.pop(k)
            self.assertRaises(dns.ControllerError,self.review)
            self.current[k] = orig
            for field, value in dict(process="replacement",since=100,at=99,ready=False,
                    resident=False,capacity=False,pending=True,epoch=7,release="2"*40).items():
                with self.subTest(role=k,field=field),patch.dict(orig,{field:value}):
                    self.assertRaises(dns.ControllerError,self.review)

    def test_disagreement_pressure_and_wrong_identity(self):
        for k in ("northflank","actions"):
            for field, value in dict(independent=False,recovery="x",controls="x").items():
                with patch.dict(self.before[k],{field:value}):
                    self.assertRaises(dns.ControllerError,self.review)
        with patch.dict(self.current["vm"],www_clear=False):
            self.assertRaises(dns.ControllerError,self.review)
        with patch.dict(self.pins,vm=Ed25519PrivateKey.generate().public_key().public_bytes_raw()):
            self.assertRaises(dns.ControllerError,self.review)
        for t in (100,84):
            with patch.dict(self.before["actions"],at=t):
                self.assertRaises(dns.ControllerError,self.review)


class ResidentTransfer(TestCase):
    def test_both_directions_without_reopening_hosts(self):
        # Keep the actual Python hosts and JS coordinator alive during transfer.
        primary, peer = Direct(), Direct()
        for host in (primary,peer):
            host.setUp()
            self.addCleanup(host.doCleanups)
        peer.f = primary.f
        peer.host("actions")
        co = primary.f.coordinator
        wire = primary.f.wire
        self.assertNotEqual(primary.local.actor,peer.local.actor)
        with patch("warm_admission.read_states", side_effect=AssertionError("external control")), \
                patch.object(Direct,"reopen",side_effect=AssertionError("restart")):
            for old, new in ((peer,primary),(primary,peer)):
                self.assertEqual(new.p.tick().status,"standby")
                co.call("operator",dict(op="freeze",epoch=co.state["epoch"],evidence="c"*64))
                self.assertEqual(old.p.tick().status,"standby")
                self.assertEqual(new.p.tick().status,"standby")
                self.assertFalse(wire.calls)
                co.call("operator",dict(op="activate",epoch=co.state["epoch"],
                    owner=new.actor,control=co.state["applied"],
                    ordinaryCheckpoint=co.state["ordinaryCheckpoint"],evidence="d"*64))
                self.assertEqual(old.p.tick().status,"standby")
                self.assertRaises(dns.ControllerError,co.call,old.actor,
                    dict(op="observe",control=old.local.snapshot()["controls"]))
                self.assertFalse(wire.calls)
            self.assertEqual(peer.p.command(*peer.signed(32,"STOP")).status,"api-verified")
            self.assertCountEqual(wire.calls,["cloudflare","desec"])
