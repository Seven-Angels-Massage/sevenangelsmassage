"""Durable checkpoint/measurement boundary fixtures; no live Globalping calls."""
from copy import deepcopy
import json
from threading import Lock
from unittest import TestCase
from unittest.mock import Mock,patch

import apex_switch
import bunny_watch as bunny
import controller as dns
import dual_controller
import test_warm_routine
from warm_checkpoint import Durable, validated
from warm_scheduler import Scheduler


class ProbeTests(TestCase):
    def test_start_reserves_before_each_read_and_both_protocols(self):
        counts=[]
        lock=Lock()
        def reserve(n):
            with lock: counts.append(n)
            return True
        with patch.object(bunny,"discover",side_effect=lambda _,kind,*a,**kw:
                     {"169.150.207.217"} if kind=="A" else {"2400:52e0:1a00::1094:1"}) as lookup, \
             patch.object(bunny,"probe",return_value="pass") as health:
            result=bunny.start_candidates(bunny.empty(),bunny.chat.utcnow(),reserve_probe=reserve)
        self.assertEqual(set(result),{"A","AAAA"})
        self.assertEqual(counts.count(1),lookup.call_count)
        self.assertEqual(counts.count(4),health.call_count)
        self.assertEqual(counts.count(1),4)
        self.assertEqual(sum(counts),12)

    def test_exhausted_or_unconfirmed_budget_prevents_network(self):
        with patch.object(bunny,"discover") as query,patch.object(bunny,"probe") as probe:
            self.assertEqual(bunny.start_candidates(bunny.empty(),bunny.chat.utcnow(),
                                                    reserve_probe=lambda n:False),{})
            with self.assertRaises(dns.ControllerError):
                bunny.start_candidates(bunny.empty(),bunny.chat.utcnow(),
                    reserve_probe=Mock(side_effect=dns.ControllerError("uncertain")))
        query.assert_not_called();probe.assert_not_called()

    def test_runtime_budget_callback_rejects_uncertain_response(self):
        rpc=Mock(return_value={"reserved":False})
        durable=Durable(rpc,providers=Mock(),read_controls=Mock())
        call=durable.budget(epoch=5,control={"fixture":"control"},scope="routine")
        self.assertFalse(call(4))
        rpc.assert_called_once_with({"op":"probe-reserve","epoch":5,"control":{"fixture":"control"},
                                     "scope":"routine","count":4})
        rpc.side_effect=dns.ControllerError("timeout")
        with self.assertRaises(dns.ControllerError): call(4)


class DurablePlannerTests(TestCase):
    def setUp(self):
        self.t=test_warm_routine.PlannerTests()
        self.t.setUp()
        self.fixture=self.t.fixture
        self.cp={"generation":1,"control":deepcopy(self.fixture.controls),
                 "payload":{**deepcopy(self.t.saved),"alerts":[]}}
        self.commands=[]
        self.status=self.fixture.coordinator.rpc
        def rpc(command):
            self.commands.append(deepcopy(command))
            if command["op"]=="checkpoint-get":
                state=self.status({"op":"status"})
                return {"checkpoint":deepcopy(self.cp),"control":state["observed"],
                        "epoch":state["epoch"],"active":state["active"] is not None}
            if command["op"]=="checkpoint-save":
                self.assertEqual(command["generation"],self.cp["generation"])
                self.cp={"generation":self.cp["generation"]+1,"control":deepcopy(command["control"]),
                         "payload":deepcopy(command["payload"]),"savedAt":1797123200000}
                return {"generation":self.cp["generation"]}
            if command["op"]=="probe-reserve": return {"reserved":True}
            return self.status(command)
        self.durable=Durable(rpc,providers=self.fixture.provider,read_controls=lambda:deepcopy(self.fixture.controls))
        self.t.planner.durable=self.durable

    def prepare(self,*,alert=False):
        def observe(state, now, *, published, reserve_probe):
            self.assertTrue(reserve_probe(4))
            state["surveyed_at"]=bunny.chat.stamp(now)
            return {},[bunny.Alert("A","https_failure",("84.17.46.51",))] if alert else [],self.t.bunny
        with patch.object(bunny,"observe",side_effect=observe), \
             patch.object(dual_controller,"observe_managed_source",return_value=("sync",self.t.desired["AAAA"],"DUAL_SYNC")), \
             patch("managed_discovery.enabled",return_value=False):
            return self.t.planner(deepcopy(self.fixture.controls))

    def test_no_change_retains_discovery_and_alerts_without_desec_read(self):
        proposal=self.prepare(alert=True)
        self.assertIsNone(proposal.plan)
        self.assertEqual(self.cp["generation"],1)
        self.t.read_pair.assert_not_called()
        self.assertEqual(self.fixture.wire.calls,[])
        self.durable.save_nochange(proposal,self.fixture.controls)
        self.assertEqual(self.cp["generation"],2)
        self.assertEqual(self.cp["payload"]["bunny"]["surveyed_at"],"2026-12-13T01:00:00Z")
        self.assertEqual(self.cp["payload"]["alerts"][0]["kind"],"https_failure")
        # A fresh client loads the exact persisted checkpoint and alert after restart.
        restarted=Durable(self.durable.rpc,providers=self.fixture.provider,read_controls=self.durable.read_controls)
        self.assertEqual(restarted.load(self.fixture.controls)["payload"]["alerts"],self.cp["payload"]["alerts"])

    def test_changed_proposal_checkpoint_enters_exact_reserved_journal_not_save(self):
        self.t.desired["A"]=("104.21.65.88",)
        prepared=self.prepare(alert=True)
        self.assertIsNotNone(prepared.plan)
        self.assertEqual(self.cp["generation"],1)
        before,initial,plan=prepared
        self.assertTrue(self.fixture.runner.managed_normal(before,initial,plan,expected_control=self.fixture.controls,
                        routine_checkpoint=prepared.durable,expected_epoch=prepared.epoch)[1])
        journal=self.fixture.coordinator.state["last"]["plan"]["journal"]["detail"]
        self.assertEqual(journal["routineCheckpoint"],prepared.durable)
        self.assertNotIn("checkpoint-save",[c["op"] for c in self.commands])

    def test_stale_nochange_and_missing_migration_hold(self):
        prepared=self.prepare()
        self.t.test.change(25,"STOP","2026-12-13T00:01:00Z")
        with self.assertRaises(dns.ControllerError): self.durable.save_nochange(prepared,self.t.fixture.controls)
        self.cp=None
        with self.assertRaises(dns.ControllerError): self.durable.load(self.fixture.controls)

    def test_switch_start_path_uses_durable_budget_not_legacy_callback(self):
        self.t.test.change(25,"STOP","2026-12-13T00:01:00Z")
        self.assertEqual(self.t.test.runtime.tick(scheduled=False).status,"api-verified")
        self.t.test.change(25,"START","2026-12-13T00:02:00Z")
        self.t.test.runtime.managed_plan=self.t.planner
        self.t.planner.start_token="fixture"
        def start(number,*,token,bunny_checkpoint,reserve_probe):
            self.assertTrue(reserve_probe(4))
            return self.t.bunny
        # Patch the planner's exact durable client; actual API/issue sinks remain fixtures.
        with patch.object(self.durable,"start_bunny",side_effect=lambda **kw:
                          Durable.start_bunny(self.durable,**kw,discover=start)):
            self.assertEqual(self.t.test.runtime.tick(scheduled=False).status,"api-verified")
        self.t.test.discover.assert_not_called()
        self.assertTrue(any(c["op"]=="probe-reserve" and c["scope"]=="start" for c in self.commands))

    def test_warm_probe_planner_and_start_budget_wiring(self):
        import apex_ipv4
        tasks=[]
        def result(task,payload,*,control,reserve_probe=None):
            self.assertEqual(control,self.fixture.controls)
            tasks.append(task)
            if task in {"bunny","bunny-start"}:
                self.assertTrue(reserve_probe(4))
                if task=="bunny-start": return self.t.bunny
                return {"state":payload["state"],"checks":{},"alerts":[],
                        "desired":self.t.bunny}
            if task=="A":
                return {"state":payload["state"],"diagnostics":{"bootstrap_diagnostics":{}},
                        "answer":["sync",self.t.desired["A"],"DUAL_SYNC",1]}
            if task=="AAAA":
                return {"state":payload["state"],"diagnostics":{},
                        "answer":["sync",self.t.desired["AAAA"],"DUAL_SYNC"]}
            if task=="publication": return {"verified":True}
            self.fail(task)
        self.t.planner.probes=Mock(run=result)
        self.t.planner.a_observer=apex_ipv4.observe
        self.t.planner.start_token="fixture"
        self.t.planner(self.fixture.controls)
        self.assertTrue({"A","AAAA","bunny"}.issubset(tasks))
        self.assertEqual(self.t.planner.start_bunny(self.fixture.controls),self.t.bunny)
        self.assertIn("bunny-start",tasks)
        self.assertEqual({c["scope"] for c in self.commands if c["op"]=="probe-reserve"},
                         {"routine","start"})
        self.assertNotIn("checkpoint-save",[c["op"] for c in self.commands])
        self.assertEqual(self.fixture.wire.calls,[])

    def test_unknown_alert_and_oversize_checkpoint_fail_closed(self):
        bad=deepcopy(self.cp["payload"]);bad["alerts"]=[{"bad":True}]
        with self.assertRaises(dns.ControllerError): validated(bad)

    def test_checkpoint_compacts_only_historical_bunny_samples(self):
        p=deepcopy(self.cp["payload"])
        b=p["bunny"]=bunny.empty()
        stamp="2026-12-16T00:00:00Z"
        ips=[f"2400:52e0:1500::{n:x}:1" for n in range(1,257)]
        b["candidates"]={ip:dict(first_seen=stamp,last_seen=stamp,
                                 checked_at=stamp,https="pass") for ip in ips}
        b["checked_at"]="2026-12-16T00:01:00Z"
        b["candidates"][ips[4]]["last_seen"]=b["checked_at"]
        b["published"]={ips[0]:{"incident":True,"failures":2}}
        b["probe_minutes"]={"29950000":42}
        for i,key in enumerate(("manila","confirmed","reported_publication"),1):
            b[key]={"AAAA":[ips[i]]}
        p["alerts"]=[dict(kind="https_failure",rrtype="AAAA",records=[ips[0]],added=[],removed=[])]
        before=deepcopy(p)
        out=validated(p)
        self.assertEqual(p,before)
        rows=out["bunny"]["candidates"]
        self.assertLess(len(rows),256)
        self.assertTrue(set(ips[:5])<=rows.keys())
        self.assertLessEqual(len(json.dumps(out,separators=(",",":")).encode()),32768)
        self.assertEqual(validated(out),out)
        before["bunny"]["candidates"]={ip:b["candidates"][ip] for ip in rows}
        self.assertEqual(out,before)
        b["confirmed"]={"AAAA":sorted(ips)}
        with self.assertRaises(dns.ControllerError): validated(p)

    def test_checkpoint_rejects_invalid_history_before_compaction(self):
        p=deepcopy(self.cp["payload"])
        p["bunny"]["candidates"]={"84.17.46.51":{"last_seen":"invalid"}}
        with self.assertRaises(dns.ControllerError): validated(p)

    def test_scheduler_commits_unchanged_checkpoint_and_routine_alert(self):
        def observe(state,now,*,published,reserve_probe):
            self.assertTrue(reserve_probe(4))
            state["surveyed_at"]=bunny.chat.stamp(now)
            return {},[bunny.Alert("A","https_failure",("84.17.46.51",))],self.t.bunny
        self.t.test.runtime.managed_plan=self.t.planner
        self.fixture.provider.source=Mock(wraps=self.fixture.provider.source)
        self.t.planner.source_ready=Mock(return_value=True)
        with patch.object(bunny,"observe",side_effect=observe), \
             patch.object(dual_controller,"observe_managed_source",return_value=("sync",self.t.desired["AAAA"],"DUAL_SYNC")), \
             patch("managed_discovery.enabled",return_value=False):
            result=Scheduler(self.t.test.runtime).poll()
        self.fixture.provider.source.assert_called_once_with()
        self.assertLessEqual(self.t.planner.source_ready.call_count,1)
        self.t.read_pair.assert_not_called()
        self.assertEqual(result.status,"routine-checkpoint-verified")
        self.assertEqual(self.cp["generation"],2)
        self.assertEqual(self.fixture.wire.calls,[])
        self.assertEqual(self.cp["payload"]["alerts"][0]["kind"],"https_failure")

    def test_failed_inventory_never_retries_or_reports_success(self):
        self.t.test.runtime.managed_plan=self.t.planner
        self.fixture.provider.source=Mock(side_effect=dns.ControllerError("read failed"))
        result=Scheduler(self.t.test.runtime).poll()
        self.fixture.provider.source.assert_called_once_with()
        self.assertIsNone(result.cycle)
        self.assertEqual(self.cp["generation"],1)
        self.t.read_pair.assert_not_called()

    def test_seed_requires_actual_matching_provider_and_bunny_ownership(self):
        payload=deepcopy(self.cp["payload"])
        before=self.fixture.provider.source()
        epoch=self.status({"op":"status"})["epoch"]
        with self.assertRaises(dns.ControllerError):
            self.durable.seed(epoch=epoch,control=self.fixture.controls,verified_payload=payload,before=before)
        payload["bunny"]["published"]={ip:{"failures":0,"incident":False}
                                      for ips in self.t.bunny.values() for ip in ips}
        # Verify the explicit migration command, without contacting a live DO.
        rpc=Mock(return_value={"generation":1})
        authorized=Durable(rpc,providers=self.fixture.provider,read_controls=self.durable.read_controls)
        self.assertEqual(authorized.seed(epoch=epoch,control=self.fixture.controls,verified_payload=payload,
                                         before=before),{"generation":1})
        rpc.assert_called_once()
        self.assertEqual(rpc.call_args.args[0]["op"],"checkpoint-seed")
        payload["alerts"]=[{"rrtype":"A","kind":"https_failure","records":["84.17.46.51"],"added":[],"removed":[]}]*65
        with self.assertRaises(dns.ControllerError): validated(payload)
