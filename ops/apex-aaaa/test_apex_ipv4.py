import unittest
from unittest.mock import Mock,patch
from datetime import datetime,timezone
import controller as c
import dual_controller as d
import apex_ipv4 as a

IPS=("104.21.65.87","172.67.189.179")
OLD=("104.21.65.1",)
MANUAL="8.8.4.4"
NETLIFY_EXAMPLE="75.2.60.5"
BASE=(NETLIFY_EXAMPLE,)
BASE_WITH_MANUAL=tuple(sorted([NETLIFY_EXAMPLE,MANUAL]))
NOW=datetime(2026,12,3,tzinfo=timezone.utc)
ENV={"APEX_A_BACKUP_MODE":"enabled","EXCLUSIVE_APEX_A_OWNER":"true","APEX_AAAA_DUAL_MODE":"enabled","EXCLUSIVE_APEX_AAAA_OWNER":"true"}
OPEN=c.MaintenanceState("open")
CLOSED=c.MaintenanceState("closed")
def fixed(**kw):return {**{"id":"0"*32,"type":"A","name":c.DOMAIN,"content":NETLIFY_EXAMPLE,"proxied":False,"ttl":900},**kw}
def extra(ip,**kw):return {**{"id":"1"*32,"type":"A","name":c.DOMAIN,"content":ip,"proxied":False,"ttl":900,"comment":a.COMMENT},**kw}
def observed(state,now):return "sync",IPS,"DUAL_SYNC",4

class Tests(unittest.TestCase):
    def test_apex_guard_accepts_any_valid_ordinary_set(self):
        self.assertTrue(d.apex_a_ready([]))
        self.assertTrue(d.apex_a_ready([extra(IPS[0])]))
        self.assertTrue(d.apex_a_ready([fixed()]))
        self.assertTrue(d.apex_a_ready([fixed(),extra(IPS[0])]))
        self.assertTrue(d.apex_a_ready([fixed(),extra(IPS[0],comment="manual")]))
        self.assertTrue(d.apex_a_ready([fixed(),extra(MANUAL,comment="manual")]))
        self.assertTrue(d.apex_a_ready([fixed(),extra("8.8.8.8")]))
        for rows in ([fixed(),fixed()],[fixed(),extra("10.0.0.1")],[fixed(),extra(IPS[0],proxied=True)],[fixed(ttl=300)]):
            self.assertFalse(d.apex_a_ready(rows))
    def test_cloudflare_batch_preserves_fixed(self):
        api=a.CloudflareA("fake",session=Mock())
        initial=a.CFIPv4State((d.CFRecord("1"*32,OLD[0],900,False),), True, BASE)
        after=a.CFIPv4State(tuple(d.CFRecord(str(i)*32,ip,900,False) for i,ip in enumerate(IPS,2)), True, BASE)
        with patch.object(api,"snapshot",side_effect=[initial,after]),patch.object(api,"request") as req:
            self.assertTrue(api.replace(initial,IPS,guard=lambda:True))
        p=req.call_args.kwargs["payload"]
        self.assertEqual(p["deletes"],[{"id":"1"*32}]);self.assertEqual(p["patches"],[])
        self.assertTrue(all(x["name"]==c.DOMAIN and x["type"]=="A" and x["proxied"] is False and x["comment"]==a.COMMENT for x in p["posts"]))
    def test_desec_replaces_or_deletes_only_the_apex_a_set(self):
        session = Mock()
        session.request.return_value = Mock(status_code=204)
        api = a.DeSECA("fake", session)
        before = c.Snapshot(BASE, 900)
        for desired in (IPS, ()):
            after = c.Snapshot(desired, 900) if desired else None
            with patch.object(api, "snapshot", side_effect=[before, after]):
                self.assertTrue(api.replace(before, desired, lambda: True))
            item = {"subname": "", "type": "A", "records": list(desired)}
            if desired:
                item["ttl"] = 900
            self.assertEqual(session.request.call_args.kwargs["json"], [item])
        with self.assertRaises(c.ControllerError):
            api.request("PATCH", c.API_BULK, [{"subname": "www", "type": "A", "records": []}])
        with self.assertRaises(c.ControllerError):
            api.request("DELETE", a.A_URL)

    def test_desec_404_means_absent_and_429_does_not_retry(self):
        session = Mock()
        api = a.DeSECA("fake", session)
        session.request.return_value = Mock(status_code=404)
        self.assertIsNone(api.snapshot())
        session.reset_mock()
        session.request.return_value = Mock(status_code=429)
        with self.assertRaises(c.ApiError):
            api.request("PATCH", c.API_BULK, [{"subname": "", "type": "A", "records": []}])
        session.request.assert_called_once()

    def test_preview_no_writes(self):
        cf,ds,inv=Mock(),Mock(),Mock()
        r,s=a.run(a.empty(),False,reader=lambda:OPEN,cf_api=cf,ds_api=ds,invalidate=inv,observer=observed,now=NOW)
        self.assertEqual(r["status"],"OBSERVE");cf.snapshot.assert_not_called();ds.snapshot.assert_not_called();inv.assert_not_called()
    def test_missing_ownership_holds(self):
        r,s=a.run(a.empty(),True,environ={},reader=lambda:OPEN,observer=observed,now=NOW)
        self.assertEqual(r["status"],"HOLD")
    def test_missing_credential_holds(self):
        cf=Mock()
        r,s=a.run(a.empty(),True,environ=ENV,reader=lambda:OPEN,cf_api=cf,observer=observed,now=NOW)
        self.assertEqual(r["reason"],"A_CREDENTIALS_MISSING");cf.snapshot.assert_not_called()
    def run_case(self,state=None,reader=lambda:OPEN,observer=observed,baseline=BASE,managed=OLD,ds_addresses=BASE,
                 restore_ownership=None):
        cf,ds,inv=Mock(),Mock(),Mock();cf.replace.return_value=True;ds.replace.return_value=True
        backups=tuple(d.CFRecord(str(i)*32,ip,900,False) for i,ip in enumerate(managed,2))
        current=a.CFIPv4State(backups, True, baseline)
        cf.apex_snapshot.return_value=cf.snapshot.return_value=current
        ds.snapshot.return_value=c.Snapshot(ds_addresses, 900) if ds_addresses else None
        r,s=a.run(state or a.empty(),True,environ=ENV,reader=reader,cf_api=cf,ds_api=ds,invalidate=inv,observer=observer,now=NOW,
                  restore_ownership=restore_ownership)
        return r,s,cf,ds,inv
    def test_start_both(self):
        r,s,cf,ds,inv=self.run_case()
        total=sorted([*BASE,*IPS])
        self.assertEqual(r["status"],"ACTIVE");self.assertEqual(s["providers"],{"cloudflare":list(IPS),"desec":total})
        inv.assert_called_once();self.assertEqual(cf.replace.call_args.args[1],IPS);self.assertEqual(ds.replace.call_args.args[1],tuple(total))
    def test_checkpoint_only_reads_cf_apex(self):
        state=a.empty();state.update(control="open",providers={"cloudflare":list(IPS),"desec":sorted([*BASE,*IPS])})
        r,s,cf,ds,inv=self.run_case(state,managed=IPS)
        self.assertEqual(r["status"],"ACTIVE")
        cf.apex_snapshot.assert_called_once();cf.snapshot.assert_not_called();ds.snapshot.assert_not_called();inv.assert_not_called()
    def test_stop_shared_issue_both_withdraw_extras(self):
        r,s,cf,ds,inv=self.run_case(reader=lambda:CLOSED,observer=lambda *_:self.fail("STOP must not depend on DNS"))
        self.assertEqual(r["status"],"STOPPED");self.assertEqual(cf.replace.call_args.args[1],());self.assertEqual(ds.replace.call_args.args[1],BASE)
        self.assertTrue(cf.replace.call_args.kwargs["stop"])
        cf.snapshot.assert_not_called()

    def test_stop_cloudflare_batch_uses_apex_only(self):
        api = a.CloudflareA("fake", session=Mock())
        before = a.CFIPv4State((d.CFRecord("1" * 32, IPS[0], 900, False),), True, BASE)
        after = a.CFIPv4State((), True, BASE)
        with patch.object(api, "apex_snapshot", side_effect=[before, after]), \
             patch.object(api, "snapshot", side_effect=AssertionError("STOP must not read the source")), \
             patch.object(api, "request") as req:
            with self.assertRaisesRegex(d.CFError, "CF_SCOPE_GUARD"):
                api.replace(before, IPS, guard=lambda: True, stop=True)
            self.assertTrue(api.replace(before, (), guard=lambda: True, stop=True))
        req.assert_called_once_with("POST", payload={"deletes": [{"id": "1" * 32}], "patches": [], "posts": []})
    def test_cf_dns_down_retains_cf_withdraws_ds_extras(self):
        r,s,cf,ds,inv=self.run_case(observer=lambda *_:("withdraw",(),"DUAL_DNS_DOWN",4))
        self.assertEqual(r["status"],"AUTO_WITHDRAWN");cf.replace.assert_not_called();self.assertEqual(ds.replace.call_args.args[1],BASE)
    def test_hold_no_writes(self):
        r,s,cf,ds,inv=self.run_case(observer=lambda *_:("hold",(),"A_HTTPS_HOLD",1))
        self.assertEqual(r["status"],"HOLD");cf.apex_snapshot.assert_called_once();ds.snapshot.assert_not_called()
    def test_managed_a_uses_shared_chat_classification_and_rendering(self):
        result, _, *_ = self.run_case()
        report = a.notification_result(result)
        active = a.n.classify(report, "success", "A")
        event = a.n.build_event(active, None, report, "100", 1, NOW, 0)
        self.assertEqual(active["status"], "ACTIVE")
        self.assertIn("Record: @ A", event["message"])
        self.assertIn("IPv4 records: 2", event["message"])
        self.assertIn("deSEC API change: A updated", event["message"])
        self.assertEqual(a.n.display_metadata(report, active)["provider_changes"],
                         {"cloudflare": "sync", "desec": "sync"})
        a.n.validate_state_item(active)
        with self.assertRaises(a.n.NotificationError):
            a.n.classify(report, "success")

        unchanged = {**result, "managed_changes": {},
                     "providers": {"cloudflare": "API_VERIFIED", "desec": "CHECKPOINT_VERIFIED"}}
        verified = a.notification_result(unchanged)
        self.assertEqual(a.n.notification_fingerprint(a.n.classify(verified, "success", "A")),
                         a.n.notification_fingerprint(active))
        self.assertFalse(a.n.display_metadata(verified, active)["changed"])

    def test_shared_managed_a_stop_hold_error_and_recovery(self):
        healthy, _, *_ = self.run_case()
        stopped, _, *_ = self.run_case(reader=lambda: CLOSED)
        held, _, *_ = self.run_case(observer=lambda *_: ("hold", (), "DUAL_DNS_INCONCLUSIVE", 4))
        failed = {**healthy, "providers": {**healthy["providers"], "desec": "DESEC_API_HTTP_429"},
                  "status": "PARTIAL", "managed_changes": {}}
        for raw, status, label in ((stopped, "STOPPED", "STOP confirmed"), (held, "HOLD", "on hold"),
                                   (failed, "ERROR", "sync ERROR")):
            report = a.notification_result(raw)
            classified = a.n.classify(report, "success", "A")
            self.assertEqual(classified["status"], status)
            event = a.n.build_event(classified, None, report, "100", 1, NOW, 0)
            self.assertIn(label, event["message"])
        report = a.notification_result(healthy)
        active = a.n.classify(report, "success", "A")
        event = a.n.build_event(active, classified, report, "101", 1, NOW, 0)
        self.assertIn("sync recovered", event["message"])

    def test_bad_state_rejected(self):
        s=a.empty();s["providers"]["desec"]=("8.8.8.8",)
        with self.assertRaises(a.n.NotificationError):a.validate(s)
    def test_future_apex_records_mirror_and_survive_stop(self):
        r,s,cf,ds,inv=self.run_case(baseline=BASE_WITH_MANUAL)
        expected=tuple(sorted([*BASE_WITH_MANUAL,*IPS]))
        self.assertEqual(r["status"],"ACTIVE")
        self.assertEqual(ds.replace.call_args.args[1],expected)
        self.assertEqual(cf.replace.call_args.args[1],IPS)
        stopped,_,cf,ds,_=self.run_case(s,reader=lambda:CLOSED,baseline=BASE_WITH_MANUAL,managed=IPS,ds_addresses=expected)
        self.assertEqual(stopped["status"],"STOPPED")
        self.assertEqual(ds.replace.call_args.args[1],BASE_WITH_MANUAL)
        self.assertEqual(cf.replace.call_args.args[1],())

    def test_removed_cf_ordinary_record_reconciles_previously_mirrored_value(self):
        state=a.empty()
        total=sorted([*BASE_WITH_MANUAL,*IPS])
        state.update(baseline=list(BASE_WITH_MANUAL),providers={"cloudflare":list(IPS),"desec":total})
        r,s,cf,ds,_=self.run_case(state,managed=IPS,ds_addresses=tuple(total))
        self.assertEqual(r["status"],"ACTIVE")
        cf.replace.assert_not_called()
        self.assertEqual(ds.replace.call_args.args[1],tuple(sorted([*BASE,*IPS])))

    def test_unknown_desec_address_is_preserved(self):
        r,s,cf,ds,_=self.run_case(ds_addresses=BASE_WITH_MANUAL)
        self.assertEqual(r["providers"]["desec"],"DESEC_A_UNMANAGED_ADDRESSES")
        ds.replace.assert_not_called()

    def test_separate_ownership_recovers_an_old_bunny_ipv4_address(self):
        retired = "169.150.207.217"
        restore = Mock(return_value=(retired,))
        old = tuple(sorted((*BASE, retired)))
        result, state, _, ds, _ = self.run_case(ds_addresses=old, restore_ownership=restore)
        restore.assert_called_once_with()
        self.assertEqual(result["recovered_desec_ownership"], [retired])
        self.assertEqual(result["status"], "ACTIVE")
        self.assertEqual(state["providers"]["desec"], sorted((*BASE,*IPS)))
        self.assertEqual(ds.replace.call_args.args[1], tuple(sorted((*BASE,*IPS))))

    def test_ordinary_source_overlap_survives_stop(self):
        ordinary=tuple(sorted([NETLIFY_EXAMPLE,IPS[0]]))
        r,s,cf,ds,_=self.run_case(baseline=ordinary)
        self.assertEqual(cf.replace.call_args.args[1],(IPS[1],))
        r,s,cf,ds,_=self.run_case(s,reader=lambda:CLOSED,baseline=ordinary,
                                  managed=(IPS[1],),ds_addresses=tuple(sorted([*BASE,*IPS])))
        self.assertEqual(r["status"],"STOPPED")
        self.assertEqual(ds.replace.call_args.args[1],ordinary)

    def test_legacy_checkpoint_migrates(self):
        state=a.empty()
        for key in ("source_owner","baseline","known_desec","publication_verified","desec_managed"):
            del state[key]
        state["source"] = list(IPS)
        state["providers"]["desec"]=list(IPS)
        migrated=a.validate(state)
        self.assertEqual(migrated["source_owner"], "cloudflare." + c.DOMAIN)
        self.assertIsNone(migrated["source"])
        self.assertEqual(migrated["providers"]["desec"],sorted([*BASE,*IPS]))
        self.assertIsNone(migrated["baseline"])
        self.assertEqual(migrated["desec_managed"],list(IPS))

    def test_previous_source_keeps_verified_ipv4_destinations(self):
        _, state, *_ = self.run_case()
        state["source_owner"] = "www." + c.DOMAIN
        state["source"] = list(IPS)
        migrated = a.validate(state)
        self.assertIsNone(migrated["source"])
        self.assertEqual(migrated["providers"], state["providers"])
        self.assertEqual(migrated["desec_managed"], state["desec_managed"])

    def test_delete_netlify_with_managed_backups_and_without_alert(self):
        live, saved, *_ = self.run_case()
        old = a.n.classify(a.notification_result(live), "success", "A")

        result, state, cf, ds, _ = self.run_case(
            saved, baseline=(), managed=IPS, ds_addresses=tuple(sorted([*BASE, *IPS])))
        self.assertEqual(result["status"], "ACTIVE")
        self.assertEqual(ds.replace.call_args.args[1], IPS)
        cf.replace.assert_not_called()
        report = a.notification_result(result)
        current = a.n.classify(report, "success", "A")
        self.assertEqual(a.n.notification_fingerprint(current), a.n.notification_fingerprint(old))
        self.assertFalse(a.n.display_metadata(report, current)["changed"])

    def test_stop_and_delete_last_ordinary_a(self):
        r, saved, *_ = self.run_case(
            reader=lambda: CLOSED, managed=(), observer=lambda *_: self.fail("STOP probes source"))
        self.assertEqual(r["status"], "STOPPED")
        result, state, cf, ds, _ = self.run_case(
            saved, reader=lambda: CLOSED, baseline=(), managed=(), ds_addresses=BASE)
        self.assertEqual(result["status"], "STOPPED")
        self.assertEqual(ds.replace.call_args.args[1], ())
        self.assertEqual(state["providers"]["desec"], [])
        cf.replace.assert_not_called()

    def test_ordinary_deletion_continues_during_managed_hold(self):
        _, saved, *_ = self.run_case()
        result, state, cf, ds, _ = self.run_case(
            saved, baseline=(), managed=IPS, ds_addresses=tuple(sorted([*BASE,*IPS])),
            observer=lambda *_: ("hold", (), "DUAL_DNS_INCONCLUSIVE", 4))
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(ds.replace.call_args.args[1], IPS)
        self.assertEqual(state["desec_managed"], list(IPS))
        cf.replace.assert_not_called()
        cf.snapshot.assert_not_called()

    def test_publication_requires_signed_answers_including_empty_apex_a(self):
        endpoints={name:(f"192.0.2.{i}",) for i,name in enumerate((*c.CF_NS,*c.DESEC_NS),1)}
        expected=tuple(sorted([*BASE,*IPS]))
        for records, status in ((expected, "healthy"), ((), "nodata")):
            with patch.object(c,"discover",return_value=(endpoints,True)), patch.object(
                    d,"probe",return_value=(c.Probe(status,records),True)) as probe:
                self.assertTrue(a.verify_publication(records,lambda _:None))
                self.assertEqual(probe.call_count,4)
            with patch.object(c,"discover",return_value=(endpoints,True)), patch.object(
                    d,"probe",return_value=(c.Probe(status,records),False)):
                self.assertFalse(a.verify_publication(records,lambda _:None))

    def test_new_cloudflare_candidates_require_https(self):
        state=a.empty()
        source=c.Probe("healthy",IPS)
        with patch.object(c,"discover",return_value=(c.BOOTSTRAP,True)), patch.object(
                d,"sample",return_value=d.Sample((source,source),("healthy","healthy"))) as sample, patch.object(
                a,"https_ok",return_value=False):
            self.assertEqual(a.observe(state,NOW,sleep=lambda _:None)[2],"A_HTTPS_HOLD")
            self.assertEqual(sample.call_count,c.ROUNDS)

    def test_unchanged_managed_dns_uses_same_single_round_fast_path(self):
        state=a.empty()
        state["source"]=list(IPS)
        source=c.Probe("healthy",IPS)
        with patch.object(c,"discover",return_value=(c.BOOTSTRAP,True)), patch.object(
                d,"sample",return_value=d.Sample((source,source),("healthy","healthy"))) as sample, patch.object(
                a,"https_ok") as https:
            self.assertEqual(a.observe(state,NOW),("sync",IPS,"DUAL_SYNC",1))
            sample.assert_called_once()
            https.assert_not_called()


if __name__=="__main__":unittest.main()
