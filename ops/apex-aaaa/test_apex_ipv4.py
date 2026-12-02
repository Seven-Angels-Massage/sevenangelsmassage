import unittest
from unittest.mock import Mock,patch
from datetime import datetime,timezone
import controller as c
import dual_controller as d
import apex_ipv4 as a

IPS=("104.21.65.87","172.67.189.179")
OLD=("104.21.65.1",)
MANUAL="8.8.4.4"
BASE=(a.FIXED,)
BASE_WITH_MANUAL=tuple(sorted([a.FIXED,MANUAL]))
NOW=datetime(2026,12,3,tzinfo=timezone.utc)
ENV={"APEX_A_BACKUP_MODE":"enabled","EXCLUSIVE_APEX_A_OWNER":"true","APEX_AAAA_DUAL_MODE":"enabled","EXCLUSIVE_APEX_AAAA_OWNER":"true"}
OPEN=c.MaintenanceState("open")
CLOSED=c.MaintenanceState("closed")
def fixed(**kw):return {**{"id":"0"*32,"type":"A","name":c.DOMAIN,"content":a.FIXED,"proxied":False,"ttl":900},**kw}
def extra(ip,**kw):return {**{"id":"1"*32,"type":"A","name":c.DOMAIN,"content":ip,"proxied":False,"ttl":900,"comment":a.COMMENT},**kw}
def observed(state,now):return "sync",IPS,"DUAL_SYNC",4

class Tests(unittest.TestCase):
    def test_apex_guard_fixed_and_marked(self):
        self.assertTrue(d.apex_a_ready([fixed()]))
        self.assertTrue(d.apex_a_ready([fixed(),extra(IPS[0])]))
        self.assertTrue(d.apex_a_ready([fixed(),extra(IPS[0],comment="manual")]))
        self.assertTrue(d.apex_a_ready([fixed(),extra(MANUAL,comment="manual")]))
        for rows in ([],[extra(IPS[0])],[fixed(),fixed()],[fixed(),extra("8.8.8.8")],[fixed(),extra(IPS[0],proxied=True)],[fixed(ttl=300)]):
            self.assertFalse(d.apex_a_ready(rows))
    def test_cloudflare_batch_preserves_fixed(self):
        api=a.CloudflareA("fake",session=Mock())
        initial=a.CFIPv4State("0"*32,(d.CFRecord("1"*32,OLD[0],900,False),),True)
        after=a.CFIPv4State("0"*32,tuple(d.CFRecord(str(i)*32,ip,900,False) for i,ip in enumerate(IPS,2)),True)
        with patch.object(api,"snapshot",side_effect=[initial,after]),patch.object(api,"request") as req:
            self.assertTrue(api.replace(initial,IPS,guard=lambda:True))
        p=req.call_args.kwargs["payload"]
        self.assertEqual(p["deletes"],[{"id":"1"*32}]);self.assertEqual(p["patches"],[])
        self.assertTrue(all(x["name"]==c.DOMAIN and x["type"]=="A" and x["proxied"] is False and x["comment"]==a.COMMENT for x in p["posts"]))
    def test_desec_patch_never_removes_netlify(self):
        sess=Mock();sess.request.return_value=Mock(status_code=200)
        api=a.DeSECA("fake",sess)
        for values in (IPS,()):
            records=sorted([a.FIXED,*values])
            api.request("PATCH",records)
            self.assertEqual(sess.request.call_args.kwargs["json"],[{"subname":"","type":"A","ttl":900,"records":records}])
        with self.assertRaises(c.ControllerError):api.request("PATCH",("8.8.8.8",))
        with self.assertRaises(c.ControllerError):api.request("DELETE")
    def test_desec_429_no_retry(self):
        sess=Mock();sess.request.return_value=Mock(status_code=429)
        with self.assertRaises(c.ApiError):a.DeSECA("fake",sess).request("PATCH",sorted([*BASE,*IPS]))
        sess.request.assert_called_once()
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
    def run_case(self,state=None,reader=lambda:OPEN,observer=observed,baseline=BASE,managed=OLD,ds_addresses=BASE):
        cf,ds,inv=Mock(),Mock(),Mock();cf.replace.return_value=True;ds.replace.return_value=True
        backups=tuple(d.CFRecord(str(i)*32,ip,900,False) for i,ip in enumerate(managed,2))
        current=a.CFIPv4State("0"*32,backups,True,baseline)
        cf.apex_snapshot.return_value=cf.snapshot.return_value=current
        ds.snapshot.return_value=c.Snapshot(ds_addresses,900)
        r,s=a.run(state or a.empty(),True,environ=ENV,reader=reader,cf_api=cf,ds_api=ds,invalidate=inv,observer=observer,now=NOW)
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
    def test_cf_dns_down_retains_cf_withdraws_ds_extras(self):
        r,s,cf,ds,inv=self.run_case(observer=lambda *_:("withdraw",(),"DUAL_DNS_DOWN",4))
        self.assertEqual(r["status"],"AUTO_WITHDRAWN");cf.replace.assert_not_called();self.assertEqual(ds.replace.call_args.args[1],BASE)
    def test_hold_no_writes(self):
        r,s,cf,ds,inv=self.run_case(observer=lambda *_:("hold",(),"A_HTTPS_HOLD",1))
        self.assertEqual(r["status"],"HOLD");cf.apex_snapshot.assert_not_called();ds.snapshot.assert_not_called()
    def test_alert_dedup(self):
        r,s,*_=self.run_case();a.transition(s,r,"https://github.com/example")
        self.assertEqual(len(s["pending"]),1);s["pending"].clear()
        r["providers"]={"cloudflare":"CHECKPOINT_VERIFIED","desec":"CHECKPOINT_VERIFIED"}
        a.transition(s,r,"https://github.com/example/2");self.assertEqual(s["pending"],[])
    def test_bad_state_rejected(self):
        s=a.empty();s["providers"]["desec"]=["8.8.8.8"]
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

    def test_ordinary_source_overlap_survives_stop(self):
        ordinary=tuple(sorted([a.FIXED,IPS[0]]))
        r,s,cf,ds,_=self.run_case(baseline=ordinary)
        self.assertEqual(cf.replace.call_args.args[1],(IPS[1],))
        r,s,cf,ds,_=self.run_case(s,reader=lambda:CLOSED,baseline=ordinary,
                                  managed=(IPS[1],),ds_addresses=tuple(sorted([*BASE,*IPS])))
        self.assertEqual(r["status"],"STOPPED")
        self.assertEqual(ds.replace.call_args.args[1],ordinary)

    def test_legacy_checkpoint_migrates(self):
        state=a.empty()
        for key in ("baseline","known_desec","publication_verified"):
            del state[key]
        state["providers"]["desec"]=list(IPS)
        migrated=a.validate(state)
        self.assertEqual(migrated["providers"]["desec"],sorted([*BASE,*IPS]))
        self.assertEqual(migrated["baseline"],list(BASE))

    def test_publication_requires_every_authoritative_signed_answer(self):
        endpoints={name:(f"192.0.2.{i}",) for i,name in enumerate((*c.CF_NS,*c.DESEC_NS),1)}
        expected=tuple(sorted([*BASE,*IPS]))
        with patch.object(c,"discover",return_value=(endpoints,True)),patch.object(
            d,"probe",return_value=(c.Probe("healthy",expected),True)) as probe,patch.object(a,"https_ok",return_value=True) as https:
            self.assertTrue(a.verify_publication(expected,lambda _:None))
            self.assertEqual(probe.call_count,4)
            https.assert_called_once_with(a.FIXED)
        with patch.object(c,"discover",return_value=(endpoints,True)),patch.object(
            d,"probe",return_value=(c.Probe("healthy",expected),False)):
            self.assertFalse(a.verify_publication(expected,lambda _:None))

    def test_https_required(self):
        state=a.empty();state["source"]=list(IPS);src=c.Probe("healthy",IPS)
        with patch.object(c,"discover",return_value=(c.BOOTSTRAP,True)),patch.object(d,"sample",return_value=d.Sample((src,src),("healthy","healthy"))),patch.object(a,"https_ok",return_value=False):
            self.assertEqual(a.observe(state,NOW)[2],"A_HTTPS_HOLD")
if __name__=="__main__":unittest.main()
