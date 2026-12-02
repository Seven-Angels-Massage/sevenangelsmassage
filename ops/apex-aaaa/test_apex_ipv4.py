import unittest
from unittest.mock import Mock,patch
from datetime import datetime,timezone
import controller as c
import dual_controller as d
import apex_ipv4 as a

IPS=("104.21.65.87","172.67.189.179")
OLD=("104.21.65.1",)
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
        for rows in ([],[extra(IPS[0])],[fixed(),fixed()],[fixed(),extra("8.8.8.8")],[fixed(),extra(IPS[0],comment="manual")],[fixed(),extra(IPS[0],proxied=True)],[fixed(ttl=300)]):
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
            api.request("PATCH",values)
            self.assertEqual(sess.request.call_args.kwargs["json"],[{"subname":"","type":"A","ttl":900,"records":sorted([a.FIXED,*values])}])
        with self.assertRaises(c.ControllerError):api.request("PATCH",("8.8.8.8",))
        with self.assertRaises(c.ControllerError):api.request("DELETE")
    def test_desec_429_no_retry(self):
        sess=Mock();sess.request.return_value=Mock(status_code=429)
        with self.assertRaises(c.ApiError):a.DeSECA("fake",sess).request("PATCH",IPS)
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
    def run_case(self,state=None,reader=lambda:OPEN,observer=observed):
        cf,ds,inv=Mock(),Mock(),Mock();cf.replace.return_value=True;ds.replace.return_value=True
        r,s=a.run(state or a.empty(),True,environ=ENV,reader=reader,cf_api=cf,ds_api=ds,invalidate=inv,observer=observer,now=NOW)
        return r,s,cf,ds,inv
    def test_start_both(self):
        r,s,cf,ds,inv=self.run_case()
        self.assertEqual(r["status"],"ACTIVE");self.assertEqual(s["providers"],{"cloudflare":list(IPS),"desec":list(IPS)})
        inv.assert_called_once();self.assertEqual(cf.replace.call_args.args[1],IPS);self.assertEqual(ds.replace.call_args.args[1],IPS)
    def test_checkpoint_zero_management_api(self):
        state=a.empty();state.update(control="open",providers={"cloudflare":list(IPS),"desec":list(IPS)})
        r,s,cf,ds,inv=self.run_case(state)
        self.assertEqual(r["status"],"ACTIVE");cf.snapshot.assert_not_called();ds.snapshot.assert_not_called();inv.assert_not_called()
    def test_stop_shared_issue_both_withdraw_extras(self):
        r,s,cf,ds,inv=self.run_case(reader=lambda:CLOSED,observer=lambda *_:self.fail("STOP must not depend on DNS"))
        self.assertEqual(r["status"],"STOPPED");self.assertEqual(cf.replace.call_args.args[1],());self.assertEqual(ds.replace.call_args.args[1],())
    def test_cf_dns_down_retains_cf_withdraws_ds_extras(self):
        r,s,cf,ds,inv=self.run_case(observer=lambda *_:("withdraw",(),"DUAL_DNS_DOWN",4))
        self.assertEqual(r["status"],"AUTO_WITHDRAWN");cf.snapshot.assert_not_called();self.assertEqual(ds.replace.call_args.args[1],())
    def test_hold_no_writes(self):
        r,s,cf,ds,inv=self.run_case(observer=lambda *_:("hold",(),"A_HTTPS_HOLD",1))
        self.assertEqual(r["status"],"HOLD");cf.snapshot.assert_not_called();ds.snapshot.assert_not_called()
    def test_alert_dedup(self):
        r,s,*_=self.run_case();a.transition(s,r,"https://github.com/example")
        self.assertEqual(len(s["pending"]),1);s["pending"].clear()
        r["providers"]={"cloudflare":"CHECKPOINT_VERIFIED","desec":"CHECKPOINT_VERIFIED"}
        a.transition(s,r,"https://github.com/example/2");self.assertEqual(s["pending"],[])
    def test_bad_state_rejected(self):
        s=a.empty();s["providers"]["desec"]=["8.8.8.8"]
        with self.assertRaises(c.ControllerError):a.validate(s)
    def test_https_required(self):
        state=a.empty();state["source"]=list(IPS);src=c.Probe("healthy",IPS)
        with patch.object(c,"discover",return_value=(c.BOOTSTRAP,True)),patch.object(d,"sample",return_value=d.Sample((src,src),("healthy","healthy"))),patch.object(a,"https_ok",return_value=False):
            self.assertEqual(a.observe(state,NOW)[2],"A_HTTPS_HOLD")
if __name__=="__main__":unittest.main()
