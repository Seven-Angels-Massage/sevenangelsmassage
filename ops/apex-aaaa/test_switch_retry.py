import unittest
from unittest.mock import Mock, patch
import test_apex_switch as fixtures
import apex_switch as s
import ordinary_apex as ordinary
import controller as dns

class RetryTests(unittest.TestCase):
    def setUp(self):
        self.cf,self.clients,self.journal=fixtures.SwitchTests().configured()
        self.before=ordinary.inventory(self.cf)
        self.snapshots={k:v.snapshot() for k,v in self.clients.items()}
        self.state=fixtures.SwitchTests.closed
        self.plan=s.plan_switch(32,self.state,self.before,self.snapshots,journal=self.journal)

    def test_partial_cloudflare_success_rebuilds_batch_without_replaying(self):
        def replan(rows,snaps):
            return s.plan_switch(32,self.state,rows,snaps,journal=self.journal)
        def attempt(cf,clients,before,snapshots,plan,*args,**kw):
            if not cf.writes:
                cf.request("POST",payload=plan.cloudflare_batch)
                return {"Cloudflare":"API verified","deSEC A":"Unconfirmed"}
            self.assertFalse(any(plan.cloudflare_batch.values()))
            return {"Cloudflare":"API verified","deSEC A":"API verified","deSEC AAAA":"API verified"}
        with patch.object(s,"apply_once",side_effect=attempt) as apply:
            results,_=s.retry_switch(self.cf,self.clients,self.before,self.snapshots,self.plan,
                lambda:self.state,self.state,replan=replan,bulk_token="fake",parallel_ordinary=True)
        self.assertEqual(apply.call_count,2)
        self.assertEqual(len(self.cf.writes),1)
        self.assertTrue(all(item=="API verified" for item in results.values()))

    def test_late_stop_supersedes_pending_start_retry(self):
        opened=fixtures.SwitchTests.opened
        control=Mock(side_effect=[opened,self.state])
        with patch.object(s,"apply_once",return_value={"Cloudflare":"Unconfirmed"}) as apply:
            with self.assertRaisesRegex(dns.ControllerError,"superseded"):
                s.retry_switch(self.cf,self.clients,self.before,self.snapshots,self.plan,control,
                    opened,replan=Mock(),bulk_token="fake")
        apply.assert_called_once()

    def test_other_group_stop_preempts_retry_before_replan(self):
        replan = Mock()
        with (patch.object(s, "apply_once", return_value={"Cloudflare": "Unconfirmed"}) as apply,
              patch.object(s, "guard_mutation", side_effect=dns.ControllerError("Another STOP pending"))):
            with self.assertRaisesRegex(dns.ControllerError, "Another STOP pending"):
                s.retry_switch(self.cf, self.clients, self.before, self.snapshots, self.plan,
                    lambda: self.state, self.state, replan=replan, bulk_token="fake")
        apply.assert_called_once()
        replan.assert_not_called()
