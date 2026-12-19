from datetime import datetime, timedelta, timezone
from unittest import TestCase
from unittest.mock import patch

import bunny_watch as w


class Quarantine(TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 14, tzinfo=timezone.utc)
        self.state = w.empty()
        self.bad, self.good = "2400:52e0:1500::1024:1", "2400:52e0:1500::1030:1"

    def survey(self, bad="fail", peer="pass", *, owned=None, region=True):
        addresses = {self.bad, self.good}
        rr = "AAAA" if ":" in self.bad else "A"
        def discover(http, kind, *args, **kwargs):
            return addresses if region and kind == rr else None
        with patch.object(w,"discover",discover), patch.object(w,"probe",
                lambda http,ip: bad if ip == self.bad else peer):
            result = w.observe(self.state,self.now,published=addresses if owned is None else owned,
                               sleep=lambda _:None)
        self.now += timedelta(minutes=10)
        return result[2]

    def test_one_failure_then_two_and_fresh_reentry(self):
        self.assertEqual(self.survey(), {})
        self.assertEqual(self.survey(), {"AAAA":[self.good]})
        self.assertNotIn("AAAA",self.state["confirmed"])
        w.validate(self.state)
        self.assertEqual(self.survey("unknown",owned={self.good}), {})
        self.assertEqual(set(self.survey("pass",owned={self.good})["AAAA"]), {self.good,self.bad})

    def test_ipv4(self):
        self.bad,self.good="84.17.38.227","84.17.38.230"
        self.survey()
        self.assertEqual(self.survey(), {"A":[self.good]})

    def test_unknown_breaks_streak_and_no_unverified_survivor(self):
        for bad,peer in [("fail","pass"),("unknown","pass"),("fail","pass"),
                         ("fail","unknown"),("fail","fail")]:
            self.assertEqual(self.survey(bad,peer),{})

    def test_no_regional_proof(self):
        self.survey()
        self.assertEqual(self.survey(region=False),{})

    def test_actual_reconcile_requires_signed_overlap_and_preserves_other_records(self):
        from unittest.mock import Mock
        from test_bunny_cloudflare import row, OTHER
        import bunny_cloudflare as cf
        self.survey()
        desired = self.survey()
        api = Mock()
        keep = [row(self.good,"AAAA","a",cf.COMMENTS["AAAA"]),
                row(OTHER,"A","b","ordinary")]
        initial = keep + [row(self.bad,"AAAA","c",cf.COMMENTS["AAAA"])]
        api.list_name.side_effect = [initial, initial, initial, keep]
        audit = Mock(side_effect=[False,True])
        def apply():
            return cf.reconcile(api, desired, "open", lambda:"open", verify_mirror=audit)
        self.assertEqual(apply(),[])
        api.request.assert_not_called()
        self.assertEqual(apply(),["removed "+self.bad])
        api.request.assert_called_once_with("POST",payload={"deletes":[{"id":"c"*32}],"posts":[]})

    def test_never_quarantine_last(self):
        with patch.object(w,"discover",lambda http,kind,*a,**kw: {self.bad} if kind=="AAAA" else None), \
             patch.object(w,"probe",return_value="fail"):
            for _ in range(2):
                self.assertEqual(w.observe(self.state,self.now,published={self.bad},sleep=lambda _:None)[2],{})
                self.now += timedelta(minutes=10)
