"""No-live-transport qualification of the durable reporting driver."""
from datetime import datetime, timezone, date
from unittest import TestCase
from unittest.mock import Mock,patch
import chat_notify as chat
import controller as dns
from warm_notifications import ChatOnce, HeartbeatOnce, Reporter, prepare_month, notice_message
from warm_runtime import Outcome
from warm_scheduler import Scheduler

URL="https://chat.googleapis.com/v1/spaces/fixture/messages?key=fixture&token=fixture"
NOW=datetime(2026,12,1,tzinfo=timezone.utc)
PROOF={"epoch":3,"control":{"x":"test"},"generation":5,"saved_at":1796083200000}
STATE={"owner":"northflank","epoch":3,"observed":PROOF["control"],"applied":PROOF["control"],"active":None}


class TransportTests(TestCase):
    def test_chat_one_shot_ack_and_ambiguous_outcomes(self):
        h=Mock(return_value=None)
        for response,ok in [((200,{},b'{"name":"spaces/fixture/messages/a"}'),True),
                            ((200,{},b'{"name":"spaces/wrong/messages/a"}'),False),
                            ((200,{},b'{}'),False),((429,{},b'{}'),False),((503,{},b'{}'),False)]:
            h.reset_mock();h.request.return_value=response
            self.assertEqual(ChatOnce(URL,h)("fixture"),ok)
            h.request.assert_called_once()
        h.reset_mock();h.request.side_effect=chat.NotificationError("timeout")
        self.assertFalse(ChatOnce(URL,h)("fixture"));h.request.assert_called_once()

    def test_heartbeat_allowlist_one_get_no_redirect(self):
        for url in ("http://sm.hetrixtools.net/hash","https://sm.hetrixtools.net.evil.test/hash",
                    "https://user@sm.hetrixtools.net/hash","https://sm.hetrixtools.net/hash?secret=x",
                    "https://sm.hetrixtools.net/hb/?s=fixture&s=other",
                    "https://sm.hetrixtools.net/hb/?s=",
                    "https://sm.hetrixtools.net/hb/?s=fixture#fragment"):
            with self.assertRaises(chat.NotificationError):HeartbeatOnce(url)
        h=Mock();h.request.return_value=(302,{},b'')
        self.assertFalse(HeartbeatOnce("https://sm.hetrixtools.net/fixture",h)())
        h.request.assert_called_once_with("GET","https://sm.hetrixtools.net/fixture")

    def test_documented_heartbeat_url(self):
        url="https://sm.hetrixtools.net/hb/?s=fixture"
        h=Mock();h.request.return_value=(200,{},b"")
        self.assertTrue(HeartbeatOnce(url,h)())
        h.request.assert_called_once_with("GET",url)


class ReportingTests(TestCase):
    def setUp(self):
        self.calls=[];self.sender=Mock(return_value=True);self.beat=Mock(return_value=True)
        self.control=Mock(return_value=PROOF["control"])
        self.item={"status":"pending","kind":"monthly","payload":{"message":"fixture"}}
        self.owner=Mock(return_value=True)
        self.state=dict(STATE)
        self.cycle={"heartbeat":True,"minute":5,"claim":"fixture","actor":"northflank"}
        def rpc(c):
            self.calls.append(c)
            if c["op"]=="observe":return {}
            if c["op"]=="status":return self.state
            if c["op"]=="notification-get":return self.item
            if c["op"]=="notification-begin":
                self.item["status"]="in-flight"
                return {"claim":"fixture","actor":"northflank"}
            if c["op"]=="notification-ack":return {"acknowledged":True}
            if c["op"]=="cycle-record":return self.cycle
            if c["op"]=="cycle-ack":return {"acknowledged":True}
            if c["op"]=="notification-month":return {"days":[]}
            if c["op"]=="notification-monthly":return {"queued":True}
            raise AssertionError(c)
        self.reporter=Reporter(rpc,send_chat=self.sender,heartbeat=self.beat,
            read_controls=self.control,monthly_authorized=self.owner,clock=lambda:NOW)

    def test_reporting_uses_verified_journal_without_provider_clients(self):
        from warm_provider_adapters import digest
        cf={"A":("75.2.60.5",),"AAAA":()}
        ds={"A":{"ttl":900,"records":["75.2.60.5"]},"AAAA":None}
        work=Mock(control=self.control(),epoch=2,targets={"cloudflare":cf,"desec":cf})
        rows={"75.2.60.5":{"type":"A"}}
        plan={"journal":{"targets":{"desec":ds,"cloudflare":rows}},
              "targets":{"desec":digest(ds),"cloudflare":digest(rows)}}
        stages={"desec":"verified","cloudflare":"verified"}
        self.state["last"]={"epoch":2,"outcome":"verified","stages":stages,"plan":plan}
        self.assertFalse(hasattr(self.reporter,"providers"))
        for _ in range(3):
            self.assertEqual(self.reporter.target_status(work),"current")
        stages["cloudflare"]="uncertain"
        self.assertEqual(self.reporter.target_status(work),"unknown")
        stages["cloudflare"]="verified"
        rows["8.8.8.8"]={"type":"A"}
        self.assertEqual(self.reporter.target_status(work),"unknown")
        plan["targets"]["cloudflare"]=digest(rows)
        self.assertEqual(self.reporter.target_status(work),"changed")
        del rows["8.8.8.8"]
        plan["targets"]["cloudflare"]=digest(rows)
        ds["A"]["records"].append("8.8.8.8")
        self.assertEqual(self.reporter.target_status(work),"unknown")
        plan["targets"]["desec"]=digest(ds)
        self.assertEqual(self.reporter.target_status(work),"changed")
        self.state["last"]["stages"]["desec"]="uncertain"
        self.assertEqual(self.reporter.target_status(work),"unknown")

    def test_claim_precedes_send_and_restart_holds_uncertain(self):
        def timed_out(message):
            self.assertEqual(self.item["status"],"in-flight")
            return False
        self.sender.side_effect=timed_out
        self.assertEqual(self.reporter.notice(1),"held-uncertain")
        self.assertEqual(self.reporter.notice(1),"in-flight")
        self.sender.assert_called_once_with("fixture")
        self.assertFalse(any(c["op"]=="notification-ack" for c in self.calls))

    def test_confirmed_delivery_and_monthly_owner_guard(self):
        self.owner.return_value=False
        self.assertEqual(self.reporter.notice(1),"held-monthly-owner")
        self.sender.assert_not_called()
        self.owner.return_value=True
        self.assertEqual(self.reporter.notice(1),"acknowledged")
        self.assertEqual(self.calls[-1]["op"],"notification-ack")

    def test_no_heartbeat_on_superseded_or_unverified(self):
        self.control.return_value={"new":"stop"}
        out=Outcome("routine-checkpoint-verified",elapsed=2,cycle=PROOF)
        self.assertEqual(self.reporter.scheduled(out),"held-uncertain")
        self.beat.assert_not_called()
        self.control.return_value=PROOF["control"]
        self.cycle={"heartbeat":False}
        self.assertEqual(self.reporter.scheduled(Outcome("held",elapsed=1)),"no-heartbeat")
        self.assertEqual(self.calls[-1]["status"],"held")
        self.assertEqual(self.reporter.scheduled(Outcome("standby")),"skipped")
        self.beat.assert_not_called()

    def test_scheduler_only_for_poll(self):
        runtime=Mock();runtime.tick.return_value=Outcome("routine-checkpoint-verified",elapsed=2,cycle=PROOF)
        s=Scheduler(runtime,reporter=self.reporter)
        s.poll();self.beat.assert_called_once()
        s.wake(b"secret",{},b"",None)
        self.beat.assert_called_once()

    def test_monthly_fence_old_receipt_and_coverage(self):
        gh=Mock();gh.report_artifact.return_value=False
        self.owner.return_value=False
        self.assertEqual(prepare_month(self.reporter,gh,warm_from=date(2026,11,1)),"not-due-or-fenced")
        self.owner.return_value=True;gh.report_artifact.return_value=True
        self.assertEqual(prepare_month(self.reporter,gh,warm_from=date(2026,11,1)),"legacy-already-acknowledged")
        gh.report_artifact.return_value=False
        with patch("monthly_report.read_month",return_value=[]):
            self.assertTrue(prepare_month(self.reporter,gh,warm_from=date(2026,11,1)))
        self.assertIn("Managed apex coverage: 0/30 days",self.calls[-1]["message"])
        self.assertIn("missing samples are not successes",self.calls[-1]["message"])

    def test_legacy_import_requires_independent_fence_and_never_sends(self):
        gh=Mock()
        gh.restore.return_value=({"pending":[{"id":"12345678-1234-1234-1234-123456789abc",
            "observed_at":"2026-11-30T12:00:00Z","message":"historical"}]},NOW)
        with self.assertRaises(dns.ControllerError):
            self.reporter.import_legacy_chat(gh,incumbent_fenced=lambda:False)
        gh.restore.assert_not_called()
        original=self.reporter.rpc
        def rpc(c):
            if c["op"]=="notification-import":
                self.calls.append(c);return {"imported":True}
            return original(c)
        self.reporter.rpc=rpc
        with patch("chat_notify.validate_saved"):
            self.assertEqual(self.reporter.import_legacy_chat(gh,incumbent_fenced=lambda:True),1)
        self.assertEqual(self.calls[-1]["event_id"],"12345678-1234-1234-1234-123456789abc")
        self.sender.assert_not_called()

    def test_recorded_health_alert_does_not_claim_present_state(self):
        message=notice_message({"kind":"bunny","payload":{"at":1796083200000,"event":{
            "kind":"https_failure","rrtype":"AAAA","records":["2001:db8::1"],"added":[],"removed":[]}}})
        self.assertIn("Historical evidence",message)
        self.assertIn("Pinned HTTPS eligibility failure",message)

    def test_routine_notice_separates_recorded_api_changes_from_publication(self):
        delta={k:{p:{"added":[],"removed":[]} for p in ("cloudflare","desec")} for k in ("A","AAAA")}
        delta["A"]["desec"]["added"]=["104.21.65.87"]
        payload={"at":1796083200000,"epoch":23,"delta":delta}
        message=notice_message({"kind":"routine","payload":payload})
        self.assertIn("PHT",message)
        self.assertIn("deSEC API — Verified for this change",message)
        self.assertIn("A added: 104.21.65.87",message)
        self.assertIn("Cloudflare — No managed address changes",message)
        self.assertNotIn("Cloudflare API",message)
        self.assertIn("Authoritative publication unconfirmed by this receipt.",message)
