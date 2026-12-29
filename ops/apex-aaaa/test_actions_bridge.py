import json
from unittest import TestCase
from unittest.mock import MagicMock,Mock
import requests
import actions_bridge as a
import controller as dns
from test_switch_receipt import receipt, EVENT

class Wake(TestCase):
    def setUp(self):
        self.key='a'*64
        self.rev='b'*40
        self.seen=set()
        self.session=MagicMock()
        self.session.post.side_effect=self.post
        self.allow=True
        self.result={"status":"api-verified","receipt":receipt()}
        self.execute=Mock(side_effect=lambda *args:self.result)
        self.tamper=False

    def consume(self,run,nonce,stamp):
        if run in self.seen:return False
        self.seen.add(run)
        return True

    def post(self,url,*,data,headers,timeout,allow_redirects,verify,stream):
        self.assertEqual(url,"https://broker.invalid"+a.PATH)
        self.assertEqual(headers["Accept-Encoding"],"identity")
        self.assertFalse(allow_redirects)
        self.assertTrue(verify)
        raw,sig=a.receive(data,headers["X-SAM-Signature"],key=self.key,revision=self.rev,
                  consume=self.consume,authorize=lambda k:(self.allow,EVENT if k=="switch" else None),
                  execute=self.execute)
        r=MagicMock()
        r.__enter__.return_value=r
        r.status_code=200
        r.headers={"X-SAM-Signature":sig}
        if getattr(self,"compressed",False):r.headers["Content-Encoding"]="gzip"
        r.raw.read.return_value=raw+(b' ' if self.tamper else b'')
        return r

    def wake(self,kind="switch",event=EVENT,**kw):
        return a.submit(kind,event,origin="https://broker.invalid",key=kw.get("key",self.key),
                        revision=kw.get("revision",self.rev),run="10",session=self.session)

    def test_receipt_and_replay(self):
        self.assertEqual(self.wake(),receipt())
        with self.assertRaises(dns.ControllerError):self.wake()
        self.execute.assert_called_once_with("switch",EVENT)

    def test_transformed_response_held_without_resend(self):
        self.compressed=True
        with self.assertRaisesRegex(dns.ControllerError, "Unexpected receipt encoding"):
            self.wake()
        self.execute.assert_called_once()
        self.session.post.assert_called_once()

    def test_wrong_key_revision_or_role(self):
        for kwargs in (dict(key='c'*64),dict(revision='d'*40)):
            with self.assertRaises(dns.ControllerError):self.wake(**kwargs)
        self.allow=False
        with self.assertRaises(dns.ControllerError):self.wake()
        self.execute.assert_not_called()

    def test_wrong_event(self):
        with self.assertRaises(dns.ControllerError):self.wake(event=(4,*EVENT[1:]))
        self.execute.assert_not_called()

    def test_tampered_reply(self):
        self.tamper=True
        with self.assertRaises(dns.ControllerError):self.wake()

    def test_uncertain_send_never_repeated(self):
        self.session.post.side_effect=requests.Timeout()
        with self.assertRaises(requests.Timeout):self.wake()
        self.session.post.assert_called_once()

    def test_routine_and_bunny(self):
        self.result={"status":"routine-verified","receipt":None}
        for kind in ("routine","bunny"):
            self.seen.clear()
            self.assertIsNone(self.wake(kind,None))
            self.execute.assert_called_with(kind,None)

    def test_no_target_body_or_expired_request(self):
        for extra in ({"target":"arbitrary"},{"stamp":0}):
            data=a.encode(dict({"kind":"routine","event":None,"nonce":"a"*32,"stamp":int(a.time.time()),
                                "run":"1","revision":self.rev},**extra))
            with self.assertRaises(dns.ControllerError):
                a.receive(data,a.mac(self.key,b"wake",data),key=self.key,revision=self.rev,
                        consume=self.consume,authorize=lambda k:(True,None),execute=self.execute)
        self.execute.assert_not_called()

    def test_runtime_rejects_direct_writer_and_missing_proof(self):
        from warm_broker import BrokerReserved
        c=Mock()
        c.runtime.actor="actions"
        with self.assertRaises(dns.ControllerError):
            a.runtime_executor(c,bunny_only=lambda:True)
        c.runtime.reserved=Mock(spec=BrokerReserved)
        execute=a.runtime_executor(c,bunny_only=lambda:False)
        with self.assertRaises(dns.ControllerError):execute("bunny",None)
        c.runtime.tick.assert_not_called()
        c.runtime.tick.return_value.status="held"
        with self.assertRaises(dns.ControllerError):execute("switch",EVENT)
        c.runtime.tick.return_value.status="api-verified"
        c.runtime.tick.return_value.report.receipt=receipt()
        self.assertEqual(execute("switch",EVENT),self.result)
