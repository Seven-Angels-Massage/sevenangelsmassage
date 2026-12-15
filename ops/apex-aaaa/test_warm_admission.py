"""Scoped private transport and complete issue reader, using no network."""
import hashlib
import hmac
import json
from threading import Barrier
from unittest import TestCase
from unittest.mock import Mock, MagicMock
import requests
import apex_priority
import controller as dns
from warm_admission import control_vector, WriterRPC, PATH

NOW=1797123200
STAMP='2026-12-13T00:00:00Z'
KEY='a'*64

class WriterAdmissionTests(TestCase):
    def test_independent_complete_immutable_vector_parallel(self):
        barrier=Barrier(3)
        def read(token,*,issue_number,issue_id):
            self.assertEqual(token,'fixture')
            self.assertEqual(issue_id,apex_priority.ISSUES[issue_number])
            barrier.wait(2)
            return dns.MaintenanceState('closed' if issue_number==25 else 'open',
                closed_at=STAMP if issue_number==25 else None,updated_at=STAMP)
        vector=control_vector('fixture',read_issue=read)
        self.assertEqual(vector,{str(k):{'mode':'STOP' if k==25 else 'START','revision':STAMP} for k in (4,25,32)})

    def test_incomplete_malformed_or_conflicting_issue_fails_closed(self):
        for invalid in (dns.MaintenanceState('unknown'),dns.MaintenanceState('open'),
            dns.MaintenanceState('closed',updated_at=STAMP),dns.MaintenanceState('open',closed_at=STAMP,updated_at=STAMP),
            dns.MaintenanceState('open',updated_at='2026-02-30T00:00:00Z'),
            dns.MaintenanceState('closed',closed_at='2026-12-14T00:00:00Z',updated_at=STAMP)):
            def read(token,*,issue_number,issue_id):
                return invalid if issue_number==25 else dns.MaintenanceState('open',updated_at=STAMP)
            with self.assertRaises(dns.ControllerError):control_vector('fixture',read_issue=read)
        with self.assertRaises(dns.ControllerError):control_vector('',read_issue=Mock())

    def client(self,session,**kw):
        return WriterRPC('https://private.example',actor='actions',key=KEY,session_factory=lambda:session,
                         clock=lambda:NOW,nonce=lambda:'1'*32,**kw)

    def test_signature_body_and_no_redirect_transport(self):
        session=MagicMock();reply=session.post.return_value.__enter__.return_value
        reply.status_code=200;reply.headers={'content-type':'application/json'}
        reply.iter_content.return_value=[b'{"accepted":true,"result":{"epoch":1}}']
        self.assertEqual(self.client(session)({'op':'status'}),{'epoch':1})
        args=session.post.call_args
        self.assertEqual(args.args[0],'https://private.example'+PATH)
        kw=args.kwargs;headers=kw['headers'];body=kw['data']
        self.assertEqual(json.loads(body),{'op':'status'})
        digest=hashlib.sha256(body).hexdigest()
        signed=f'sam-apex-writer-v1\nPOST\n{PATH}\nactions\n{NOW*1000}\n'+('1'*32)+'\n'+digest
        self.assertEqual(headers['X-SAM-Signature'],hmac.new(bytes.fromhex(KEY),signed.encode(),hashlib.sha256).hexdigest())
        self.assertFalse(kw['allow_redirects']);self.assertTrue(kw['verify']);self.assertNotIn(KEY,str(headers))

    def test_private_broker_uses_separate_signed_path(self):
        from warm_admission import PrivateBrokerRPC
        session = MagicMock()
        reply = session.post.return_value.__enter__.return_value
        reply.status_code = 200
        reply.headers = {"content-type":"application/json"}
        reply.iter_content.return_value = [b'{"accepted":true,"result":{"status":"verified"}}']
        client = PrivateBrokerRPC("https://private.example", actor="actions", key=KEY,
                                  session_factory=lambda:session, clock=lambda:NOW, nonce=lambda:"1"*32)
        self.assertEqual(client({"op":"dispatch","source":"a"*64,"epoch":2,"stage":"desec"}),
                         {"status":"verified"})
        args = session.post.call_args
        self.assertEqual(args.args[0], "https://private.example/v1/apex-private-broker")
        digest = hashlib.sha256(args.kwargs["data"]).hexdigest()
        signed = "\n".join(["sam-apex-writer-v1","POST","/v1/apex-private-broker",
                             "actions",str(NOW*1000),"1"*32,digest])
        self.assertEqual(args.kwargs["headers"]["X-SAM-Signature"],
                         hmac.new(bytes.fromhex(KEY),signed.encode(),hashlib.sha256).hexdigest())
        self.assertFalse(session.trust_env)

    def test_uncertain_or_denied_no_retry_and_bad_enrollment_denied(self):
        for origin in ('http://private.example','https://evil@private.example','https://private.example/other','https://private.example?x=1'):
            with self.assertRaises(dns.ControllerError):WriterRPC(origin,actor='actions',key=KEY)
        with self.assertRaises(dns.ControllerError):WriterRPC('https://private.example',actor='operator',key=KEY)
        for status in (302,401,409,503):
            session=MagicMock();reply=session.post.return_value.__enter__.return_value;reply.status_code=status
            with self.assertRaises(dns.ControllerError):self.client(session)({'op':'status'})
            self.assertEqual(session.post.call_count,1)
        session=Mock();session.post.side_effect=requests.Timeout('fixture')
        with self.assertRaises(dns.ControllerError):self.client(session)({'op':'status'})
        session.post.assert_called_once()
