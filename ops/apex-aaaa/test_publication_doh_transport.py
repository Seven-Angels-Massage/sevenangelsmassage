import base64
import unittest
from unittest.mock import MagicMock, Mock, patch
import dns.flags
import dns.message
import dns.rdatatype as rrtype
import dns.rrset
import apex_publication as pub
import controller as c


class DohTransportTests(unittest.TestCase):
    def setUp(self):
        self.client = MagicMock()
        self.client.__enter__.return_value = self.client
        self.ad = True
        self.status = 200
        self.media_type = "application/dns-message"
        self.wrong_question = False
        self.authenticated = set(c.DOH_RESOLVERS)
        self.ds = dns.rrset.from_text(str(c.OWNER), 900, "IN", "DS",
                                     "12345 13 2 " + "11"*32)
        self.client.get.side_effect = self.reply

    def reply(self, resolver, *, params, headers):
        self.assertIn(resolver, c.DOH_RESOLVERS)
        self.assertEqual(headers, {"Accept": "application/dns-message"})
        wire = params["dns"]
        query = dns.message.from_wire(base64.urlsafe_b64decode(wire + "="*(-len(wire)%4)))
        self.assertEqual(query.question[0].name, c.OWNER)
        self.assertTrue(query.flags & dns.flags.AD)
        self.assertTrue(query.ednsflags & dns.flags.DO)
        answer = dns.message.make_response(query)
        if self.ad and resolver in self.authenticated:
            answer.flags |= dns.flags.AD
        answer.answer.append(self.ds)
        if self.wrong_question:
            answer.id = (answer.id + 1) % 65536
        return Mock(status_code=self.status, headers={"content-type": self.media_type},
                    content=answer.to_wire())

    def test_http2_binary_get_works_without_optional_dnspython_doh(self):
        with patch.object(pub.httpx, "Client", return_value=self.client) as factory, \
             patch.object(pub.dns.query, "https", side_effect=AssertionError("legacy transport called")):
            reply = pub.recursive(c.DOH_RESOLVERS[0], rrtype.DS)
            self.assertTrue(reply.flags & dns.flags.AD)
            kwargs = factory.call_args.kwargs
            self.assertTrue(kwargs["http2"] and kwargs["verify"])
            self.assertFalse(kwargs["follow_redirects"] or kwargs["trust_env"])

    def test_invalid_envelope_missing_ad_and_wrong_question_fail_closed(self):
        with patch.object(pub.httpx, "Client", return_value=self.client):
            for setting, value in (("ad",False),("status",302),("media_type","text/html"),("wrong_question",True)):
                initial = getattr(self, setting)
                setattr(self, setting, value)
                with self.subTest(setting=setting), self.assertRaises(c.ControllerError):
                    pub.recursive(c.DOH_RESOLVERS[0], rrtype.DS)
                setattr(self,setting,initial)

    def test_exact_matching_authenticated_quorum_and_diagnostics(self):
        self.authenticated = {c.DOH_RESOLVERS[0]}
        with patch.object(pub.httpx, "Client", return_value=self.client):
            diagnostics = {}
            with self.assertRaises(c.ControllerError):
                pub.trusted_ds(diagnostics)
            self.assertTrue(diagnostics["Google"]["authenticated"])
            self.assertFalse(diagnostics["Quad9"]["authenticated"])
            self.authenticated.add(c.DOH_RESOLVERS[1])
            self.assertEqual(pub.trusted_ds(diagnostics),frozenset(self.ds))
            self.assertTrue(diagnostics["Quad9"]["authenticated"])

    def test_unapproved_resolver_never_opens_client(self):
        with patch.object(pub.httpx, "Client") as client:
            with self.assertRaises(c.ControllerError):
                pub.recursive("https://example.invalid/dns-query", rrtype.DS)
            client.assert_not_called()

if __name__ == "__main__":
    unittest.main()
