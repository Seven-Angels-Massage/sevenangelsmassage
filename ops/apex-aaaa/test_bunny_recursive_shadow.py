import unittest
from unittest.mock import Mock
import httpx
import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import bunny_ecs_shadow as ecs
import bunny_recursive_shadow as r


class TestBunnyRecursiveShadow(unittest.TestCase):
    def response(self, rrtype="A"):
        q = r.request(rrtype)
        reply = dns.message.make_response(q)
        reply.flags |= dns.flags.RA
        reply.answer.append(dns.rrset.from_text(ecs.SOURCE, 30, "IN", rrtype,
            "89.187.162.242" if rrtype == "A" else "2400:52e0:1500::1092:1"))
        return q, reply

    def test_bunny_only_resolvers_and_ordinary_recursive_query(self):
        self.assertEqual(tuple(r.RESOLVERS), ("Google", "Quad9", "Cloudflare"))
        for rr in ecs.FAMILIES:
            q, reply = self.response(rr)
            self.assertTrue(q.flags & dns.flags.RD)
            self.assertEqual(q.options, ())
            self.assertFalse(reply.flags & dns.flags.AA)
            self.assertTrue(r.validate_reply(q, reply, rr)["records"])
        with self.assertRaises(ValueError):
            r.observe("OpenDNS", "A")
        with self.assertRaises(ValueError):
            r.request("TXT")

    def test_invalid_reply_never_used(self):
        for alter in (lambda p: setattr(p, "id", 1),
                      lambda p: setattr(p, "flags", p.flags | dns.flags.TC),
                      lambda p: setattr(p, "flags", p.flags & ~dns.flags.RA),
                      lambda p: p.set_rcode(dns.rcode.SERVFAIL),
                      lambda p: p.answer.clear(),
                      lambda p: p.answer.append(p.answer[0])):
            q, reply = self.response()
            alter(reply)
            self.assertIsNone(r.validate_reply(q, reply, "A"))
        for owner, kind, value in (("example.com.", "A", "89.187.162.242"),
                                   (ecs.SOURCE, "CNAME", "example.com."),
                                   (ecs.SOURCE, "A", "127.0.0.1")):
            q, reply = self.response()
            reply.answer[:] = [dns.rrset.from_text(owner, 30, "IN", kind, value)]
            self.assertIsNone(r.validate_reply(q, reply, "A"))

    def test_exact_doh_transport_and_failures(self):
        q, reply = self.response()
        for name, endpoint in r.RESOLVERS.items():
            requests = []
            def handler(req):
                requests.append(req)
                return httpx.Response(200, headers={"Content-Type":r.CONTENT_TYPE},
                                      content=reply.to_wire(), request=req,
                                      extensions={"http_version":b"HTTP/2"})
            with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
                row = r.observe(name,"A",client=client)
            self.assertEqual(row["reply"]["records"], ["89.187.162.242"])
            self.assertEqual(row["http"], "HTTP/2")
            req = requests[0]
            self.assertEqual(str(req.url), endpoint)
            self.assertEqual(req.method, "POST")
            self.assertEqual(dns.message.from_wire(req.content).question, q.question)
            self.assertEqual(len(requests),1)
        for code,headers,body in ((302,{"Location":"https://example.com/"},b""),
                                  (505,{},b""),
                                  (200,{"Content-Type":"text/html"},reply.to_wire()),
                                  (200,{"Content-Type":r.CONTENT_TYPE},b"x"*(r.MAX_BYTES+1))):
            with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(
                code, headers=headers, content=body, request=req)), follow_redirects=False) as client:
                self.assertIsNone(r.observe("Quad9","A",client=client)["reply"])
        def fail(req):
            raise httpx.ConnectTimeout("timeout")
        with httpx.Client(transport=httpx.MockTransport(fail)) as client:
            self.assertIsNone(r.observe("Google","A",client=client)["reply"])

    def test_observer_independence_and_unknown_comparison(self):
        def observe(name, rr):
            return {"reply": None if name == "Quad9" else {"records":["1.1.1.1"]}, "ms": 1}
        mock = Mock(side_effect=observe)
        vals = r.survey(observation=mock)
        self.assertEqual(mock.call_count, 6)
        self.assertEqual(tuple(vals["A"]), tuple(r.RESOLVERS))
        self.assertIsNone(vals["A"]["Quad9"]["reply"])
        self.assertIsNone(r.compare(None, {"1.1.1.1"}, {"1.1.1.1"}))
        diff = r.compare({"records": ["1.1.1.1", "8.8.8.8"]}, {"1.1.1.1", "9.9.9.9"}, None)
        self.assertEqual(diff["ecs"], {"shared":["1.1.1.1"],"recursive_only":["8.8.8.8"],"other_only":["9.9.9.9"]})
        self.assertIsNone(diff["Manila"])
        self.assertNotIn("eligible", diff)


if __name__ == "__main__":
    unittest.main()
