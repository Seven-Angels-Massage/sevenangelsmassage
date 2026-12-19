import unittest
from bunny_edge_shadow import *


class TestEdgeShadow(unittest.TestCase):
    def test_strict_membership(self):
        feed = parse_feed(b'["84.17.38.227"]', 4)
        self.assertEqual(membership(["84.17.38.227","84.17.38.228"],feed,4),
                         {"listed":["84.17.38.227"],"unlisted":["84.17.38.228"],"unknown":[]})
        self.assertEqual(membership(["84.17.38.227"],None,4)["unknown"],["84.17.38.227"])
        self.assertEqual(parse_feed(b'["2400:52e0:1500:0:0:0:1030:1"]',6),
                         frozenset({"2400:52e0:1500::1030:1"}))

    def test_bad_feeds_rejected(self):
        for raw in (b'[]', b'{}', b'["84.17.38.227/32"]', b'["10.0.0.1"]',
                    b'["224.0.0.1"]',b'["2400:52e0:1500::1030:1"]',b'[1]',b'broken'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_feed(raw,4)

    def test_pinned_redirect(self):
        ip = "84.17.38.227"
        result = {"status":"finished","resolvedAddress":ip,"statusCode":301,
                  "tls":{"authorized":True,"protocol":"TLSv1.3", "subject":{"alt":"DNS:sevenangelsmassage.com"}, "createdAt":"2020-01-01T00:00:00Z", "expiresAt":"2099-01-01T00:00:00Z"},
                  "headers":{"location":DESTINATION,"strict-transport-security":"max-age=31536000; includeSubDomains; preload"}}
        self.assertEqual(pinned_result(result,ip,"HTTPS"),"pass")
        self.assertEqual(pinned_result(result,ip,"HTTP"),"fail")
        clear = {**result,"headers":{"location":"https://"+APEX+"/"}}
        self.assertEqual(pinned_result(clear,ip,"HTTP"),"pass")
        self.assertEqual(pinned_result({**clear,"statusCode":308},ip,"HTTP"),"fail")
        self.assertEqual(pinned_result(result,"84.17.38.228","HTTPS"),"unknown")
        self.assertEqual(pinned_result({**result,"tls":{"authorized":False}},ip,"HTTPS"),"fail")
        for sts in ("max-age=31536000; includeSubDomains","max-age=1; includeSubDomains; preload",
                    "max-age=31536000; max-age=1; includeSubDomains; preload"):
            self.assertEqual(pinned_result({**result,"headers":{**result["headers"],"strict-transport-security":sts}},ip,"HTTPS"),"fail")
        self.assertEqual(pinned_result({**result,"headers":{"location":"http://"+APEX+"/"}},ip,"HTTP"),"fail")
