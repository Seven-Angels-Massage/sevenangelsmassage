from unittest import TestCase
from copy import deepcopy
import bunny_regional_shadow as region
import bunny_ecs_shadow as ecs
import bunny_edge_shadow as edge

IP="2400:52e0:1500::1092:1"
IP2="2400:52e0:1500::1182:1"
IP3="2400:52e0:1500::1096:1"
ASNS=frozenset({9299,4775,17639,139831})


def sample(asn=9299):
    row={"probe":{"country":"PH","city":"Taguig","asn":asn},
         "result":{"status":"finished","resolvedAddress":IP,"statusCode":301,
                   "headers":{"location":edge.DESTINATION,"strict-transport-security":"max-age=31536000; includeSubDomains; preload"},
                   "tls":{"authorized":True,"protocol":"TLSv1.3"}}}
    return [{"protocol":protocol,"row":deepcopy(row)} for protocol in ("HTTP","HTTPS")]


def matrix():
    return {hint:{"observations":{ns:{"reply":{"records":[IP,IP2]}} for ns in ecs.AUTHORITIES}} for hint in ecs.NARROW_HINTS}


class RegionTests(TestCase):
    def test_two_exact_protocols_same_actual_ph_asn_required(self):
        self.assertEqual(region.qualified_asns(IP,sample()),{9299})
        self.assertEqual(region.qualified_asns(IP,sample()[:1]),set())
        s=sample();s[1]["row"]["probe"]["asn"]=4775
        self.assertEqual(region.qualified_asns(IP,s),set())
        s=sample();s[1]["row"]["probe"]["country"]="SG"
        self.assertEqual(region.qualified_asns(IP,s),set())
        s=sample();s[1]["row"]["result"]["tls"]["authorized"]=False
        self.assertEqual(region.qualified_asns(IP,s),set())

    def test_trim_redundant_only_and_hold_missing_isp(self):
        answers=matrix()
        r=region.shortlist("AAAA",answers,{IP,IP2},{IP:ASNS,IP2:ASNS})
        self.assertEqual(r,{"selected":[IP],"uncovered":[],"complete":True})
        r=region.shortlist("AAAA",answers,{IP,IP2},{IP:{9299},IP2:{9299}})
        self.assertFalse(r["complete"]);self.assertEqual(r["selected"],[])
        self.assertIn("2405:8d40:4400::/48",r["uncovered"])
        r=region.shortlist("AAAA",answers,set(),{IP:ASNS,IP2:ASNS})
        self.assertFalse(r["complete"])

    def test_rotating_two_authorities_and_coverage_preservation(self):
        answers=matrix()
        a,b,c=ecs.AUTHORITIES
        for row in answers.values():
            row["observations"]={a:{"reply":{"records":[IP]}},
                                 b:{"reply":{"records":[IP2]}},
                                 c:{"reply":{"records":[IP3]}}}
        r=region.shortlist("AAAA",answers,{IP,IP2,IP3},{IP:ASNS,IP2:ASNS})
        self.assertEqual(r,{"selected":[IP,IP2],"uncovered":[],"complete":True})
        r=region.shortlist("AAAA",answers,{IP,IP2,IP3},{IP:ASNS})
        self.assertFalse(r["complete"])
