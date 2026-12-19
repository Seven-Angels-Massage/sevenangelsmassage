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
                   "tls":{"authorized":True,"protocol":"TLSv1.3", "subject":{"alt":"DNS:sevenangelsmassage.com"}, "createdAt":"2020-01-01T00:00:00Z", "expiresAt":"2099-01-01T00:00:00Z"}}}
    clear = deepcopy(row)
    clear["result"]["headers"] = {"location":"https://"+edge.APEX+"/"}
    return [{"protocol":"HTTP","row":clear},{"protocol":"HTTPS","row":row}]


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

    def test_retain_all_qualified_and_hold_missing_isp(self):
        answers=matrix()
        r=region.shortlist("AAAA",answers,{IP,IP2},{IP:ASNS,IP2:ASNS})
        self.assertEqual(r,{"selected":[IP,IP2],"uncovered":[],"complete":True})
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

    def test_planner_preserves_rotating_coverage_without_fixed_isp_cap(self):
        answers=matrix()
        # Distinct address pairs per every hint. Converge has three hints,
        # hence six measurements pairs; a two-pair per-ISP cap would fail.
        feed=set()
        for i,hint in enumerate(ecs.NARROW_HINTS):
            left=f"2400:52e0:1500::{2*i+20:x}:1"
            right=f"2400:52e0:1500::{2*i+21:x}:1"
            feed.update((left,right))
            a,b,c=ecs.AUTHORITIES
            answers[hint]["observations"]={a:{"reply":{"records":[left]}},
                b:{"reply":{"records":[right]}},c:{"reply":None}}
        plan=region.plan_measurements("AAAA",answers,feed,ASNS,remaining_tests=250)
        self.assertTrue(plan["possible"])
        self.assertTrue(plan["complete_plan"])
        self.assertEqual(plan["planned_tests"],36)
        self.assertEqual(sum(asn==17639 for _,asn in plan["pairs"]),6)
        # Planned pairs are not actual proof and cannot authorize publication.
        self.assertFalse(region.shortlist("AAAA",answers,feed,{})["complete"])

    def test_planner_respects_budget_and_missing_asn(self):
        answers=matrix()
        plan=region.plan_measurements("AAAA",answers,{IP,IP2},{9299,4775,17639},remaining_tests=250)
        self.assertFalse(plan["possible"])
        self.assertFalse(plan["complete_plan"])
        self.assertIn("2405:8d40:4400::/48",plan["no_probe"])
        self.assertIn("131.226.64.0/24",plan["uncovered"])
        plan=region.plan_measurements("AAAA",answers,{IP,IP2},ASNS,remaining_tests=35)
        self.assertTrue(plan["possible"])
        self.assertFalse(plan["complete_plan"])
        self.assertLessEqual(plan["planned_tests"],3)
        self.assertEqual(plan["no_probe"],[])
        self.assertEqual(region.plan_measurements("AAAA",answers,{IP,IP2},ASNS,
                         remaining_tests=32)["pairs"],[])
        for bad in (True,-1,251):
            with self.assertRaises(ValueError):
                region.plan_measurements("AAAA",answers,{IP},ASNS,remaining_tests=bad)

    def test_planner_uses_only_fresh_eligible_feed_and_existing_proof(self):
        answers=matrix()
        proof={IP:{9299}}
        plan=region.plan_measurements("AAAA",answers,{IP},ASNS,remaining_tests=250,
                                      verified_asns=proof,attempted=[(IP,17639)])
        self.assertNotIn((IP,9299),plan["pairs"])
        self.assertNotIn((IP,17639),plan["pairs"])
        self.assertNotIn(IP2,[ip for ip,_ in plan["pairs"]])
        self.assertFalse(plan["possible"])
        self.assertFalse(plan["complete_plan"])
        self.assertIn("136.158.0.0/24",plan["uncovered"])
