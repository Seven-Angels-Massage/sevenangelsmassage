from unittest.mock import patch
import test_bunny_ecs_gate as fixture
import unittest
import qualify_bunny_country as q

class CountryCheck(unittest.TestCase):
    def test_complete_and_held(self):
        f=fixture.GateTests()
        f.setUp()
        def measure(ip,proto,asn,deadline):
            if asn=="PH":
                asn=(9299,17639)[f.ips["AAAA" if ":" in ip else "A"].index(ip)%2]
            return f.measure(ip,proto,asn,deadline)
        def resolve(http,k,region,ns,**kw):
            if ns==q.watch.BUNNY_AUTHORITIES[0] and k=="AAAA":
                return problem
            return set(f.ips[k][:2])
        problem=None
        with patch.object(q.gate,"collect",return_value=(f.matrix,f.feeds,f.asns-{139831},250)), \
             patch.object(q.gate,"limits",return_value=182) as quota, \
             patch.object(q.watch,"discover",side_effect=resolve), \
             patch.object(q.gate,"measure",side_effect=measure):
            r=q.compare()
            self.assertEqual((r["result"],r["reserved"],r["unrepresented_hints"]),("comparison-only",155,2))
            self.assertEqual((r["A"]["passed"],r["AAAA"]["passed"]),(13,12))
            self.assertNotIn("selected",r)
            f.fault="tls"
            self.assertEqual(q.compare()["result"],"hold")
            quota.return_value=181
            self.assertEqual(q.compare()["reason"],"quota")
            problem=set()
            r=q.compare()
            self.assertEqual((r["reason"],r["reserved"]),("manila-quorum",4))
