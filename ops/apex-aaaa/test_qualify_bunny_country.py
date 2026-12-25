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

    def test_source_failure_reports_only_local_labels_and_never_spends(self):
        with patch.object(q.gate.ecs,"survey",side_effect=ValueError("upstream body")), \
             patch.object(q.gate.edge,"fetch_feed",return_value={"x"}), \
             patch.object(q.gate,"limits",return_value=250), \
             patch.object(q.gate,"available",return_value={1,2}), \
             patch.object(q.watch,"discover") as dns:
            r=q.compare()
            self.assertEqual(r["discovery"],{"ecs":"ValueError","quota":250,"ph":2,"A":1,"AAAA":1})
            self.assertEqual(r["reserved"],0)
            self.assertNotIn("upstream",str(r))
            dns.assert_not_called()

    def test_inventory_only_has_a_larger_read_bound(self):
        with patch.object(q.gate,"build_opener") as factory:
            response=factory.return_value.open.return_value.__enter__.return_value
            response.status=200
            response.read.return_value=b"[]" + b" "*(2**21)
            response.geturl.return_value=q.gate.API+"probes"
            self.assertEqual(q.gate.request("probes"),[])
            response.geturl.return_value=q.gate.API+"limits"
            with self.assertRaises(ValueError):
                q.gate.request("limits")

    def test_independent_network_diagnostic_does_not_infer_diversity(self):
        import qualify_ph_networks as diag
        f = fixture.GateTests()
        f.setUp()
        def measure(ip, protocol, asn, deadline):
            if asn=="PH":
                asn=9299
            if ":" in ip and narrow and asn!=9299:
                return []
            return f.measure(ip,protocol,asn,deadline)
        with patch.object(q.gate,"collect",return_value=(f.matrix,f.feeds,f.asns,250)), \
             patch.object(q.gate,"limits",return_value=250) as left, \
             patch.object(q.gate,"measure",side_effect=measure) as calls:
            narrow=True
            result = diag.diagnose()
            self.assertEqual(result["AAAA"]["paired_networks"],1)
            self.assertEqual(result["coverage"],"held")
            self.assertLessEqual(calls.call_count,result["reserved"])
            narrow=False
            self.assertEqual(diag.diagnose()["coverage"],"diagnostic-only")
            calls.reset_mock()
            left.return_value=97
            self.assertEqual(diag.diagnose()["reserved"],0)
            calls.assert_not_called()
