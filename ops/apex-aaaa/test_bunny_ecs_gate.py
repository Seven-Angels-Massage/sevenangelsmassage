"""Deterministic qualification of the non-writing nine-hint path."""
from threading import Lock
from time import sleep
from unittest import TestCase
from unittest.mock import patch

import bunny_ecs_gate as gate
import bunny_ecs_shadow as ecs
import bunny_edge_shadow as edge
from test_bunny_regional_shadow import sample, ASNS
import warm_probe


class GateTests(TestCase):
    def setUp(self):
        self.ips = {"A": [f"84.17.46.{n}" for n in range(1,14)],
                    "AAAA": [f"2400:52e0:1500::{n}:1" for n in range(1,13)]}
        self.matrix = {k:{hint:{"observations":{ns:{"reply":{"records":list(values)}}
                        for ns in ecs.AUTHORITIES}} for hint in ecs.NARROW_HINTS}
                       for k,values in self.ips.items()}
        self.feeds = {k:frozenset(values) for k,values in self.ips.items()}
        self.asns, self.remaining = ASNS, 250
        self.charges, self.issued = [], []
        self.lock, self.active, self.peak = Lock(), 0, 0
        self.fault = None

    def measure(self, ip, protocol, asn, deadline):
        with self.lock:
            self.active += 1
            self.peak = max(self.peak,self.active)
            self.issued.append((ip,protocol,asn,sum(self.charges)))
        sleep(.002)
        with self.lock:
            self.active -= 1
        row = sample(asn)[int(protocol=="HTTPS")]["row"]
        row["result"]["resolvedAddress"] = ip
        if asn:
            if self.fault == "wrong-asn":
                row["probe"]["asn"] = 1
            if self.fault == "wrong-country":
                row["probe"]["country"] = "SG"
            return [row]
        if self.fault == "skip" and protocol=="HTTP":
            row["result"]["headers"]["location"] = edge.DESTINATION
        if self.fault == "tls" and protocol=="HTTPS":
            row["result"]["tls"]["authorized"] = False
        if self.fault == "outage":
            return []
        return [dict(row, probe={"continent":c}) for c in ("AS","EU")]

    def execute(self, reserve=None):
        with patch.object(gate,"collect",return_value=(self.matrix,self.feeds,self.asns,self.remaining)), \
             patch.object(gate,"measure",side_effect=self.measure):
            return warm_probe.dispatch("bunny-ecs",{},reserve or (lambda n:self.charges.append(n) is None))

    def test_complete_36_observations_retain_25_endpoints_and_charge_before_work(self):
        r = self.execute()
        self.assertEqual(r["status"],"qualified-sample",r)
        self.assertEqual(sum(len(h["observations"]) for group in self.matrix.values() for h in group.values()),36)
        for k in self.ips:
            self.assertCountEqual(r["selected"][k],self.ips[k])
        self.assertGreater(self.peak,1)
        self.assertLessEqual(self.peak,gate.WORKERS)
        self.assertEqual(sum(self.charges),r["measurements"])
        self.assertLessEqual(r["measurements"] + gate.RESERVE,250)
        self.assertEqual({amount for *_,amount in self.issued},{r["measurements"]})
        self.assertEqual(len([1 for _,_,asn,_ in self.issued if not asn]),50)

    def test_two_independent_sources_required_for_every_hint(self):
        self.assertEqual(ecs.AUTHORITIES, ("kiki.bunny.net.","coco.bunny.net."))
        for ns in ecs.AUTHORITIES:
            row = self.matrix["AAAA"][ecs.NARROW_HINTS[-1]]["observations"][ns]
            prior = row["reply"]
            row["reply"] = None
            self.assertEqual(self.execute()["reason"],"coverage")
            row["reply"] = prior
        self.assertFalse(self.issued or self.charges)

    def test_no_ph_dito_never_silently_substitutes_other_asns(self):
        self.asns = ASNS-{139831}
        r = self.execute()
        self.assertEqual(r["reason"],"coverage")
        for k in self.ips:
            self.assertCountEqual(r["uncovered"][k],["131.226.64.0/24","2405:8d40:4400::/48"])
        self.assertFalse(self.issued or self.charges)

    def test_incomplete_discovery_and_budget_fail_before_dispatch(self):
        self.assertEqual(self.execute(lambda n:False)["reason"],"reservation")
        self.remaining = 150
        self.assertEqual(self.execute()["reason"],"quota")
        self.remaining = 250
        self.feeds["AAAA"] = set()
        self.assertEqual(self.execute()["reason"],"coverage")
        del self.matrix["A"][ecs.NARROW_HINTS[0]]
        self.assertEqual(self.execute()["selected"],{})
        self.assertFalse(self.issued or self.charges)

    def test_invalid_proofs_never_produce_a_partial_set(self):
        for self.fault in ("wrong-asn","wrong-country","skip","tls","outage"):
            with self.subTest(fault=self.fault):
                self.assertEqual(self.execute()["selected"],{})

    def test_discovery_uses_narrow_hints_and_both_feeds_and_ph_inventory(self):
        def request(path):
            if path == "limits":
                return {"rateLimit":{"measurements":{"create":{"type":"ip","remaining":230,"limit":250}}}}
            self.assertEqual(path,"probes")
            return [{"location":{"asn":asn,"country":"PH"}} for asn in ASNS]+[{"location":{"asn":1,"country":"SG"}}]
        with patch.object(gate,"request",side_effect=request), patch.object(ecs,"survey",return_value=self.matrix) as survey, \
             patch.object(edge,"fetch_feed",side_effect=lambda v:self.feeds["A" if v==4 else "AAAA"]):
            self.assertEqual(gate.collect(),(self.matrix,self.feeds,ASNS,230))
            survey.assert_called_once_with({},profile="narrow")

    def test_expired_and_malformed_results_never_qualify(self):
        with patch.object(gate,"monotonic",side_effect=[0]+[31]*500):
            self.assertEqual(self.execute()["status"],"hold")
        with patch.object(gate,"collect",side_effect=TimeoutError):
            self.assertEqual(gate.qualify(lambda n:True)["reason"],"discovery")
        with self.assertRaises(warm_probe.dns.ControllerError):
            warm_probe.dispatch("bunny-ecs",{"target":"override"},lambda n:True)

    def test_rejected_or_misdirected_measurement_no_retry(self):
        ip = self.ips["A"][0]
        with patch.object(gate,"sleep"),patch.object(gate,"request",side_effect=[
            {"id":"test1"},{"id":"test1","type":"http","target":"wrong","status":"finished","results":[1]}]) as send:
            self.assertEqual(gate.measure(ip,"HTTPS",9299,gate.monotonic()+10),[])
            spec = send.call_args_list[0].args[1]
            self.assertEqual(spec["locations"],[{"country":"PH","asn":9299}])
            self.assertEqual(spec["measurementOptions"]["request"]["host"],edge.APEX)
            self.assertEqual(send.call_count,2)

    def test_warm_start_enforces_both_feeds(self):
        with patch("apex_switch.candidates",return_value=self.ips),patch.object(edge,"fetch_feed",return_value=set()):
            with self.assertRaises(ValueError):
                warm_probe.dispatch("bunny-start",{"checkpoint":{}},lambda n:True)

    def test_only_one_missing_hint_can_use_ns1_with_independent_positive_proof(self):
        from unittest.mock import Mock
        import dns.flags
        import dns.message
        import dns.rrset
        import dns.rdatatype
        import dns.rcode
        import dns.edns

        resolver = Mock()
        servers = {ns:v[0] for ns,v in ecs.REVIEWED.items()}
        resolver.resolve.side_effect = lambda name,kind,**kw: (
            [Mock(target=ns) for ns in (ecs.BACKUP,"other-a.bunnydns.com.","other-b.bunnydns.com.")]
            if kind=="NS" else [Mock(address=servers[name])])
        calls = []
        def query(q,address,timeout):
            kind = dns.rdatatype.to_text(q.question[0].rdtype)
            option = q.options[0]
            hint = f"{option.address}/{option.srclen}"
            calls.append((kind,hint,address))
            answer = dns.message.make_response(q)
            answer.flags |= dns.flags.AA
            if kind=="AAAA" and hint==ecs.NARROW_HINTS[0] and address==servers[ecs.PRIMARY[0]]:
                if negative:
                    answer.set_rcode(dns.rcode.NXDOMAIN)
                    return answer
                raise TimeoutError()
            answer.use_edns(edns=0,payload=1232,options=[dns.edns.ECSOption(option.address,option.srclen,0)])
            answer.answer.append(dns.rrset.from_text(ecs.SOURCE,30,"IN",kind,self.ips[kind][0]))
            return answer
        for negative in (True,False):
            calls.clear()
            self.matrix = ecs.survey({},profile="narrow",resolver=resolver,query=query)
            self.assertEqual(len(calls),36 if negative else 37)
            self.assertEqual([c for c in calls if c[-1]==servers[ecs.BACKUP]],
                             [] if negative else [("AAAA",ecs.NARROW_HINTS[0],servers[ecs.BACKUP])])
            self.assertEqual(self.execute()["status"],"hold" if negative else "qualified-sample")
        self.matrix["AAAA"][ecs.NARROW_HINTS[0]]["observations"][ecs.BACKUP]["fallback_for"]=ecs.PRIMARY[1]
        self.assertEqual(self.execute()["status"],"hold")
        servers[ecs.BACKUP]=servers[ecs.PRIMARY[0]]
        with self.assertRaisesRegex(ValueError,"shared authority"):
            ecs.survey({},profile="narrow",resolver=resolver,query=query)

    def test_country_comparison_is_distinct_from_isp_proof_and_never_selects_writes(self):
        def run(mode):
            def responder(ip, protocol, asn, deadline):
                if asn=="PH":
                    kind = "AAAA" if ":" in ip else "A"
                    asn = 9299 if mode=="single" or self.ips[kind].index(ip)%2 else 17639
                elif asn and mode=="drift":
                    asn = 4775
                return self.measure(ip,protocol,asn,deadline)
            with patch.object(gate,"collect",return_value=(self.matrix,self.feeds,ASNS-{139831},250)), \
                 patch.object(gate,"measure",side_effect=responder):
                return warm_probe.dispatch("bunny-country",{},lambda n:True)
        r = run("ok")
        self.assertEqual(r["status"],"country-comparison")
        self.assertEqual(r["counts"],{"A":13,"AAAA":12})
        self.assertEqual(r["networks"],{"A":2,"AAAA":2})
        self.assertEqual(r["measurements"],150)
        self.assertEqual(r["selected"],{})
        self.assertEqual(run("single")["reason"],"insufficient-diversity")
        self.assertEqual(run("drift")["reason"],"country-evidence")
        self.fault = "tls"
        self.assertEqual(run("ok")["reason"],"endpoint")
        self.issued.clear()
        del self.matrix["A"][ecs.NARROW_HINTS[1]]
        self.assertEqual(run("ok")["status"],"hold")
        self.assertFalse(self.issued)
