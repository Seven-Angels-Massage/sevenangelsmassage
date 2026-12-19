import unittest
from unittest.mock import Mock
import dns.edns
import dns.flags
import dns.message
import dns.rrset
import dns.rcode
import bunny_ecs_shadow as ecs

class TestECSShadow(unittest.TestCase):
    def response(self, rr="A", hint=ecs.HINTS[0], scope=16):
        q=ecs.request(rr,hint)
        r=dns.message.make_response(q)
        r.flags |= dns.flags.AA
        r.use_edns(edns=0,payload=1232,options=[dns.edns.ECSOption(hint.split("/")[0],int(hint.split("/")[1]),scope)])
        r.answer.append(dns.rrset.from_text(ecs.SOURCE,30,"IN",rr,"84.17.38.232" if rr=="A" else "2400:52e0:1500::1092:1"))
        return q,r

    def test_ipv4_and_ipv6_hints_independent_of_query_family(self):
        for rr in ecs.FAMILIES:
            for hint in (ecs.HINTS[0],ecs.HINTS[3]):
                q,r=self.response(rr,hint,scope=0)
                self.assertIsNotNone(ecs.validate_reply(q,r,rr,hint))
                self.assertEqual(ecs.validate_reply(q,r,rr,hint)["scope"],0)
                self.assertFalse(q.flags & dns.flags.RD)

    def test_non_authoritative_error_truncated_wrong_question(self):
        for change in (lambda r: setattr(r,"flags",r.flags & ~dns.flags.AA),
                       lambda r: setattr(r,"flags",r.flags | dns.flags.TC),
                       lambda r: r.set_rcode(dns.rcode.SERVFAIL),
                       lambda r: setattr(r,"id",(r.id+1)%65536)):
            q,r=self.response();change(r)
            self.assertIsNone(ecs.validate_reply(q,r,"A",ecs.HINTS[0]))

    def test_missing_wrong_duplicate_ecs_or_wrong_scope(self):
        for options in ([],[dns.edns.ECSOption("49.144.0.0",16,16)],
                        [dns.edns.ECSOption("112.198.0.0",24,24)],
                        [dns.edns.ECSOption("112.198.0.0",16,16)]*2,
                        [dns.edns.ECSOption("2001:4450::",32,32)]):
            q,r=self.response();r.use_edns(edns=0,payload=1232,options=options)
            self.assertIsNone(ecs.validate_reply(q,r,"A",ecs.HINTS[0]))

    def test_unexpected_owner_cname_and_private_values(self):
        for owner,kind,value in (("example.com.","A","84.17.38.232"),(ecs.SOURCE,"CNAME","example.com."),
                                 (ecs.SOURCE,"A","10.0.0.1"),(ecs.SOURCE,"A","224.0.0.1")):
            q,r=self.response();r.answer=[dns.rrset.from_text(owner,30,"IN",kind,value)]
            self.assertIsNone(ecs.validate_reply(q,r,"A",ecs.HINTS[0]))

    def test_timeout_and_ip_family_fail_closed(self):
        query=Mock(side_effect=OSError("timeout"))
        self.assertIsNone(ecs.observe_pair("A",ecs.HINTS[0],"91.200.176.1",query=query)["reply"])
        self.assertEqual(query.call_count,1)
        self.assertIsNone(ecs.observe_pair("A",ecs.HINTS[0],"127.0.0.1",query=query)["reply"])
        self.assertEqual(query.call_count,1)

    def test_no_union_is_eligible(self):
        a,b,c=ecs.DELEGATION
        result=ecs.compare({a:{"records":["1.1.1.1"]},b:{"records":["8.8.8.8"]},c:None},
                           {a:{"1.1.1.1"},b:{"9.9.9.9"},c:{"4.2.2.2"}})
        self.assertEqual(result["matched_authorities"],1)
        self.assertFalse(result["complete"])
        self.assertEqual(result["ecs_only"],["8.8.8.8"])
        self.assertEqual(result["manila_only"],["4.2.2.2","9.9.9.9"])
        self.assertNotIn("eligible", result)

    def test_changed_delegation_and_duplicate_addresses(self):
        resolver=Mock()
        resolver.resolve.return_value=[Mock(target="not-bunny.example.")]
        with self.assertRaises(ValueError):ecs.authority_addresses(resolver)
        def duplicate(name, rr, **kwargs):
            return [Mock(target=ns) for ns in ecs.DELEGATION] if rr=="NS" else [Mock(address="91.200.176.1")]
        resolver.resolve.side_effect=duplicate
        with self.assertRaises(ValueError):ecs.authority_addresses(resolver)


    def test_dashboard_preference_requires_equivalent_delegated_endpoints(self):
        resolver=Mock()
        mapping={"ns1.bunnydns.com.":"157.53.226.1","ns2.bunnydns.com.":"109.104.147.1",
                 "ns3.bunnydns.com.":"91.200.176.1","kiki.bunny.net.":"91.200.176.1","coco.bunny.net.":"109.104.147.1"}
        def lookup(name, rr, **kwargs):
            return [Mock(target=ns) for ns in ecs.DELEGATION] if rr=="NS" else [Mock(address=mapping[name])]
        resolver.resolve.side_effect=lookup
        addr=ecs.authority_addresses(resolver)
        self.assertEqual(tuple(addr),ecs.ORDER)
        self.assertEqual(addr[ecs.PRIMARY[0]],mapping["kiki.bunny.net."])
        self.assertEqual(addr[ecs.PRIMARY[1]],mapping["coco.bunny.net."])
        mapping["kiki.bunny.net."]="8.8.8.8"
        with self.assertRaisesRegex(ValueError,"dashboard alias"):
            ecs.authority_addresses(resolver)

    def test_round_counts_alias_once(self):
        resolver=Mock()
        def lookup(name,rr,**kwargs):
            if rr=="NS":return [Mock(target=ns) for ns in ecs.DELEGATION]
            return [Mock(address={"ns1.bunnydns.com.":"157.53.226.1","ns2.bunnydns.com.":"109.104.147.1",
                "ns3.bunnydns.com.":"91.200.176.1","kiki.bunny.net.":"91.200.176.1","coco.bunny.net.":"109.104.147.1"}[name])]
        resolver.resolve.side_effect=lookup
        def query(q,address,timeout):
            rr=dns.rdatatype.to_text(q.question[0].rdtype)
            option=q.options[0]
            reply=dns.message.make_response(q);reply.flags|=dns.flags.AA
            reply.use_edns(edns=0,payload=1232,options=[dns.edns.ECSOption(option.address,option.srclen,option.srclen)])
            reply.answer.append(dns.rrset.from_text(ecs.SOURCE,30,"IN",rr,"84.17.38.232" if rr=="A" else "2400:52e0:1500::1092:1"))
            return reply
        result=ecs.survey({},resolver=resolver,query=query)
        self.assertEqual(sum(len(row["observations"]) for family in result.values() for row in family.values()),36)
        for rr in ecs.FAMILIES:
            self.assertIn("2405:3200::/32",result[rr])
            self.assertIn("2403:4c0::/32",result[rr])
            self.assertNotIn("131.226.0.0/16",result[rr])
        values=result["A"][ecs.HINTS[0]]["observations"]
        self.assertEqual(tuple(values),ecs.ORDER)
        self.assertEqual(values[ecs.PRIMARY[0]]["source_name"],"kiki.bunny.net.")
        self.assertEqual(len(values),2)
        self.assertFalse(any(c.args[0]=="ns1.bunnydns.com." for c in resolver.resolve.call_args_list))
        self.assertTrue(all(v["reply"] for v in values.values()))

        narrowed=ecs.survey({},profile="narrow",resolver=resolver,query=query)
        self.assertEqual(sum(len(row["observations"]) for family in narrowed.values() for row in family.values()),36)
        for rr in ecs.FAMILIES:
            self.assertEqual(tuple(narrowed[rr]),ecs.NARROW_HINTS)
            self.assertTrue(all(ob["reply"] for row in narrowed[rr].values() for ob in row["observations"].values()))
            self.assertIn("2405:8d40:4400::/48",narrowed[rr])
            self.assertNotIn("131.226.0.0/16",narrowed[rr])
        resolver.reset_mock()
        with self.assertRaisesRegex(ValueError,"unapproved observation profile"):
            ecs.survey({},profile="unknown",resolver=resolver,query=query)
        resolver.resolve.assert_not_called()

    def test_narrow_hint_route_containment_and_lengths(self):
        import ipaddress
        routes=("49.146.0.0/20","112.198.0.0/16","136.158.0.0/22",
                "131.226.64.0/22","2001:4450::/32","2001:fd8::/32",
                "2405:3200::/36","2403:4c0::/36","2405:8d40:4400::/42")
        for hint,route in zip(ecs.NARROW_HINTS,routes,strict=True):
            network=ipaddress.ip_network(hint)
            self.assertEqual(network.prefixlen,24 if network.version==4 else 48)
            self.assertTrue(network.subnet_of(ipaddress.ip_network(route)))
        self.assertFalse(ipaddress.ip_network(ecs.NARROW_HINTS[-1]).subnet_of(ipaddress.ip_network("2405:8d40:4000::/38")))
        with self.assertRaises(ValueError):
            ecs.request("A","2405:8d40:4000::/38")
