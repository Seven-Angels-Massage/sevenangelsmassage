from copy import deepcopy
from unittest import TestCase

from witness_evidence import corroborates

CF1 = "2606:4700:3034::6815:4157"
CF2 = "2606:4700:3035::ac43:bdb3"
BUNNY = "2400:52e0:1a00::1029:1"
URL = "https://www.sevenangelsmassage.com/"
HSTS = "max-age=31536000; includeSubDomains; preload"


def sample():
    return {
        "passed": True,
        "discovery": [
            {"label": "cloudflare", "host": "cloudflare.sevenangelsmassage.com", "values": [CF1, CF2]},
            {"label": "bunny", "host": "sam-apex-redirect.b-cdn.net", "values": [BUNNY]},
        ],
        "results": [
            dict(label=label, ip=ip, remote=ip, passed=True, tls=True, peer=True,
                 curl_exit=0, curl_ms=350.1, http=301, location=URL, hsts=HSTS,
                 forced_http=dict(label=label, ip=ip, remote=ip, passed=True, peer=True, tls=None,
                                  curl_exit=0, curl_ms=100, http=301, location="https://sevenangelsmassage.com/"))
            for label, ip in [("cloudflare", CF1), ("cloudflare", CF2), ("bunny", BUNNY)]
        ],
    }


class WitnessEvidenceTests(TestCase):
    def test_same_addresses_from_www_are_not_discovery_evidence(self):
        report = sample()
        report["discovery"][0]["host"] = "www.sevenangelsmassage.com"
        self.assertFalse(corroborates("cloudflare", [CF1, CF2], report))

    def test_both_managed_groups_exact_sets(self):
        self.assertTrue(corroborates("cloudflare", [CF2, CF1], sample()))
        self.assertTrue(corroborates("bunny", [BUNNY], sample()))

    def test_ipv6_canonicalization(self):
        expanded = "2606:4700:3034:0000:0000:0000:6815:4157"
        self.assertTrue(corroborates("cloudflare", [expanded, CF2], sample()))

    def test_no_ordinary_and_no_empty_input(self):
        self.assertFalse(corroborates("ordinary", [CF1], sample()))
        self.assertFalse(corroborates("cloudflare", [], sample()))

    def test_differently_discovered_addresses_are_not_coverage(self):
        self.assertFalse(corroborates("cloudflare", [CF1], sample()))
        self.assertFalse(corroborates("cloudflare", [CF1, BUNNY], sample()))
        self.assertFalse(corroborates("cloudflare", [CF1, CF2, BUNNY], sample()))

    def test_duplicate_discovery_or_probe_invalid(self):
        s = sample()
        s["discovery"].append(deepcopy(s["discovery"][0]))
        self.assertFalse(corroborates("cloudflare", [CF1, CF2], s))
        s = sample()
        s["results"].append(deepcopy(s["results"][0]))
        self.assertFalse(corroborates("cloudflare", [CF1, CF2], s))

    def test_missing_result_not_covered_by_global_pass(self):
        s = sample()
        s["results"].pop(1)
        self.assertFalse(corroborates("cloudflare", [CF1, CF2], s))

    def test_wrong_source_or_error(self):
        for key, value in (("host", "other.example"), ("error", "DNS error")):
            s = sample()
            s["discovery"][0][key] = value
            self.assertFalse(corroborates("cloudflare", [CF1, CF2], s))

    def test_local_gate_conditions_not_replaced_by_pass_flag(self):
        for key, value in (("passed", False), ("tls", False), ("peer", False),
                           ("curl_exit", 60), ("remote", CF2), ("http", 302),
                           ("location", "https://other.example/"),
                           ("hsts", "max-age=31536000; includeSubDomains"),
                           ("hsts", HSTS+"; max-age=0"),
                           ("curl_ms", float("nan")), ("curl_ms", True)):
            with self.subTest(key=key, value=value):
                s = sample()
                s["results"][0][key] = value
                self.assertFalse(corroborates("cloudflare", [CF1, CF2], s))

    def test_requires_fresh_forced_http_evidence_not_old_witness_shape(self):
        s = sample()
        del s["results"][0]["forced_http"]
        self.assertFalse(corroborates("cloudflare", [CF1, CF2], s))
        for key, value in (("http", 200), ("http", 308), ("location", URL), ("location", "http://sevenangelsmassage.com/"),
                           ("remote", CF2), ("passed", False), ("peer", False), ("curl_exit", 7)):
            s = sample()
            s["results"][0]["forced_http"][key] = value
            self.assertFalse(corroborates("cloudflare", [CF1, CF2], s))

    def test_failure_of_other_group_is_not_a_new_gate(self):
        s = sample()
        s["passed"] = False
        s["results"][2]["passed"] = False
        self.assertTrue(corroborates("cloudflare", [CF1, CF2], s))
        self.assertFalse(corroborates("bunny", [BUNNY], s))

    def test_private_reserved_mapped_scope_and_duplicate_expected_rejected(self):
        for value in ("::1", "ff02::1", "2001:db8::1", "fd00::1", "::ffff:8.8.8.8", CF1+"%eth0"):
            s = sample()
            self.assertFalse(corroborates("cloudflare", [value, CF2], s))
        self.assertFalse(corroborates("cloudflare", [CF1, CF1, CF2], sample()))

    def test_malformed_payload_fails_as_observation_only(self):
        for result in ({}, None, [], {"results": [], "discovery": ["x"]}):
            self.assertFalse(corroborates("cloudflare", [CF1, CF2], result))
