import unittest
from datetime import datetime, timezone
from copy import deepcopy
from bunny_tls import certificate_ok
from bunny_watch import APEX, DESTINATION, redirect_result, empty, validate
from bunny_edge_shadow import pinned_result

GOOD = {"authorized": True, "protocol": "TLSv1.3", "subject": {"alt": "DNS:sevenangelsmassage.com, DNS:www.sevenangelsmassage.com"}, "createdAt": "2020-01-01T00:00:00Z", "expiresAt": "2099-01-01T00:00:00Z"}
NOW = datetime(2026, 12, 13, tzinfo=timezone.utc)
BAD = [
    {"subject": {"alt": "DNS:b-cdn.net"}},
    {"subject": {"alt": "DNS:*.sevenangelsmassage.com"}},
    {"subject": {"alt": 'URI:"https://other.example/, DNS:sevenangelsmassage.com ,x"'}},
    {"subject": {"alt": "DNS:sevenangelsmassage.com.example.net"}},
    {"subject": {"cn": APEX}},
    {"subject": {"alt": [APEX]}},
    {"subject": None},
    {"authorized": False},
    {"error": "ERR_TLS_CERT_ALTNAME_INVALID"},
    {"createdAt": "2098-01-01T00:00:00Z"},
    {"expiresAt": "2020-01-02T00:00:00Z"},
    {"createdAt": "2020-01-01T00:00:00"},
    {"expiresAt": None},
    {"expiresAt": "invalid"},
    {"protocol": "TLSv1.1"},
]

class CertificateTests(unittest.TestCase):
    def test_exact_apex_and_valid_dates(self):
        self.assertTrue(certificate_ok(GOOD, APEX, now=NOW))
        self.assertTrue(certificate_ok({**GOOD, "subject":{"alt":"DNS:SEVENANGELSMASSAGE.COM"}}, APEX, now=NOW))
        self.assertFalse(certificate_ok({**GOOD, "expiresAt": NOW.isoformat()}, APEX, now=NOW))

    def test_bad_identity_and_dates_rejected_by_both_gates(self):
        for ip in ("84.17.38.227", "2400:52e0:1500::1024:1"):
            row = {"status":"finished", "resolvedAddress":ip, "statusCode":301,
                   "headers":{"location":DESTINATION,"strict-transport-security":"max-age=31536000; includeSubDomains; preload"}}
            self.assertEqual(redirect_result({**row,"tls":GOOD},ip),"pass")
            self.assertEqual(pinned_result({**row,"tls":GOOD},ip,"HTTPS"),"pass")
            for override in BAD:
                with self.subTest(ip=ip, override=override):
                    tls = {**GOOD,**override}
                    self.assertFalse(certificate_ok(tls, APEX, now=NOW))
                    self.assertEqual(redirect_result({**row,"tls":tls},ip),"fail")
                    self.assertEqual(pinned_result({**row,"tls":tls},ip,"HTTPS"),"fail")

    def test_legacy_cache_cannot_authorize_addition(self):
        ip = "84.17.38.227"
        for version in (1,2):
            state = empty()
            state['eligibility_version'] = version
            stamp = NOW.isoformat()
            state['candidates'][ip] = dict(first_seen=stamp,last_seen=stamp,checked_at=stamp,https='pass')
            state['published'][ip] = dict(failures=0,incident=False)
            restored = validate(deepcopy(state))
            self.assertEqual(restored['eligibility_version'],3)
            self.assertEqual(restored['candidates'][ip]['https'],'unknown')
            self.assertIsNone(restored['candidates'][ip]['checked_at'])
            self.assertEqual(restored['published'],state['published'])
