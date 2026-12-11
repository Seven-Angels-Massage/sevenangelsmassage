"""Isolated evidence for the diagnostic's no-write and disclosure guards."""
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, MagicMock, patch
from urllib.error import HTTPError

import apex_readonly_diag as d


class ReadonlyTests(unittest.TestCase):
    def test_fixed_https_get_and_no_redirect(self):
        opener = MagicMock()
        response = opener.open.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b'{"name":"sevenangelsmassage.com"}'
        with patch.object(d, "build_opener", return_value=opener) as build:
            d.get_json(d.DES, "fake", "Token")
        req = opener.open.call_args.args[0]
        self.assertEqual(req.get_method(), "GET")
        self.assertEqual(req.full_url, d.DES)
        self.assertIsNone(req.data)
        self.assertTrue(any(isinstance(x, d.NoRedirect) for x in build.call_args.args))
        self.assertIsNone(d.NoRedirect().redirect_request())
        with self.assertRaises(d.Held):
            d.get_json(d.DES + "rrsets/", "fake", "Token")
        with self.assertRaises(d.Held):
            d.get_json("https://example.invalid/", "fake", "Bearer")

    def test_only_rrset_404_is_accepted_as_absence(self):
        opener = Mock()
        opener.open.side_effect = HTTPError(d.DES, 404, "mock", {}, None)
        with patch.object(d, "build_opener", return_value=opener):
            self.assertIsNone(d.get_json(d.DES+"rrsets/@/AAAA/", "fake", "Token", absent=True))
            with self.assertRaises(d.Held):
                d.get_json(d.DES, "fake", "Token")
            opener.open.side_effect = HTTPError(d.DES, 403, "mock", {}, None)
            with self.assertRaises(d.Held):
                d.get_json(d.DES+"rrsets/@/AAAA/", "fake", "Token", absent=True)

    def test_desec_only_exact_gets(self):
        reply = {"name": d.DOMAIN, "minimum_ttl": 300}
        rrset = {"domain": d.DOMAIN, "subname": "", "type": "A",
                 "ttl": 900, "records": [d.PROTECTED]}
        with patch.object(d, "get_json", side_effect=[reply, rrset, None]) as get:
            result = d.desec_inventory("fake")
        self.assertEqual([c.args[0] for c in get.call_args_list],
                         [d.DES, d.DES+"rrsets/@/A/", d.DES+"rrsets/@/AAAA/"])
        self.assertEqual(result["families"]["AAAA"]["read_status"], 404)
        self.assertEqual(result["families"]["A"]["records"], (d.PROTECTED,))

    def test_cf_pagination_and_duplicate_rejection(self):
        def reply(page, addr, identifier):
            return {"success": True, "result_info": {"total_count": 2, "total_pages": 2,
                "page": page, "count": 1}, "result": [{"name": d.DOMAIN,
                "id": identifier, "type": "A", "content": addr, "ttl": 900, "proxied": False}]}
        a, b = reply(1, d.PROTECTED, "1"), reply(2, "216.24.57.1", "2")
        with patch.object(d, "get_json", side_effect=[a,b]):
            self.assertEqual(d.cloudflare_inventory("fake")["families"]["A"]["records"],
                             ("216.24.57.1", d.PROTECTED))
        b["result"][0]["id"] = "1"
        with patch.object(d, "get_json", side_effect=[a,b]):
            with self.assertRaises(d.Held):
                d.cloudflare_inventory("fake")

    def test_failure_does_not_disclose_token_or_exception(self):
        with TemporaryDirectory() as tmp, patch.object(d, "desec_inventory",
                side_effect=RuntimeError("simulated-secret-value")), redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(d.read_inventory("desec", str(Path(tmp)/"out")), 1)
            self.assertNotIn("simulated-secret-value", stream.getvalue())
            self.assertFalse((Path(tmp)/"out").exists())


if __name__ == "__main__":
    unittest.main()
