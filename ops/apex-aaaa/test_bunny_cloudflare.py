import unittest
from unittest.mock import Mock

import bunny_cloudflare as bunny


DOMAIN = bunny.watcher.APEX
A_OLD = "169.150.207.217"
A_NEW = "89.187.162.242"
AAAA_OLD = "2400:52e0:1500::1094:1"
OTHER = "75.2.60.5"


def row(address, rrtype, identifier, comment):
    return {"name": DOMAIN, "type": rrtype, "content": address, "id": identifier * 32,
            "ttl": 900, "proxied": False, "comment": comment}


class BunnyCloudflareTests(unittest.TestCase):
    def setUp(self):
        self.old = row(A_OLD, "A", "a", bunny.COMMENTS["A"])
        self.new = row(A_NEW, "A", "b", bunny.COMMENTS["A"])
        self.ipv6 = row(AAAA_OLD, "AAAA", "c", bunny.COMMENTS["AAAA"])
        self.other = row(OTHER, "A", "d", "IPv4 apex redirect via Netlify")
        self.api = Mock()

    def test_adds_and_verifies_before_retiring(self):
        initial = [self.old, self.ipv6, self.other]
        overlap = initial + [self.new]
        self.api.list_name.side_effect = [initial, initial, overlap, overlap, overlap,
                                         [self.new, self.ipv6, self.other]]
        for expected in ("added " + A_NEW, "removed " + A_OLD):
            self.assertEqual(bunny.reconcile(self.api, {"A": [A_NEW]}, "open", lambda: "open"), [expected])
        first, second = [call.kwargs["payload"] for call in self.api.request.call_args_list]
        self.assertEqual(first["deletes"], [])
        self.assertEqual(first["posts"][0]["name"], DOMAIN)
        self.assertEqual(first["posts"][0]["type"], "A")
        self.assertEqual(second, {"posts": [], "deletes": [{"id": self.old["id"]}]})

    def test_stop_removes_only_bunny_records(self):
        initial = [self.old, self.ipv6, self.other]
        self.api.list_name.side_effect = [initial, initial, [self.other]]
        self.assertEqual(bunny.reconcile(self.api, {}, "closed", lambda: "closed"),
                         ["removed " + A_OLD, "removed " + AAAA_OLD])
        self.api.request.assert_called_once_with("POST", payload={
            "posts": [], "deletes": [{"id": self.old["id"]}, {"id": self.ipv6["id"]}],
        })

    def test_changed_control_blocks_write(self):
        self.api.list_name.return_value = [self.old]
        with self.assertRaisesRegex(bunny.CFError, "BUNNY_CF_CONCURRENT_CHANGE"):
            bunny.reconcile(self.api, {"A": [A_NEW]}, "open", lambda: "closed")
        self.api.request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
