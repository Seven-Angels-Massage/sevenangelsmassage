import unittest
from datetime import datetime, timezone
from unittest.mock import Mock, patch

import bunny_cloudflare as bunny


DOMAIN = bunny.watcher.APEX
A_OLD = "169.150.207.217"
A_NEW = "89.187.162.242"
AAAA_OLD = "2400:52e0:1500::1094:1"
AAAA_NEW = "2400:52e0:1500::1095:1"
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
        mirror = Mock(return_value=True)
        for expected in ("added " + A_NEW, "removed " + A_OLD):
            self.assertEqual(bunny.reconcile(self.api, {"A": [A_NEW]}, "open", lambda: "open",
                                             verify_mirror=mirror), [expected])
        mirror.assert_called_once_with(tuple(sorted((A_OLD, A_NEW, OTHER))), rrtype="A")
        first, second = [call.kwargs["payload"] for call in self.api.request.call_args_list]
        self.assertEqual(first["deletes"], [])
        self.assertEqual(first["posts"][0]["name"], DOMAIN)
        self.assertEqual(first["posts"][0]["type"], "A")
        self.assertEqual(second, {"posts": [], "deletes": [{"id": self.old["id"]}]})

    def test_stop_removes_only_bunny_records(self):
        initial = [self.old, self.ipv6, self.other]
        self.api.list_name.side_effect = [initial, initial, [self.other]]
        mirror = Mock(return_value=False)
        self.assertEqual(bunny.reconcile(self.api, {}, "closed", lambda: "closed", verify_mirror=mirror),
                         ["removed " + A_OLD, "removed " + AAAA_OLD])
        mirror.assert_not_called()
        self.api.request.assert_called_once_with("POST", payload={
            "posts": [], "deletes": [{"id": self.old["id"]}, {"id": self.ipv6["id"]}],
        })

    def test_changed_control_blocks_write(self):
        self.api.list_name.return_value = [self.old]
        with self.assertRaisesRegex(bunny.CFError, "CF_CONCURRENT_CHANGE"):
            bunny.reconcile(self.api, {"A": [A_NEW]}, "open", lambda: "closed")
        self.api.request.assert_not_called()

    def test_ipv6_retirement_holds_until_complete_authoritative_overlap(self):
        replacement = row(AAAA_NEW, "AAAA", "e", bunny.COMMENTS["AAAA"])
        other = row("2a09:8280:1::23d:aac7:0", "AAAA", "f", "IPv6 apex redirect via Fly.io")
        overlap = [self.ipv6, replacement, other, self.other]
        self.api.list_name.return_value = overlap
        audit = Mock(return_value=False)
        desired = {"AAAA": [AAAA_NEW]}
        self.assertEqual(bunny.reconcile(self.api, desired, "open", lambda: "open", verify_mirror=audit), [])
        audit.assert_called_once_with(tuple(sorted((AAAA_OLD, AAAA_NEW, other["content"]))), rrtype="AAAA")
        self.api.request.assert_not_called()

        audit.return_value = True
        self.api.list_name.side_effect = [overlap, overlap, [replacement, other, self.other]]
        self.assertEqual(bunny.reconcile(self.api, desired, "open", lambda: "open", verify_mirror=audit),
                         ["removed " + AAAA_OLD])
        self.api.request.assert_called_once_with("POST", payload={
            "posts": [], "deletes": [{"id": self.ipv6["id"]}],
        })

    def test_uncertain_batch_reads_back_before_repeating(self):
        initial = [self.old, self.other]
        self.api.list_name.side_effect = [initial, initial, [*initial, self.new]]
        self.api.request.side_effect = bunny.CFError("CF_API_TRANSPORT", uncertain=True)
        self.assertEqual(bunny.reconcile(self.api, {"A": [A_NEW]}, "open", lambda: "open"), ["added " + A_NEW])
        self.api.request.assert_called_once()

    def test_stop_uses_no_source_lookup_and_clears_verified_bunny_state(self):
        initial = [self.old, self.ipv6, self.other]
        self.api.list_name.side_effect = [initial, initial, [self.other], [self.other]]
        state = bunny.watcher.empty()
        state["confirmed"] = {"A": [A_OLD]}
        with patch.object(bunny.watcher, "observe", side_effect=AssertionError("STOP must skip DNS")):
            _, _, changes, control, error = bunny.watcher.production_cycle(
                state, datetime.now(timezone.utc), self.api, lambda: "closed")
        self.assertEqual(control, "closed")
        self.assertIsNone(error)
        self.assertEqual(changes, ["removed " + A_OLD, "removed " + AAAA_OLD])
        self.assertEqual(state["confirmed"], {})
        self.assertEqual(state["published"], {})

    def test_managed_alert_waits_for_authoritative_confirmation(self):
        state = bunny.watcher.empty()
        before = bunny.ApexSnapshot({A_OLD: ("A", "old", True), OTHER: ("A", "fixed", False)})
        after = bunny.ApexSnapshot({A_NEW: ("A", "new", True), OTHER: ("A", "fixed", False)})
        verify = Mock(return_value=False)
        self.assertEqual(bunny.watcher.publication_transitions(state, before, verify, control="open"), [])
        verify.assert_not_called()
        self.assertEqual(bunny.watcher.publication_transitions(state, after, verify, control="open"), [])
        self.assertEqual(state["reported_publication"]["A"], [A_OLD])
        verify.assert_called_once_with(tuple(sorted((A_NEW, OTHER))), rrtype="A")
        verify.return_value = True
        transitions = bunny.watcher.publication_transitions(state, after, verify, control="open")
        self.assertEqual(transitions, [bunny.watcher.Alert("A", "published", (A_NEW,), (A_NEW,), (A_OLD,))])
        self.assertEqual(bunny.watcher.publication_transitions(state, after, verify, control="open"), [])


    def test_publication_uses_control_and_previous_records_to_select_the_alert(self):
        empty = bunny.ApexSnapshot({OTHER: ("A", "fixed", False)})
        owned = bunny.ApexSnapshot({AAAA_NEW: ("AAAA", "new", True), OTHER: ("A", "fixed", False)})
        verify = Mock(return_value=True)
        for control, should_emit in (("closed", "stop"), ("open", "withdraw")):
            with self.subTest(control=control):
                state = bunny.watcher.empty()
                state["reported_publication"]["AAAA"] = [AAAA_NEW]
                transitions = bunny.watcher.publication_transitions(state, empty, verify, control=control)
                self.assertEqual(transitions, [bunny.watcher.Alert("AAAA", should_emit, (), (), (AAAA_NEW,))])
        state = bunny.watcher.empty()
        state["reported_publication"]["AAAA"] = []
        self.assertEqual(bunny.watcher.publication_transitions(state, owned, verify, control="open"),
                         [bunny.watcher.Alert("AAAA", "restored", (AAAA_NEW,), (AAAA_NEW,))])


if __name__ == "__main__":
    unittest.main()
