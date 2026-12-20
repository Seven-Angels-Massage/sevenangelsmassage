from unittest import TestCase
from unittest.mock import Mock, patch
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import apex_ipv4
import controller
import dual_controller
import ordinary_apex as ordinary


CLOSED = controller.MaintenanceState("closed", closed_at="2026-12-08T12:40:55Z")
OPEN = controller.MaintenanceState("open")


def entry(n, kind, address, comment=""):
    return {"id": f"{n:032x}", "type": kind, "name": controller.DOMAIN, "content": address,
            "ttl": 900, "proxied": False, "comment": comment}


NETLIFY = entry(1, "A", "75.2.60.5", "Netlify")
CLOUDFLARE = entry(2, "A", "104.21.65.87", dual_controller.MANAGED_A_COMMENT)
BUNNY = entry(3, "AAAA", "2400:52e0:1500::1092:1", ordinary.BUNNY_COMMENTS["AAAA"])
RENDER = {**entry(4, "A", "216.24.57.1", "Render"), "tags": ["vendor:render"]}
FASTLY = entry(5, "AAAA", "2a04:4e42::498", "Fastly")
KEEP = [NETLIFY, entry(91, "A", "99.83.231.61", "Netlify"), CLOUDFLARE, BUNNY]


class OrdinaryControlTests(TestCase):
    def test_stop_and_start_only_touch_journaled_ordinary_addresses(self):
        api = Mock()
        api.list_name.return_value = KEEP + [RENDER, FASTLY]
        saved, upload = ordinary.prepare(None, CLOSED, api, CLOSED.closed_at)
        self.assertTrue(upload)
        before = api.list_name.return_value
        api.list_name.side_effect = [before, before, KEEP]
        self.assertTrue(ordinary.apply(api, saved, CLOSED, lambda: CLOSED))
        api.request.assert_called_once_with("POST", payload={"deletes": [
            {"id": RENDER["id"]}, {"id": FASTLY["id"]}]})
        api.request.reset_mock()
        api.list_name.side_effect = [KEEP, KEEP, before]
        self.assertTrue(ordinary.apply(api, saved, OPEN, lambda: OPEN))
        self.assertEqual(api.request.call_args.kwargs["payload"], {"posts": saved["records"]})
        self.assertEqual({row["content"] for row in saved["records"]}, {RENDER["content"], FASTLY["content"]})
        self.assertIn(ordinary.record(RENDER), saved["records"])

    def test_stop_without_an_exact_event_or_netlify_cannot_build_a_journal(self):
        api = Mock()
        api.list_name.return_value = [RENDER]
        with self.assertRaisesRegex(controller.ControllerError, "STOP event"):
            ordinary.prepare(None, CLOSED, api, None)
        api.list_name.assert_not_called()
        with self.assertRaisesRegex(controller.ControllerError, "Netlify"):
            ordinary.prepare(None, CLOSED, api, CLOSED.closed_at)
        api.request.assert_not_called()

    def test_future_a_and_aaaa_are_captured_before_and_during_stop(self):
        api = Mock()
        before_stop = [RENDER, FASTLY]
        api.list_name.return_value = KEEP + before_stop
        saved, upload = ordinary.prepare(None, CLOSED, api, CLOSED.closed_at)
        self.assertTrue(upload)
        self.assertEqual({row["content"] for row in saved["records"]},
                         {row["content"] for row in before_stop})

        during_stop = [entry(6, "A", "151.101.65.242", "Second Fastly IPv4"),
                       entry(7, "AAAA", "2a04:4e42:200::498", "Second Fastly IPv6")]
        api.list_name.return_value = KEEP + during_stop
        extended, upload = ordinary.prepare(saved, CLOSED, api, None)
        self.assertTrue(upload)
        api.request.assert_not_called()
        self.assertEqual({row["content"] for row in extended["records"]},
                         {row["content"] for row in before_stop + during_stop})
        rows = ordinary.inventory(api)
        batch, _ = ordinary.planned_changes(rows, extended, CLOSED)
        self.assertCountEqual(batch["deletes"], [{"id": row["id"]} for row in during_stop])

        api.list_name.return_value = KEEP
        self.assertEqual(ordinary.prepare(extended, CLOSED, api, None), (extended, False))
        batch, _ = ordinary.planned_changes(ordinary.inventory(api), extended, OPEN)
        self.assertCountEqual(batch["posts"], [ordinary.record(row) for row in before_stop + during_stop])

    def test_stale_issue_or_unjournaled_ip_holds_the_write(self):
        api = Mock()
        api.list_name.return_value = KEEP + [RENDER]
        saved, _ = ordinary.prepare(None, CLOSED, api, CLOSED.closed_at)
        with self.assertRaisesRegex(controller.ControllerError, "changed before write"):
            ordinary.apply(api, saved, CLOSED, lambda: OPEN)
        api.list_name.return_value = KEEP + [RENDER, FASTLY]
        with self.assertRaisesRegex(controller.ControllerError, "differs from the saved STOP"):
            ordinary.apply(api, saved, CLOSED, lambda: CLOSED)
        api.request.assert_not_called()

    def test_ambiguous_delete_is_read_back_and_never_retried_blindly(self):
        api = Mock()
        before = KEEP + [RENDER]
        api.list_name.return_value = before
        saved, _ = ordinary.prepare(None, CLOSED, api, CLOSED.closed_at)
        api.list_name.side_effect = [before, before, KEEP]
        api.request.side_effect = dual_controller.CFError("CF_API_TRANSPORT", uncertain=True)
        self.assertTrue(ordinary.apply(api, saved, CLOSED, lambda: CLOSED))
        api.request.assert_called_once()

    def test_encrypted_journal_round_trip_and_wrong_key_hold(self):
        api = Mock()
        api.list_name.return_value = KEEP + [RENDER]
        saved, _ = ordinary.prepare(None, CLOSED, api, CLOSED.closed_at)
        box = ordinary.cipher("test-token")
        with TemporaryDirectory() as root:
            path = Path(root) / "state.json"
            with patch.dict(ordinary.os.environ, {"ORDINARY_STATE_PATH": str(path)}):
                ordinary.save(saved, box)
            raw = path.read_text()
            self.assertNotIn("vendor:render", raw)
            envelope = json.loads(raw)
        self.assertEqual(ordinary.unseal(envelope, box), saved)
        with self.assertRaisesRegex(controller.ControllerError, "could not be verified"):
            ordinary.unseal(envelope, ordinary.cipher("wrong-token"))


class ImmediateMirrorTests(TestCase):
    def test_issue_triggered_ipv4_mirror_does_not_start_or_stop_cloudflare(self):
        netlify, managed = NETLIFY["content"], CLOUDFLARE["content"]
        removed = RENDER["content"]
        original = apex_ipv4.empty()
        original.update(control="open", source=[managed], baseline=sorted([netlify, removed]),
                        providers={"cloudflare": [managed], "desec": sorted([netlify, managed, removed])},
                        desec_managed=[managed], known_desec=sorted([netlify, managed, removed]))
        cf, ds, observer = Mock(), Mock(), Mock(side_effect=AssertionError("unexpected source lookup"))
        cf.apex_snapshot.return_value = apex_ipv4.CFIPv4State((
            dual_controller.CFRecord(CLOUDFLARE["id"], managed, 900, False),), True, (netlify,))
        ds.snapshot.return_value = controller.Snapshot(tuple(original["providers"]["desec"]), 900)
        ds.replace.return_value = True
        _, after = apex_ipv4.run(original, True, reader=lambda: CLOSED, cf_api=cf, ds_api=ds,
                                 invalidate=Mock(), observer=observer, mirror_only=True, environ={
                                     "APEX_A_BACKUP_MODE": "enabled", "APEX_AAAA_DUAL_MODE": "enabled",
                                     "EXCLUSIVE_APEX_A_OWNER": "true", "EXCLUSIVE_APEX_AAAA_OWNER": "true"})
        self.assertEqual(ds.replace.call_args.args[1], tuple(sorted([netlify, managed])))
        self.assertEqual(after["control"], "open")
        self.assertEqual(after["source"], [managed])
        cf.replace.assert_not_called()
        observer.assert_not_called()

    def test_issue_triggered_ipv6_mirror_uses_verified_managed_checkpoint(self):
        managed = "2606:4700:3034::6815:4157"
        ordinary_v6 = FASTLY["content"]
        old = sorted([managed, ordinary_v6])
        saved = dual_controller.memory.empty()
        saved.update(control="open", source=[managed], providers={"cloudflare": [managed], "desec": old},
                     baseline=[ordinary_v6], desec_managed=[managed], known_desec=old)
        cf, ds = Mock(), Mock()
        cf.apex_snapshot.return_value = dual_controller.CFState(
            (dual_controller.CFRecord("6" * 32, managed, 900, False),), True)
        ds.minimum_ttl.return_value = 900
        ds.snapshot.return_value = controller.Snapshot(tuple(old), 900)
        verified = {"api_verified": True, "changed": True}
        with patch.object(dual_controller, "observe_managed_source") as observer, \
                patch.object(dual_controller, "safe_ds_reconcile", return_value=verified) as reconcile:
            result = dual_controller.run(True, {
                "APEX_AAAA_DUAL_MODE": "enabled", "EXCLUSIVE_APEX_AAAA_OWNER": "true"},
                maintenance_reader=lambda: CLOSED, cf_api=cf, ds_api=ds, saved=saved, invalidate=Mock(),
                mirror_only=True)
        self.assertEqual(reconcile.call_args.kwargs["target_records"], (managed,))
        self.assertEqual(result["checkpoint"]["control"], "open")
        self.assertEqual(result["checkpoint"]["source"], [managed])
        cf.replace.assert_not_called()
        observer.assert_not_called()
