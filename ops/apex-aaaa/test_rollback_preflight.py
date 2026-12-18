"""Synthetic inputs only. No client, environment credentials or live writes."""
from copy import deepcopy
from datetime import datetime, timezone
from unittest import TestCase
from uuid import UUID

import rollback_preflight as audit
import json
from saved_token import DEFAULT_DENY, EXACT_ALLOW


def pin(i):
    return f"{i:064x}"


def uid(i):
    return str(UUID(int=i))


def bundle(i):
    cf_id = f"{i:032x}"
    meta = dict(id=uid(i), is_valid=True, user_override=None, mfa=None,
                perm_create_domain=False, perm_delete_domain=False, perm_manage_tokens=False,
                auto_policy=False, created="2026-01-02T00:00:00Z", last_used=None,
                max_age="1 00:00:00", max_unused_period=None)
    policies = [dict(rule, id=uid(i + n)) for n, rule in enumerate(
        [DEFAULT_DENY, dict(EXACT_ALLOW, type="A"), EXACT_ALLOW], 1)]
    cf = dict(id=cf_id, status="active", not_before=None, expires_on="2026-01-03T00:00:00Z",
              policies=[dict(effect="allow", resources={audit.ZONE_RESOURCE: "*"},
                             permission_groups=[dict(id=audit.DNS_WRITE)])])
    return dict(cloudflare=cf, desec=dict(metadata=meta, policies=policies), recovery_pin=pin(i),
                expected_ids=dict(cloudflare=cf_id, desec=uid(i), recovery=pin(i)),
                grants=dict(cloudflare=pin(i+1), desec=pin(i+2), recovery=audit.recovery_grant(pin(i))))


class Rollback(TestCase):
    def setUp(self):
        self.enroll = bundle(100)
        self.back = bundle(200)
        self.inventory = dict(cloudflare=[f"{i:032x}" for i in (1, 2)],
                              desec=[uid(i) for i in range(1, 5)], recovery=[],
                              grants=[pin(i) for i in range(1, 4)],
                              approval=pin(5), verification=pin(6))
        self.inventory["expected"] = {
            role: dict(ids=b.pop("expected_ids"), grants=b["grants"].copy())
            for role, b in (("enrollment", self.enroll), ("rollback", self.back))}
        self.pinned = self.inventory["expected"]["rollback"]
        self.args = dict(now=datetime(2026, 1, 2, 1, tzinfo=timezone.utc),
                         through="2026-01-02T02:00:00Z", inventory=self.inventory,
                         bundles=dict(enrollment=self.enroll, rollback=self.back))

    def hold(self):
        with self.assertRaisesRegex(ValueError, "^HOLD provider scope, lifetime or credential isolation$"):
            audit.review(**self.args)

    def test_metadata_does_not_grant_access(self):
        self.assertEqual(audit.review(**self.args), dict(metadata_consistent=True,
                         maintenance_authorized=False, write_authorized=False))

    def test_matches_worker_recovery_binding(self):
        self.assertEqual(audit.recovery_grant("a" * 64),
                         "07ae331829a56a6f3569f8b4eadf60b9c0f185bae3e1fdea5db2b3cbf595c3d5")

    def test_no_duplicate_or_missing_rollback(self):
        self.args["bundles"]["rollback"] = deepcopy(self.enroll)
        self.hold()
        del self.args["bundles"]["rollback"]
        self.hold()

    def test_rejects_cross_provider_and_retired_reuse(self):
        for value in (pin(1), pin(6), pin(101), self.enroll["grants"]["recovery"], "0"*64):
            self.back["grants"]["desec"] = self.pinned["grants"]["desec"] = value
            self.hold()

    def test_rejects_new_token_value_on_same_identity(self):
        for provider in ("cloudflare", "desec"):
            self.inventory[provider].append(self.pinned["ids"][provider])
            self.hold()
            self.inventory[provider].pop()
        self.inventory["recovery"].append(self.back["recovery_pin"])
        self.hold()

    def test_recovery_bound_to_approved_pin(self):
        self.back["grants"]["recovery"] = self.pinned["grants"]["recovery"] = audit.recovery_grant(pin(777))
        self.hold()

    def test_distinct_vault_keys_even_with_matching_proofs(self):
        self.back["recovery_pin"] = self.pinned["ids"]["recovery"] = pin(100)
        self.back["grants"]["recovery"] = self.pinned["grants"]["recovery"] = audit.recovery_grant(pin(100))
        self.hold()

    def test_no_extra_zone_or_permissions(self):
        rule = self.back["cloudflare"]["policies"][0]
        rule["resources"]["*"] = "*"
        self.hold()
        del rule["resources"]["*"]
        rule["permission_groups"].append({"id": "extra"})
        self.hold()

    def test_expiration_and_future_start(self):
        cf = self.back["cloudflare"]
        for key, value in (("expires_on", self.args["through"]), ("not_before", self.args["through"]),
                           ("status", "disabled"), ("expires_on", "2026-01-02")):
            orig = cf[key]
            cf[key] = value
            self.hold()
            cf[key] = orig

    def test_policy_wildcard_wrong_host_or_extra_row(self):
        policies = self.enroll["desec"]["policies"]
        for name in (None, "www", "@"):
            policies[1]["subname"] = name
            self.hold()
        policies[1]["subname"] = ""
        policies.append(policies[1])
        self.hold()

    def test_no_admin_or_invalid_grant(self):
        meta = self.back["desec"]["metadata"]
        for field in ("perm_manage_tokens", "perm_create_domain", "perm_delete_domain", "is_valid"):
            meta[field] = not meta[field]
            self.hold()
            meta[field] = not meta[field]

    def test_idle_and_total_lifetime(self):
        meta = self.back["desec"]["metadata"]
        for field in ("max_age", "max_unused_period"):
            for value in ("PT2H", "01:59:59", "invalid", 300):
                meta[field] = value
                self.hold()
            meta[field] = None
        meta.update(last_used="2026-01-02T00:01:00Z", max_unused_period="PT2H")
        self.assertTrue(audit.review(**self.args)["metadata_consistent"])

    def test_missing_observer_or_bad_time(self):
        self.args["through"] = "2026-01-02T01:00:00Z"
        self.hold()
        self.args["through"] = "2026-01-02T02:00:00Z"
        self.inventory["desec"].pop()
        self.hold()

    def test_unredacted_or_unbound_inputs(self):
        self.back["cloudflare"]["value"] = "must never appear in output"
        self.hold()
        del self.back["cloudflare"]["value"]
        self.pinned["ids"]["desec"] = uid(900)
        self.hold()

    def test_mismatched_installer_digest(self):
        self.back["grants"]["cloudflare"] = pin(920)
        self.hold()

    def test_no_swapping_candidate_and_rollback(self):
        self.args["bundles"].update(enrollment=self.back, rollback=self.enroll)
        self.hold()

    def test_strict_private_input(self):
        evidence = self.args.copy()
        clock = evidence.pop("now")
        raw = json.dumps(evidence).encode()
        self.assertTrue(audit.check_input(raw, clock)["metadata_consistent"])
        for bad in (b'{"through":null,' + raw[1:], b' ' * audit.MAX_RESPONSE_BYTES + raw,
                    b'{"now":0,' + raw[1:]):
            with self.assertRaises(ValueError):
                audit.check_input(bad, clock)
