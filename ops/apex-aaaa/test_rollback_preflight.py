"""Synthetic inputs only. No client, environment credentials or live writes."""
from copy import deepcopy
from datetime import datetime, timezone
from unittest import TestCase
from uuid import UUID

import rollback_preflight as audit
import recovery_preflight as recovery
import json
from saved_token import DEFAULT_DENY, EXACT_ALLOW


def pin(i):
    return f"{i:064x}"


def uid(i):
    return str(UUID(int=i))


def bundle(i):
    role = "enrollment" if i == 100 else "rollback"
    app, installation, key = recovery.identity(role)
    receipt = dict(app=app, installation=installation, owner=recovery.OWNER, repository=recovery.REPOSITORY,
                   private=True, selection="selected", suspended=False, installation_permissions=dict(recovery.PERMISSIONS),
                   selected=[recovery.REPOSITORY], effective=[recovery.REPOSITORY],
                   permissions=dict(contents="read", metadata="read"), token_status=201, revoke_status=204,
                   denial_status=401)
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
    return dict(cloudflare=cf, desec=dict(metadata=meta, policies=policies), recovery_pin=key,
                custody=dict(runtime=pin(i+10), store=pin(i+11), wrapper=pin(i+12), disabled=True),
                vault=receipt,
                expected_ids=dict(cloudflare=cf_id, desec=uid(i), recovery=key),
                grants=dict(cloudflare=pin(i+1), desec=pin(i+2), recovery=audit.recovery_grant(key, role=role)))


class Rollback(TestCase):
    def setUp(self):
        self.enroll = bundle(100)
        self.back = bundle(200)
        self.inventory = dict(cloudflare=[f"{i:032x}" for i in (1, 2)],
                              desec=[uid(i) for i in range(1, 5)], recovery=[],
                              grants=[pin(i) for i in range(1, 4)],
                              approval=pin(5), verification=pin(6))
        self.inventory["expected"] = {
            role: dict(ids=b.pop("expected_ids"), grants=b["grants"].copy(),
                       custody={k:b["custody"][k] for k in ("runtime", "store", "wrapper")})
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
        meta.update(last_used="2026-01-02T00:01:00Z", max_unused_period="PT2H", max_age="P1D")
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

    def test_fixed_github_identities_and_grant_vectors(self):
        vectors = {
            "enrollment": (6264634, 194116681, "ae486a953b5797b4106ca4958742446b9c650b0da72155afae30592abbda5f6a"),
            "rollback": (6278197, 194448156, "36a0fef89f8da7d30b9dec1d6f2e3d907ad67d32a500f47176d1ae9cc19515fa"),
        }
        for role, (app, installation, digest) in vectors.items():
            a, i, key = recovery.identity(role)
            self.assertEqual((a, i), (app, installation))
            self.assertEqual(audit.recovery_grant(key, role=role), digest)
        with self.assertRaises(ValueError):
            audit.recovery_grant(pin(42), role="controller")

    def test_substituting_a_primary_grant_with_matching_inventory_fails(self):
        incorrect = audit.recovery_grant(self.back["recovery_pin"])
        self.back["grants"]["recovery"] = self.pinned["grants"]["recovery"] = incorrect
        self.hold()

    def test_swapping_entire_trust_records_and_new_digest_is_rejected(self):
        b = self.args["bundles"]
        i = self.inventory["expected"]
        b["enrollment"], b["rollback"] = b["rollback"], b["enrollment"]
        i["enrollment"], i["rollback"] = i["rollback"], i["enrollment"]
        self.hold()

    def test_scope_receipts_must_be_complete_and_revoked(self):
        for b in (self.enroll, self.back):
            v = b["vault"]
            for field, wrong in (("app", 6257558), ("installation", v["app"]),
                    ("app", float(v["app"])), ("private", 1), ("repository", 1),
                    ("owner", 1), ("effective", [recovery.REPOSITORY, 1]), ("selected", []),
                    ("permissions", recovery.PERMISSIONS), ("revoke_status", 200),
                    ("selection", "all"), ("suspended", True), ("installation_permissions", {}),
                    ("token_status", 403), ("denial_status", 404)):
                old = v[field]
                v[field] = wrong
                self.hold()
                v[field] = old
            v["secret"] = "redacted"
            self.hold()
            del v["secret"]

    def test_store_runtime_and_wrapper_cannot_cross_roles(self):
        for field in ("runtime", "store", "wrapper"):
            old = self.back["custody"][field]
            self.back["custody"][field] = self.pinned["custody"][field] = self.enroll["custody"][field]
            self.hold()
            self.back["custody"][field] = self.pinned["custody"][field] = old
        self.back["custody"]["disabled"] = False
        self.hold()

    def test_ambiguous_and_shared_policy_ids_are_rejected(self):
        a, b = (x["desec"]["policies"] for x in (self.enroll, self.back))
        for identity in (a[1]["id"], uid(0), self.back["desec"]["metadata"]["id"]):
            b[1]["id"] = identity
            self.hold()

    def test_both_grants_need_bounded_lifetimes(self):
        for obj, key in [(self.enroll["cloudflare"],"expires_on"), (self.back["desec"]["metadata"],"max_age")]:
            old, obj[key] = obj[key], None
            self.hold()
            obj[key] = old
