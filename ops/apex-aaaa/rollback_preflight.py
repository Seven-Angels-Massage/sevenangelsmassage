"""Offline review of redacted provider evidence for two Actions-only bundles.

Private operator tool. Never send raw token responses, keys, or secret values.
The reviewer supplies the trusted clock and independent identity inventory.
This is a consistency check, never evidence of successful live access.
"""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
import sys

from bulk_scope_audit import valid_scope
from dual_controller import ZONE_ID
import recovery_preflight as vault
from saved_token import MAX_RESPONSE_BYTES, canonical_uuid, duration_seconds

DNS_WRITE = "4755a26eedb94da69e1066d98aa820be"
ZONE_RESOURCE = "com.cloudflare.api.account.zone." + ZONE_ID
SINKS = {"cloudflare", "desec", "recovery"}


def require(ok):
    if not ok:
        raise ValueError("Incomplete rollback evidence")


def exact(row, fields):
    require(type(row) is dict and set(row) == set(fields.split()))


def identifier(value, size=64):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]+", value)
            and len(value) == size and int(value, 16) != 0)
    return value


def utc(value):
    require(type(value) is str and re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z", value))
    return datetime.fromisoformat(value[:-1] + "+00:00")


def cloudflare(row, now, end):
    # A Cloudflare DNS grant applies to the zone. The broker enforces apex only.
    exact(row, "id status not_before expires_on policies")
    require(row["status"] == "active" and
            (row["not_before"] is None or utc(row["not_before"]) <= now) and
            (row["expires_on"] is None or utc(row["expires_on"]) > end))
    require(row["policies"] == [{
        "effect": "allow", "resources": {ZONE_RESOURCE: "*"},
        "permission_groups": [{"id": DNS_WRITE}]}])
    return identifier(row["id"], 32)


def desec(row, now, end):
    exact(row, "metadata policies")
    meta = row["metadata"]
    exact(meta, "id is_valid user_override mfa auto_policy perm_create_domain "
          "perm_delete_domain perm_manage_tokens created last_used max_age max_unused_period")
    require(valid_scope(meta, row["policies"], meta["id"]))
    require(meta["id"] != "00000000-0000-0000-0000-000000000000")
    created = utc(meta["created"])
    last = created if meta["last_used"] is None else utc(meta["last_used"])
    require(created <= last <= now)
    for field, start in (("max_age", created), ("max_unused_period", last)):
        if meta[field] is not None:
            limit = duration_seconds(meta[field])
            elapsed = end - start
            require(limit is not None and limit * 1000000 >
                    (elapsed.days * 86400 + elapsed.seconds) * 1000000 + elapsed.microseconds)
    return meta["id"]


def recovery_grant(pin, *, role="enrollment"):
    # Match recovery_binding.mjs exactly, including the app, branch and file.
    app, installation, _ = vault.identity(role)
    data = dict(version=1, app=app, installation=installation,
                repository=vault.REPOSITORY, owner=vault.OWNER, name=vault.REPO,
                path="ordinary-apex-state.json", branch="main", keyPin=identifier(pin))
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def reviewed_vault(role, evidence, pin):
    app, installation, expected_pin = vault.identity(role)
    exact(evidence, "app installation owner repository private selected effective selection suspended installation_permissions permissions token_status revoke_status denial_status")
    for key, value in (("app", app), ("installation", installation),
                       ("owner", vault.OWNER), ("repository", vault.REPOSITORY),
                       ("token_status", 201), ("revoke_status", 204), ("denial_status", 401)):
        require(type(evidence[key]) is int and evidence[key] == value)
    require(pin == expected_pin and evidence["private"] is True)
    require(evidence["selection"] == "selected" and evidence["suspended"] is False and
            evidence["installation_permissions"] == vault.PERMISSIONS)
    require(evidence["permissions"] == {"contents": "read", "metadata": "read"})
    for key in ("selected", "effective"):
        page = evidence[key]
        require(type(page) is list and len(page) == 1 and
                type(page[0]) is int and page[0] == vault.REPOSITORY)
    return recovery_grant(pin, role=role)


def custody(row, expected, reserve):
    exact(row, "runtime store wrapper disabled")
    exact(expected, "runtime store wrapper")
    require(row["disabled"] is True)
    for field in ("runtime", "store", "wrapper"):
        require(row[field] == expected[field])
        reserve(identifier(row[field]))


def review(*, bundles, inventory, now, through):
    """Compare independently pinned IDs and custody digests, without issuing grants.

    inventory.expected binds each role to independent provider IDs and grant
    digests from the private installer. The rest of inventory contains the union of incumbent, observer and retired identities,
    plus current pinned approval and verification public keys. The caller must
    collect complete provider lists. A partial list cannot prove exclusivity.
    """
    try:
        require(type(now) is datetime and now.tzinfo == timezone.utc)
        end = utc(through)
        require(now < end)
        exact(inventory, "cloudflare desec recovery grants approval verification expected")
        exact(inventory["expected"], "enrollment rollback")
        used = set()

        def reserve(item):
            require(item not in used)
            used.add(item)

        for role in ("approval", "verification"):
            reserve(identifier(inventory[role]))
        # The incumbent used a repository token, so there may be no retired Vault pins.
        for role, minimum in (("cloudflare", 2), ("desec", 4), ("recovery", 0), ("grants", 3)):
            values = inventory[role]
            require(type(values) is list and len(values) >= minimum)
            for item in values:
                if role == "desec":
                    require(canonical_uuid(item) and int(item.replace("-", ""), 16) != 0)
                else:
                    identifier(item, 32 if role == "cloudflare" else 64)
                reserve(item)

        exact(bundles, "enrollment rollback")
        for role in ("enrollment", "rollback"):
            bundle = bundles[role]
            exact(bundle, "cloudflare desec recovery_pin vault grants custody")
            anchors = inventory["expected"][role]
            exact(anchors, "ids grants custody")
            custody(bundle["custody"], anchors["custody"], reserve)
            ids = anchors["ids"]
            exact(ids, "cloudflare desec recovery")
            require(cloudflare(bundle["cloudflare"], now, end) == ids["cloudflare"])
            require(bundle["cloudflare"]["expires_on"] is not None)
            require(bundle["desec"]["metadata"]["max_age"] is not None)
            require(desec(bundle["desec"], now, end) == ids["desec"])
            for policy in bundle["desec"]["policies"]:
                require(int(policy["id"].replace("-", ""), 16) != 0)
                reserve(policy["id"])
            require(bundle["recovery_pin"] == ids["recovery"])
            for item in ids.values():
                reserve(item)
            grants = bundle["grants"]
            require(type(grants) is dict and set(grants) == SINKS and grants == anchors["grants"])
            require(grants["recovery"] == reviewed_vault(role, bundle["vault"], ids["recovery"]))
            for item in grants.values():
                reserve(identifier(item))
        return {"metadata_consistent": True, "maintenance_authorized": False,
                "write_authorized": False}
    except (KeyError, ValueError, TypeError, ArithmeticError, AttributeError, IndexError):
        raise ValueError("HOLD provider scope, lifetime or credential isolation") from None


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def check_input(data, now):
    require(0 < len(data) <= MAX_RESPONSE_BYTES)
    evidence = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    exact(evidence, "through inventory bundles")
    return review(now=now, **evidence)


if __name__ == "__main__":
    try:
        check_input(sys.stdin.buffer.read(MAX_RESPONSE_BYTES + 1), datetime.now(timezone.utc))
    except (ValueError, OSError, RecursionError):
        sys.exit("HOLD invalid or incomplete rollback metadata")
    print("Metadata consistent. Live capability unverified. No maintenance or write authorized.")
