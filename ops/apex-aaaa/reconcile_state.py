#!/usr/bin/env python3
"""Sanitized durable reconciliation state. Separate from Chat's pending-event queue."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import controller as c
import chat_notify as n

ARTIFACT_NAME = "apex-aaaa-reconcile-state-v1"
OWNERSHIP_ARTIFACT_NAME = "apex-aaaa-reconcile-ownership-v1"
TTL = 60
SOURCE_NAME = n.MANAGED_SOURCE
FALLBACK_MAX_AGE = timedelta(minutes=15)
REFRESH_AFTER = timedelta(minutes=5)


def empty():
    return {"version": 1, "repository": n.REPOSITORY, "domain": c.DOMAIN,
            "workflow_id": n.WORKFLOW_ID, "ttl": TTL, "source_owner": SOURCE_NAME, "source": None,
            "providers": {"cloudflare": None, "desec": None}, "control": "unknown",
            "endpoints": None, "endpoints_verified_at": None,
            "baseline": None, "desec_managed": None, "known_desec": []}


def normalize_endpoints(values):
    if not isinstance(values, dict) or set(values) != set(c.CF_NS):
        raise n.NotificationError("Invalid reconciliation endpoints")
    result = {}
    for host, addresses in values.items():
        if not isinstance(addresses, (tuple, list)) or not 1 <= len(addresses) <= 12:
            raise n.NotificationError("Invalid reconciliation endpoint count")
        try:
            parsed = [ipaddress.IPv4Address(a) for a in addresses if isinstance(a, str)]
        except ValueError as exc:
            raise n.NotificationError("Invalid reconciliation endpoint") from exc
        if (len(parsed) != len(addresses) or not all(a.is_global and any(a in net for net in c.CF_V4) for a in parsed)):
            raise n.NotificationError("Invalid reconciliation endpoint")
        result[host] = sorted({str(a) for a in parsed})
        if len(result[host]) != len(addresses):
            raise n.NotificationError("Duplicate reconciliation endpoint")
    return result


def validate(saved):
    template = empty()
    # Carry over ownership evidence only. The old TTL cannot verify publication.
    if isinstance(saved, dict) and type(saved.get("ttl")) is int and saved["ttl"] == 900:
        saved = dict(saved, ttl=TTL)
    # Older checkpoints without an owner also require fresh observations.
    ordinary_fields = {"baseline", "desec_managed", "known_desec"}
    if isinstance(saved, dict) and "source_owner" not in saved:
        saved = {**saved, "source_owner": n.LEGACY_MANAGED_SOURCE}
    if isinstance(saved, dict) and set(saved) == set(template) - ordinary_fields:
        managed = saved.get("providers")
        managed = managed.get("desec") if isinstance(managed, dict) else None
        saved = {**saved, "baseline": None, "desec_managed": managed, "known_desec": []}
    if (not isinstance(saved, dict) or set(saved) != set(template)
            or any(saved[k] != template[k] for k in ("version", "repository", "domain", "workflow_id", "ttl"))
            or saved["source_owner"] not in (SOURCE_NAME, n.LEGACY_MANAGED_SOURCE)
            or type(saved["version"]) is not int or type(saved["ttl"]) is not int
            or saved["control"] not in ("open", "closed", "unknown")
            or not isinstance(saved["providers"], dict) or set(saved["providers"]) != {"cloudflare", "desec"}):
        raise n.NotificationError("Invalid reconciliation checkpoint")
    for records in [saved["source"], *saved["providers"].values(), saved["baseline"], saved["desec_managed"]]:
        if records is not None and (not isinstance(records, list) or n.canonical_records(records) != records):
            raise n.NotificationError("Invalid reconciliation IPv6 set")
    known = saved["known_desec"]
    if (not isinstance(known, list)
            or any(not isinstance(ip, str) or n.canonical_records([ip]) != [ip] for ip in known)
            or sorted(set(known)) != known):
        raise n.NotificationError("Invalid known deSEC IPv6 history")
    if saved["providers"]["desec"] is not None and (
            saved["desec_managed"] is None or not set(saved["desec_managed"]) <= set(saved["providers"]["desec"])):
        raise n.NotificationError("Invalid managed deSEC IPv6 checkpoint")
    if saved["endpoints"] is None:
        if saved["endpoints_verified_at"] is not None:
            raise n.NotificationError("Invalid reconciliation endpoint timestamp")
    else:
        if normalize_endpoints(saved["endpoints"]) != saved["endpoints"]:
            raise n.NotificationError("Invalid reconciliation endpoint set")
        n.parsed_time(saved["endpoints_verified_at"])
    if saved["source_owner"] != SOURCE_NAME:
        # Preserve destination and nameserver evidence, but confirm the dedicated source from scratch.
        saved = {**saved, "source_owner": SOURCE_NAME, "source": None}
    return saved


def recent_endpoints(saved, now):
    if saved["endpoints"] is None:
        return None
    age = now - n.parsed_time(saved["endpoints_verified_at"])
    if not timedelta(0) <= age <= FALLBACK_MAX_AGE:
        return None
    return {h: tuple(values) for h, values in saved["endpoints"].items()}


def remember_endpoints(saved, endpoints, now):
    normalized = normalize_endpoints({h: endpoints[h] for h in c.CF_NS})
    old = saved["endpoints_verified_at"]
    if (normalized != saved["endpoints"] or old is None
            or not timedelta(0) <= now - n.parsed_time(old) < REFRESH_AFTER):
        saved["endpoints"] = normalized
        saved["endpoints_verified_at"] = n.stamp(now)


class Store(n.GitHub):
    def __init__(self, token, repository_id, http=None):
        super().__init__(token, repository_id, http, artifact_name=ARTIFACT_NAME, validator=validate)

    def invalidate(self):
        # Serialized workflow, immutable artifacts. Remove every trusted old
        # checkpoint BEFORE any API mutation. If a write or upload is interrupted,
        # a later run must initialize from API state, never trust stale success.
        candidates = self.artifacts()
        if self.listing_truncated or len(candidates) > 20:
            raise n.NotificationError("Reconciliation checkpoint search incomplete")
        for artifact in candidates:
            if self.trusted(artifact):
                status, _, _ = self.http.request("DELETE", n.API + "/actions/artifacts/" + str(artifact["id"]), self.headers)
                if status not in (204, 404):
                    raise n.NotificationError("Reconciliation checkpoint invalidation failed")
        # Verify deletion before authorizing writes; never delete unrelated artifacts.
        remaining = self.artifacts()
        if self.listing_truncated or len(remaining) > 20 or any(self.trusted(a) for a in remaining):
            raise n.NotificationError("Reconciliation checkpoint invalidation unconfirmed")


class OwnershipStore(n.GitHub):
    """Keep verified deSEC ownership independently of reconciliation validity."""

    def __init__(self, token, repository_id, http=None, *, artifact_name=OWNERSHIP_ARTIFACT_NAME, validator=validate):
        super().__init__(token, repository_id, http, artifact_name=artifact_name, validator=validator)

    def restore_records(self):
        saved, _ = self.restore()
        return tuple(saved["providers"]["desec"] or ()) if saved is not None else ()


def unrecognized(addresses, restore_ownership):
    if addresses and restore_ownership is not None:
        try:
            return addresses - set(restore_ownership())
        except n.NotificationError:
            pass
    return addresses


def save(saved, path):
    validate(saved)
    path = Path(path)
    if path.name != "state.json":
        raise n.NotificationError("Invalid reconciliation checkpoint destination")
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name("state.tmp")
    temp.write_text(json.dumps(saved, sort_keys=True) + "\n", encoding="utf-8")
    temp.replace(path)
