"""Scope Bunny START/STOP writes to tagged Cloudflare apex A and AAAA records."""
from __future__ import annotations

import re
from dataclasses import dataclass

from apex_ipv4 import verify_publication
import bunny_watch as watcher
from controller import ControllerError
from dual_controller import CFError, TTL, safe_cf_replace


COMMENTS = {"A": "IPv4 apex redirect via Bunny", "AAAA": "IPv6 apex redirect via Bunny"}
ISSUE_ID = 6850530419


def read_control(http, token):
    url = watcher.chat.API + "/issues/25"
    data = watcher.read_json(http, url, headers={"Authorization": "Bearer " + token})
    if (isinstance(data, dict) and data.get("id") == ISSUE_ID and data.get("number") == 25
            and "pull_request" not in data and data.get("state") in {"open", "closed"}):
        return data["state"]
    return None


def snapshot(api):
    records = {}
    for row in api.list_name(watcher.APEX):
        rrtype = row.get("type")
        if rrtype not in COMMENTS:
            continue
        address = watcher.public_ip(row.get("content"), watcher.FAMILIES[rrtype])
        identifier = row.get("id")
        if (address is None or address in records or not isinstance(identifier, str)
                or not re.fullmatch(r"[0-9a-f]{32}", identifier)):
            raise CFError("BUNNY_CF_INVALID_APEX")
        owned = row.get("comment") == COMMENTS[rrtype]
        if owned and (row.get("proxied") is not False or row.get("ttl") != TTL):
            raise CFError("BUNNY_CF_INVALID_OWNED_RECORD")
        records[address] = (rrtype, identifier, owned)
    return records


@dataclass(frozen=True)
class Publication:
    owned: frozenset
    baseline: dict


@dataclass(frozen=True)
class ApexSnapshot:
    rows: dict

    @property
    def owned(self):
        return frozenset(ip for ip, (_, _, owned) in self.rows.items() if owned)

    @property
    def baseline(self):
        return {ip: row for ip, row in self.rows.items() if not row[2]}

    def matches(self, desired):
        return self.owned == desired.owned and self.baseline == desired.baseline


class BunnyCloudflare:
    def __init__(self, api):
        self.api = api

    def snapshot(self):
        return ApexSnapshot(snapshot(self.api))

    def replace(self, initial, desired, *, guard):
        if self.snapshot() != initial or not guard():
            raise CFError("BUNNY_CF_CONCURRENT_CHANGE")
        posts, deletes = [], []
        for ip in sorted(desired.owned - initial.owned):
            rrtype = "A" if ":" not in ip else "AAAA"
            posts.append({"name": watcher.APEX, "type": rrtype, "content": ip,
                          "ttl": TTL, "proxied": False, "comment": COMMENTS[rrtype]})
        for ip in sorted(initial.owned - desired.owned):
            deletes.append({"id": initial.rows[ip][1]})
        self.api.request("POST", payload={"posts": posts, "deletes": deletes})
        try:
            verified = self.snapshot().matches(desired)
        except ControllerError as exc:
            raise CFError("BUNNY_CF_PUBLICATION_UNCONFIRMED", uncertain=True) from exc
        if not verified:
            raise CFError("BUNNY_CF_PUBLICATION_UNCONFIRMED", uncertain=True)
        return True


def reconcile(api, desired, control, read_state, *, verify_mirror=verify_publication, initial=None):
    if control not in {"open", "closed"}:
        raise CFError("BUNNY_CONTROL_UNCONFIRMED")
    if control == "closed":
        desired = {rrtype: [] for rrtype in COMMENTS}
    if not desired:
        return []
    provider = BunnyCloudflare(api)
    initial = provider.snapshot() if initial is None else initial
    pending = set(initial.owned)
    for rrtype, values in desired.items():
        if rrtype not in COMMENTS:
            raise CFError("BUNNY_CF_SCOPE_GUARD")
        wanted = set(values)
        if any(watcher.public_ip(ip, watcher.FAMILIES[rrtype]) != ip for ip in wanted):
            raise CFError("BUNNY_CF_SCOPE_GUARD")
        full = {ip for ip, (kind, _, _) in initial.rows.items() if kind == rrtype}
        current = full & initial.owned
        if wanted & initial.baseline.keys():
            raise CFError("BUNNY_CF_ADDRESS_OWNED_ELSEWHERE")
        if missing := wanted - current:
            if len(full) + len(missing) > 32:
                raise CFError("BUNNY_CF_RRSET_LIMIT")
            pending.update(missing)
        elif current - wanted and (control == "closed" or verify_mirror(tuple(sorted(full)), rrtype=rrtype)):
            # Require the same complete signed overlap at both DNS providers before retirement.
            pending.difference_update(current - wanted)
    if pending == initial.owned:
        return []
    target = Publication(frozenset(pending), initial.baseline)
    safe_cf_replace(provider, initial, target, lambda: read_state() == control)
    return [*(f"added {ip}" for ip in sorted(pending - initial.owned)),
            *(f"removed {ip}" for ip in sorted(initial.owned - pending))]
