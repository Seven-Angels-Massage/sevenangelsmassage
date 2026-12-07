"""Scope Bunny START/STOP writes to tagged Cloudflare apex A and AAAA records."""
from __future__ import annotations

import re

import bunny_watch as watcher
from dual_controller import CFError, Cloudflare, TTL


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


def reconcile(api, desired, control, read_state):
    if control not in {"open", "closed"}:
        raise CFError("BUNNY_CONTROL_UNCONFIRMED")
    if control == "closed":
        desired = {rrtype: [] for rrtype in COMMENTS}
    if not desired:
        return []
    initial = snapshot(api)
    posts, deletes, added, removed = [], [], [], []
    for rrtype, values in desired.items():
        if rrtype not in COMMENTS or (control == "open" and not values):
            raise CFError("BUNNY_CF_SCOPE_GUARD")
        wanted = set(values)
        if any(watcher.public_ip(ip, watcher.FAMILIES[rrtype]) != ip for ip in wanted):
            raise CFError("BUNNY_CF_SCOPE_GUARD")
        current = {ip for ip, (kind, _, owned) in initial.items() if kind == rrtype and owned}
        if any(ip in initial and ip not in current for ip in wanted):
            raise CFError("BUNNY_CF_ADDRESS_OWNED_ELSEWHERE")
        if missing := wanted - current:
            # Publish and confirm replacements before removing old records on a later run.
            if sum(kind == rrtype for kind, _, _ in initial.values()) + len(missing) > 32:
                raise CFError("BUNNY_CF_RRSET_LIMIT")
            for ip in sorted(missing):
                posts.append({"name": watcher.APEX, "type": rrtype, "content": ip,
                              "ttl": TTL, "proxied": False, "comment": COMMENTS[rrtype]})
                added.append(ip)
        else:
            for ip in sorted(current - wanted):
                deletes.append({"id": initial[ip][1]})
                removed.append(ip)
    if not (posts or deletes):
        return []
    if snapshot(api) != initial or read_state() != control:
        raise CFError("BUNNY_CF_CONCURRENT_CHANGE")
    api.request("POST", payload={"posts": posts, "deletes": deletes})
    after = snapshot(api)
    expected = set(initial) | set(added)
    expected.difference_update(removed)
    if set(after) != expected or any(not after[ip][2] for ip in added):
        raise CFError("BUNNY_CF_PUBLICATION_UNCONFIRMED")
    return [*(f"added {ip}" for ip in added), *(f"removed {ip}" for ip in removed)]


def update(desired, cf_token, github_token):
    def read_state():
        return read_control(watcher.chat.Http(), github_token)

    state = read_state()
    api = Cloudflare(cf_token)
    return reconcile(api, desired, state, read_state), state
