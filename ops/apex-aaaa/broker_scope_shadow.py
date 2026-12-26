"""Offline broker scope compiler: fixed destination, no raw client HTTP.

Inputs are obtained and validated by the private broker, NOT accepted from a
writer's request body. This enforces resource scope, not the managed discovery
or group eligibility policy; an independent planner must still approve target,
current control, ownership and source before claim. No transport or credentials.
"""
import base64
import re

import apex_switch
import dual_controller
import ordinary_apex as ordinary
import ordinary_state
from desec_atomic import BULK_URL
from warm_provider_adapters import digest, require


class BrokerInventory(ordinary_state.Store):
    """Private broker only. No fallback to the website or emergency ledger."""
    branch = "main"
    url = ("https://api.github.com/repos/Seven-Angels-Massage/"
           "sam-apex-recovery/contents/ordinary-apex-state.json")


def _check_target(value, expected):
    require(isinstance(expected, str) and digest(value) == expected,
            "Broker target differs from exact reservation")


def cloudflare(before, target, expected, *, source):
    """Derive deletes solely from a trusted fresh complete apex listing."""
    _check_target(target, expected)
    before = ordinary.inventory_rows(before)
    require(digest(before) == source, "Cloudflare source changed since reservation")
    require(isinstance(target, dict) and ordinary.PROTECTED_ADDRESSES.issubset(target) and
            all(target[ip] == before[ip][1] for ip in ordinary.PROTECTED_ADDRESSES),
            "Protected Cloudflare record changed")
    for ip, row in target.items():
        require(isinstance(row, dict) and ordinary.record(row) == row and row["content"] == ip,
                "Invalid apex record")
    for ip in before.keys() & target.keys():
        require(target[ip] == before[ip][1], "Unexpected metadata change")
    for kind, validate in apex_switch.VALIDATE.items():
        validate(sorted(ip for ip, row in target.items() if row["type"] == kind))
    batch = {"deletes": [{"id": before[ip][0]} for ip in sorted(before.keys() - target.keys())],
             "posts": [target[ip] for ip in sorted(target.keys() - before.keys())]}
    count = sum(map(len, batch.values()))
    require(count <= 200, "Cloudflare Free batch limit")
    return None if not count else ("POST", dual_controller.CF_URL + "/batch",
                                   {k: v for k, v in batch.items() if v})


def desec(before, target, expected, *, initial):
    """Only normalized apex A/AAAA, with protected A retained."""
    _check_target(target, expected)
    require(before == initial, "deSEC source changed since reservation")
    require(isinstance(before, dict) and isinstance(target, dict) and
            set(before) == set(target) == {"A", "AAAA"}, "Both families required")
    require(before["A"] is not None and target["A"] is not None and
            ordinary.PROTECTED_ADDRESSES.issubset(before["A"]["records"]) and
            ordinary.PROTECTED_ADDRESSES.issubset(target["A"]["records"]), "Protected deSEC record missing")
    changes = []
    for kind, validate in apex_switch.VALIDATE.items():
        value = target[kind]
        if value is not None:
            require(isinstance(value, dict) and set(value) == {"ttl", "records"} and
                    type(value["ttl"]) is int and value["ttl"] == apex_switch.TTL and
                    isinstance(value["records"], list) and bool(value["records"]) and
                    list(validate(value["records"])) == value["records"], "Invalid apex RRset")
        if before[kind] != value:
            changes.append({"subname": "", "type": kind, "records": []} if value is None else
                           {"subname": "", "type": kind, **value})
    return ("PATCH", BULK_URL, changes) if changes else None


def recovery(before, revision, target, expected, *, previous_digest, expected_revision=None):
    """Fixed recovery repository/path/branch; CAS revision from broker GET."""
    _check_target(target, expected)
    require(digest(before) == previous_digest and
            (expected_revision is None or revision == expected_revision),
            "Recovery source changed since reservation")
    require(isinstance(revision, str) and re.fullmatch(r"[a-f0-9]{40}", revision),
            "Verified blob revision required")
    require(ordinary_state.validate_state(before) == before and
            ordinary_state.validate_state(target) == target, "Invalid normalized recovery state")
    if before == target:
        return None
    return ("PUT", BrokerInventory.url, {
        "message": ordinary_state.Store.message,
        "branch": BrokerInventory.branch,
        "sha": revision,
        "content": base64.b64encode(ordinary_state.encode(target)).decode("ascii"),
    })
