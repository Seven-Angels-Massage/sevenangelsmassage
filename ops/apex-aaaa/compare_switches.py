"""Offline timing comparison only. No network calls or control authority.

Supply two independently authenticated batches of completed switch receipts.
This checks comparability, not provenance or permission to perform a switch.
"""
import math
from datetime import timedelta

import apex_switch
import chat_notify as chat
from switch_receipt import validate_receipt, FAMILIES, PROVIDERS, PROTECTED

CASES = tuple((issue, mode) for issue in (32, 4, 25) for mode in ("STOP", "START"))


def require(condition):
    if not condition:
        raise ValueError("Comparison held: incomplete or unmatched switch evidence")


def compare(samples):
    """Accept one sequential six-operation cycle per controller, incumbent first."""
    require(type(samples) is list and len(samples) == 2 * len(CASES))
    previous_end = baseline = current = None
    results = {}
    for index, row in enumerate(samples):
        actor = "actions" if index < len(CASES) else "northflank"
        issue, mode = CASES[index % len(CASES)]
        require(type(row) is dict and set(row) == {"actor", "event_at", "receipt", "cloudflare_seconds"}
                and row["actor"] == actor)
        at = chat.parsed_time(row["event_at"])
        require(row["event_at"] == chat.stamp(at) and (previous_end is None or at > previous_end))
        receipt = row["receipt"]
        target = validate_receipt(receipt, (issue, "open" if mode == "START" else "closed", None, at),
                                  apex_switch.VALIDATE)
        require(type(receipt["operation"]["issue"]) is int)
        api = receipt["operation"]["api_verified_seconds"]
        foreground = row["cloudflare_seconds"]
        if issue == 32:
            require(foreground is None)
            foreground = api
        else:
            require(type(foreground) in (float, int) and math.isfinite(foreground) and foreground >= api)
        previous_end = at + timedelta(seconds=foreground)
        before, after = {}, {}
        for provider in PROVIDERS:
            changed = False
            for kind in FAMILIES:
                delta = receipt["changes"][provider][kind]
                removed, added = (set(apex_switch.VALIDATE[kind](delta[k])) for k in ("removed", "added"))
                require(not (added if mode == "STOP" else removed))
                require(PROTECTED not in removed | added)
                after[provider, kind] = set(target[provider][kind])
                before[provider, kind] = after[provider, kind] - added | removed
                changed |= bool(added or removed)
            require(changed)
        if baseline is None:
            baseline = before
        else:
            require(before == current)
        current = after
        if mode == "START":
            require(current == baseline)
        key = (issue, mode)
        if actor == "actions":
            results[key] = (api, foreground, after)
        else:
            ref_api, ref_fg, ref_after = results[key]
            require(after == ref_after)
            results[key] = dict(issue=issue, mode=mode, actions_api=ref_api, northflank_api=api,
                                actions_foreground=ref_fg, northflank_foreground=foreground,
                                seconds_saved=round(ref_fg - foreground, 3),
                                northflank_under_10s=foreground < 10)
    return list(results.values())
