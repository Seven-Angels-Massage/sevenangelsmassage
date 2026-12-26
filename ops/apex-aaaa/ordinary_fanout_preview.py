"""Offline model of independent ordinary recovery and deSEC mirror targets.

Not wired to a workflow or HTTP service. The caller must establish verified
active #32 state and previous ordinary ownership independently of the
recovery inventory. This module creates no network client or mutations.
"""
from dataclasses import dataclass

import apex_switch
import controller as dns
import ordinary_apex as ordinary
import ordinary_state


@dataclass(frozen=True)
class FanoutPreview:
    recovery_records: list
    desec_targets: dict
    retired_ordinary: tuple


def plan_active(rows, snapshots, *, verified_ordinary_ownership, active_confirmed):
    """Plan both sinks from one complete Cloudflare listing.

    Prior ownership is used only to safely identify removals; it never
    determines which addresses to restore while #32 START is active.
    'active_confirmed' denotes an independent verified switch completion,
    not an open issue alone. Without either proof, fail closed.
    """
    if active_confirmed is not True or verified_ordinary_ownership is None:
        raise dns.ControllerError("Active ordinary state or removal ownership unverified")
    if set(snapshots) != set(apex_switch.VALIDATE):
        raise dns.ControllerError("Both deSEC snapshots are required")
    if not ordinary.PROTECTED_ADDRESSES.issubset(rows) or not ordinary.PROTECTED_ADDRESSES.issubset(
            snapshots["A"].records if snapshots["A"] else ()):
        raise dns.ControllerError("Protected Netlify address is missing")

    source = ordinary_state.validate([row for _, row in ordinary.ordinary(rows).values()])
    owned = ordinary_state.validate(verified_ordinary_ownership)
    # A previously ordinary value now present as a managed/protected CF
    # record is not a deletion. Unknown deSEC-only addresses are retained.
    retired = {row["content"] for row in owned} - set(rows)
    targets = {}
    for kind, validate in apex_switch.VALIDATE.items():
        current = set(snapshots[kind].records if snapshots[kind] else ())
        incoming = {row["content"] for row in source if row["type"] == kind}
        targets[kind] = validate(sorted((current - retired) | incoming))
    return FanoutPreview(source, targets, tuple(sorted(retired)))
