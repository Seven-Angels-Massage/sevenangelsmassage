"""Offline Northflank qualification, not a writer or an ingress handler.

Use authenticated synthetic events, supplied issue/history readers and
captured snapshots to exercise the existing planner and STOP priority gate.
A preview NEVER establishes writer ownership or permission to apply a plan.
"""
from dataclasses import dataclass
import json

import apex_priority
import apex_switch
import chat_notify
import controller
import warm_shadow


@dataclass(frozen=True)
class Preview:
    status: str
    plan: apex_switch.Plan | None = None


def preview_event(secret, headers, body, received, *, read_issue, read_runs,
                  rows, snapshots, journal=None, desired=None, history=()):
    """Reject unverifiable events; calculate a plan without making any writes.

    Readers must return independently verified, immutable issue identities
    and complete GitHub history; this offline module supplies no API client.
    Rechecking priority after planning catches observed revisions changing
    during planning, but cannot close a future mutation's race window.
    """
    status, evidence = warm_shadow.event_evidence(secret, headers, body, received)
    if status != 204:
        return Preview("rejected")
    if evidence is None:
        return Preview("ignored")
    payload = json.loads(body)["issue"]
    number = evidence["issue"]
    expected = "closed" if evidence["action"] == "closed" else "open"
    try:
        timestamp = chat_notify.parsed_time(
            payload["closed_at"] if expected == "closed" else payload["updated_at"])
        event = (number, expected, payload["closed_at"], timestamp)
        apex_priority.check_priority(read_issue, read_runs, event)
        state = read_issue(number)
        # START revision is checked by timestamp; STOP by the exact closure.
        if (state.state != expected or
                (expected == "closed" and state.closed_at != event[2]) or
                (expected == "open" and chat_notify.parsed_time(state.updated_at) != timestamp)):
            return Preview("held")
        plan = apex_switch.plan_switch(number, state, rows, snapshots,
                                        journal=journal, desired=desired, history=history)
        apex_priority.check_priority(read_issue, read_runs, event)
    except (controller.ControllerError, chat_notify.NotificationError,
            AttributeError, KeyError, OSError, TypeError, ValueError):
        return Preview("held")
    return Preview("preview", plan)
