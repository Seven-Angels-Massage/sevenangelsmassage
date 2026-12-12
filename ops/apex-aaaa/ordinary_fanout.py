"""Candidate active-only ordinary fan-out executor; no production transport.

The future caller owns the existing shared atomic apex writer. It must
supply a durable intent/ownership adapter and guarded sink adapters.
Neither sink reads the other as a source. STOP and START retain their
existing recovery fence; this module never runs a transition.
"""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
from typing import Callable

import apex_switch
import chat_notify
import controller as dns
import ordinary_state
from ordinary_fanout_preview import plan_active


@dataclass(frozen=True)
class Intent:
    issue_revision: str
    source_sha256: str
    recovery_records: list
    desec_targets: dict
    retired_ordinary: tuple


@dataclass(frozen=True)
class Outcome:
    recovery: str
    desec: str
    complete: bool


@dataclass(frozen=True)
class Adapters:
    """Explicit future durable and provider boundary contract.

    begin persists the exact intent and keeps prior deletion ownership,
    returning a nonempty reservation only while the exclusive apex fence
    is held. guard independently verifies that reservation, current issue
    revision and captured CF source. record must atomically merge sink
    outcomes without losing peer receipts. finish may release/advance
    ordinary ownership only after both exact readbacks are durably recorded.

    recovery and mirror receive independent targets plus a guard callback.
    They must compare for no-op, recheck guard at each real mutation
    boundary and return verified readback (not an HTTP request status).
    mirror must participate in the shared A+AAAA atomic apex writer, not
    introduce a separate RRset writer.
    """
    begin: Callable
    guard: Callable
    record: Callable
    finish: Callable
    recovery: Callable
    mirror: Callable


def _intent(rows, snapshots, *, revision, verified_ordinary_ownership, active_confirmed):
    # A revision must be a validated, current open issue timestamp. An open
    # issue without independent verified active completion is insufficient.
    chat_notify.parsed_time(revision)
    plan = plan_active(rows, snapshots, verified_ordinary_ownership=verified_ordinary_ownership,
                       active_confirmed=active_confirmed)
    source = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
    return Intent(revision, hashlib.sha256(source).hexdigest(), deepcopy(plan.recovery_records),
                  deepcopy(plan.desec_targets), plan.retired_ordinary)


def _mirror_matches(readback, targets):
    if not isinstance(readback, dict) or set(readback) != set(targets):
        return False
    for kind, addresses in targets.items():
        snap = readback[kind]
        if not addresses:
            if snap is not None:
                return False
        elif (not isinstance(snap, dns.Snapshot) or tuple(snap.records) != tuple(addresses)
              or snap.ttl != apex_switch.TTL):
            return False
    return True


def execute_active(rows, snapshots, *, revision, verified_ordinary_ownership,
                   active_confirmed, adapters):
    """Fan out one validated CF snapshot, with distinct durable receipts.

    This candidate is not a production endpoint. A concrete, independently
    qualified durable adapter is required before wiring it to any workflow.
    An uncertain sink is never retried here, and retirement evidence must
    remain pinned in the durable intent until recovery resolves it.
    """
    intent = _intent(rows, snapshots, revision=revision,
                     verified_ordinary_ownership=verified_ordinary_ownership,
                     active_confirmed=active_confirmed)
    reservation = adapters.begin(deepcopy(intent))
    if not isinstance(reservation, str) or not reservation:
        raise dns.ControllerError("Ordinary fan-out intent was not durably reserved")

    def guard():
        if adapters.guard(reservation, deepcopy(intent)) is not True:
            raise dns.ControllerError("Ordinary fan-out ownership or source changed")

    def sink(which, write, target, matches):
        status = "unconfirmed"
        try:
            guard()
            readback = write(deepcopy(target), guard)
            # A superseded or ambiguous outcome must not be released just
            # because a write was sent or even returned successfully.
            guard()
            if matches(readback, target):
                status = "verified"
        except Exception:  # Any adapter exception is an unconfirmed outcome.
            pass
        try:
            if adapters.record(reservation, which, status) is not True:
                return "unconfirmed"
        except Exception:  # Receipt persistence must also fail closed.
            return "unconfirmed"
        return status

    def recovery_matches(actual, expected):
        return ordinary_state.validate(actual) == expected

    # The two independent sinks start from one immutable plan. No callback
    # can consume the peer's result, and one failure does not cancel the peer.
    with ThreadPoolExecutor(max_workers=2) as pool:
        storage = pool.submit(sink, "recovery", adapters.recovery,
                              intent.recovery_records, recovery_matches)
        mirror = pool.submit(sink, "desec", adapters.mirror,
                             intent.desec_targets, _mirror_matches)
        recovery_status, mirror_status = storage.result(), mirror.result()

    complete = False
    if recovery_status == mirror_status == "verified":
        try:
            guard()
            complete = adapters.finish(reservation, deepcopy(intent)) is True
        except Exception:  # Any adapter exception is an unconfirmed outcome.
            pass
    return Outcome(recovery_status, mirror_status, complete)
