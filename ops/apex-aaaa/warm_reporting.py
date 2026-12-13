"""Project an authenticated durable switch completion into existing reports.

No notification transport, persistent outbox, DNS writer or service listener.
A caller must persist the exact epoch-keyed receipt before accepting new work
and independently verify the current target/revision before any notification.
"""

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone

import apex_switch
import chat_notify as chat
import controller as dns
from switch_receipt import make_receipt, validate_receipt
from publication_watch import watch
from warm_provider_adapters import digest, require


@dataclass(frozen=True)
class Work:
    epoch: int
    control: dict
    receipt: dict
    targets: dict
    publication: bool


def capture(status, *, prior_epoch, control, number, state, now=None):
    """Never infer success from an API call or stale 'last' journal alone."""
    now = now or datetime.now(timezone.utc)
    a = status["last"]
    issue = str(number)
    mode = "START" if state.state == "open" else "STOP"
    require(type(prior_epoch) is int and number in (4, 25, 32)
            and state.state in ("open", "closed")
            and status["active"] is None and status["observed"] == control
            and status["applied"][issue] == control[issue]
            and a["outcome"] == "verified" and a["kind"] == "switch"
            and a["issue"] == issue and a["mode"] == mode
            and a["control"] == control and a["actor"] == status["owner"]
            and type(a["epoch"]) is int and prior_epoch < a["epoch"] < status["epoch"]
            and control[issue] == {"revision": state.updated_at, "mode": mode},
            "No matching verified switch completion")
    plan, stages = a["plan"], a["stages"]
    expected_stages = {"cloudflare", "desec"} | ({"recovery"} if number == 32 else set())
    journal = plan["journal"]
    require(set(stages) == set(plan["targets"]) == set(journal["targets"]) == expected_stages
            and all(value == "verified" for value in stages.values())
            and digest(journal["before"]) == plan["source"]
            and all(digest(journal["targets"][name]) == plan["targets"][name] for name in stages),
            "Exact journal/readback digest mismatch")

    def cf(rows):
        return {kind: list(validate(sorted(ip for ip, row in rows.items() if row["type"] == kind)))
                for kind, validate in apex_switch.VALIDATE.items()}

    def ds(pair):
        return {kind: list(validate(pair[kind]["records"] if pair[kind] else []))
                for kind, validate in apex_switch.VALIDATE.items()}

    targets = {"cloudflare": cf(journal["targets"]["cloudflare"]), "desec": ds(journal["targets"]["desec"])}
    previous = {"cloudflare": cf({ip: entry[1] for ip, entry in journal["before"].items()}),
                "desec": ds(journal["initial"])}
    event = chat.parsed_time(state.closed_at if mode == "STOP" else state.updated_at)
    seconds = (now - event).total_seconds()
    require(seconds >= 0, "Invalid event completion time")
    receipt = make_receipt(targets, previous, number, state.state, event, seconds)
    normalized = validate_receipt(receipt, (number, state.state, state, event), apex_switch.VALIDATE)
    return Work(a["epoch"], deepcopy(control), receipt, normalized, number != 32)


def observe_publication(work, *, still_current, emit, elapsed, target_status,
                        authoritative=apex_switch.authoritative, **options):
    """Invoke from a separate qualified reporting executor, not the writer.

    Ordinary completion has no publication gate. Managed foreground is
    signed Hazel/Nick; the existing bounded observer continues both deSEC
    authorities in the background. Delivery/persistence is the caller's job.
    """
    if not work.publication:
        return "api-only"
    if not still_current():
        return "superseded"

    def probe(*, full):
        return authoritative(work.targets, full=full, cloudflare_only=not full,
                             background_sample=full)

    return watch(probe, still_current, emit, elapsed=elapsed,
                 target_status=target_status, foreground_stage="cloudflare",
                 fast_until=30, **options)
