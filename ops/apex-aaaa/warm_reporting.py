"""Project an authenticated durable switch completion into existing reports.

No DNS writer or service listener. The candidate coordinator persists exact
completion evidence atomically; delivery requires a fresh target/revision
check, an exclusive durable claim and explicit external acceptance.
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
    return project_completion(a, control=control, number=number, state=state, now=now)


def project_completion(a, *, control, number, state, now):
    issue = str(number)
    mode = "START" if state.state == "open" else "STOP"
    require(number in (4, 25, 32) and a["outcome"] == "verified" and a["kind"] == "switch"
            and a["issue"] == issue and a["mode"] == mode and a["control"] == control
            and type(a["epoch"]) is int and a["epoch"] > 0
            and control[issue] == {"revision": state.updated_at, "mode": mode},
            "Invalid durable report identity")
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


def recover(item):
    """Reconstruct the original receipt after restart, not at recovery time."""
    a = item["completion"]
    stamp = item["completed_at"]
    require(type(stamp) is int and stamp > 0, "Invalid persisted completion time")
    number = int(a["issue"])
    control = a["control"]
    revision = control[a["issue"]]["revision"]
    event = a["plan"]["journal"]["detail"]["event_at"]
    require(chat.parsed_time(event) <= chat.parsed_time(revision), "Event after issue revision")
    mode = a["mode"]
    require(mode in ("START","STOP") and (mode != "START" or event == revision),
            "Invalid switch event")
    state = dns.MaintenanceState("open" if mode == "START" else "closed",
                                 closed_at=event if mode == "STOP" else None, updated_at=revision)
    return project_completion(a, control=control, number=number, state=state,
                              now=datetime.fromtimestamp(stamp / 1000, timezone.utc))


class Delivery:
    """Separate reporting-executor seam; no DNS reservation or retry loop.

    Check target and complete issue vector again immediately before transport.
    A send failure/unknown outcome retains the claim for independent settlement;
    never assume a timed-out webhook was not accepted. Deliver returns True only
    on confirmed external acceptance. No actual webhook configured by this code.
    """
    def __init__(self, rpc, *, current, deliver):
        self.rpc, self.current, self.deliver = rpc, current, deliver

    def pending(self, after=0):
        return tuple(self.rpc({"op":"report-list","after":after})["epochs"])

    def send(self, epoch, stage, seconds=None, operational=False):
        item = self.rpc({"op":"report-get","epoch":epoch})
        work = recover(item)
        require(work.epoch == epoch, "Unexpected durable receipt epoch")
        existing = item["delivery"].get(stage)
        if existing is not None:
            return existing["status"]
        if any(v["status"] == "in-flight" for v in item["delivery"].values()):
            return "held-uncertain"
        if stage not in ("superseded", "target_changed") and not self.current(work):
            return "superseded"
        if seconds is None:
            require(stage == "api", "Missing observed stage timing")
            seconds = work.receipt["operation"]["api_verified_seconds"]
        claim = self.rpc({"op":"report-begin","epoch":epoch,"stage":stage,
                          "seconds":seconds,"operational":operational})
        if stage not in ("superseded", "target_changed") and not self.current(work):
            # Claim remains held. Never send stale success or blindly re-claim.
            return "held-uncertain"
        if self.deliver(work, stage, seconds, operational) is not True:
            return "held-uncertain"
        ack = self.rpc({"op":"report-ack","epoch":epoch,"stage":stage,"claim":claim["claim"]})
        require(ack["status"] == "acknowledged", "Delivery acknowledgement unconfirmed")
        return "acknowledged"


    def process(self, epoch, *, still_current, target_status, now=None, **options):
        """Driver for one durable receipt. Do not run inside the DNS writer lock.

        A live adapter supplies scoped provider reads and the existing Google
        Chat formatter/transport. Publication can be resumed from exact receipt
        age; acknowledged stages are not resent. An uncertain stage stops only
        this reporting job, not START/STOP ownership.
        """
        class Held(Exception):
            pass

        item = self.rpc({"op":"report-get","epoch":epoch})
        work = recover(item)
        require(work.epoch == epoch, "Unexpected durable receipt epoch")
        if any(v["status"] == "in-flight" for v in item["delivery"].values()):
            return "held-uncertain"
        if any(item["delivery"].get(s, {}).get("status") == "acknowledged"
               for s in ("full","escalated","superseded","target_changed")):
            return "finished"
        if self.send(epoch,"api") != "acknowledged":
            return "held"
        if not work.publication:
            return "api-only"
        age = ((now or datetime.now(timezone.utc)) -
               chat.parsed_time(work.receipt["operation"]["event_at"])).total_seconds()
        require(age >= work.receipt["operation"]["api_verified_seconds"], "Invalid report clock")
        def emit(stage, seconds, operational):
            if self.send(epoch,stage,seconds,operational) != "acknowledged":
                raise Held()
        try:
            return observe_publication(work,still_current=still_current,emit=emit,elapsed=age,
                                       target_status=target_status,**options)
        except Held:
            return "held"
