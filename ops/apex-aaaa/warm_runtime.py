"""Draft event/scheduled dispatcher for the reserved apex adapters.

No server, scheduler, credential loading, network client, automatic takeover,
or production entry point. Only the enrolled writer may apply a plan. Webhooks
are authenticated wake-up hints; a fresh complete issue vector is authoritative.
The caller must still qualify managed checkpoint persistence, the reporting
executor, remote settlement and provider-side exclusive fencing.
"""
from dataclasses import dataclass
from threading import Lock
from time import monotonic

import chat_notify
import controller as dns
import warm_admission
import warm_shadow
import warm_reporting
import warm_routine
import warm_probe
import parallel_witness as rc2


@dataclass(frozen=True)
class Outcome:
    status: str
    issue: int | None = None
    mode: str | None = None
    elapsed: float = 0.0
    report: warm_reporting.Work | None = None
    cycle: dict | None = None
    held_families: tuple[str, ...] = ()


class Runtime:
    def __init__(self, *, actor, rpc, read_states, reserved, discover_managed,
                 managed_history, managed_plan=None, clock=monotonic, controlled_discover=None, witnesses=None):
        if actor not in ("actions", "northflank"):
            raise dns.ControllerError("Unknown writer identity")
        self.actor, self.rpc, self.read_states = actor, rpc, read_states
        self.reserved, self.discover_managed = reserved, discover_managed
        self.managed_history, self.clock = managed_history, clock
        self.managed_plan = managed_plan
        self.controlled_discover = controlled_discover
        # Explicit draft composition only. Never let a legacy Manila planner
        # silently become the foreground scheduler in the RC2 profile.
        if witnesses is not None:
            rc2.require(witnesses.actor == actor and not isinstance(managed_plan, warm_routine.ManagedPlanner))
        self.witnesses = witnesses
        self.automatic = rc2.Automatic(clock)
        self._lock = Lock()

    def _grant(self, issue, control, epoch):
        entry = control[str(issue)]
        grant = self.witnesses.current(issue)
        rc2.require(type(grant) is rc2.Grant and grant.owner == self.actor and
                    grant.issue == issue and grant.epoch == epoch and not grant.emergency and
                    entry == {"mode": "START", "revision": grant.revision})
        self.witnesses.check(grant)
        return grant

    def _recheck(self, grants, control, epoch):
        status = self.rpc({"op":"status"})
        rc2.require(status["owner"] == self.actor and status["active"] is None
                    and status["epoch"] == epoch and status["observed"] == control
                    and warm_admission.validated_vector(self.read_states()) == control)
        for grant in grants:
            self.witnesses.check(grant)

    def _fresh(self, grants, control, epoch, start):
        self._recheck(grants, control, epoch)
        rc2.require(0 <= self.witnesses.clock() - start < self.witnesses.timeout)

    def wake(self, secret, headers, body, received):
        if not isinstance(secret, bytes) or len(secret) < 32:
            return Outcome("rejected-event")
        status, evidence = warm_shadow.event_evidence(secret, headers, body, received)
        if status != 204:
            return Outcome("rejected-event")
        if evidence is None:
            return Outcome("ignored-event")
        # Delivery need not be the newest event, nor carry trusted state.
        # Duplicate deliveries are harmless after durable applied revision.
        return self.tick(scheduled=False)

    def tick(self, *, scheduled=True, requested=None, routine_only=False):
        began = self.clock()
        if not self._lock.acquire(blocking=False):
            return Outcome("busy")
        try:
            def result(status, issue=None, mode=None):
                return Outcome(status, issue, mode, self.clock()-began)

            def verified_cycle(status, proposal):
                # Capture exact durable proof while still holding the runtime
                # lock. Heartbeat admission independently rechecks it.
                value = self.managed_plan.durable.rpc({"op":"checkpoint-get"})
                cp = value["checkpoint"]
                proof = {"epoch":value["epoch"],"control":value["control"],
                         "generation":cp["generation"],"saved_at":cp["savedAt"]}
                return Outcome(status, elapsed=self.clock()-began, cycle=proof,
                               held_families=proposal.held_families)

            states = self.read_states()
            control = warm_admission.validated_vector(states)
            status = self.rpc({"op":"status"})
            if self.witnesses is not None and (status["owner"] != self.actor or status["active"] is not None):
                self.automatic.reset()
            if status["owner"] != self.actor:
                # Secondary can observe but cannot reserve or start discovery.
                return result("standby")
            if status["active"] is not None:
                return result("held-unsettled")
            self.rpc({"op":"observe","control":control})
            pending = [number for number in states if control[str(number)] != status["applied"][str(number)]]
            if pending and self.witnesses is not None:
                self.automatic.reset()
            if pending and (routine_only or getattr(self.managed_plan, "followup", False) is True):
                return result("switch-pending")
            if requested is not None:
                # A signed Actions request may only complete its own event.
                # Re-read after waiting, before any discovery or reservation.
                n, expected, _, stamp = requested
                state = states[n]
                if (state.state != expected or
                        chat_notify.parsed_time(state.closed_at or state.updated_at) != stamp):
                    return result("stale-event", n)
                if n not in pending:
                    return result("idle", n)
                if expected == "open" and any(control[str(k)]["mode"] == "STOP" for k in pending):
                    return result("stop-pending", n)
                pending = [n]
            if not pending:
                if not scheduled:
                    return result("idle")
                ordinary_complete = False
                # Only this tick may reuse an unchanged apex inventory. A
                # switch, changed ordinary records or failure never publishes one.
                samples = []
                if control["32"]["mode"] == "START":
                    opts = ({"on_unchanged": samples.append}
                            if isinstance(self.managed_plan, warm_routine.ManagedPlanner)
                            and self.managed_plan.providers is self.reserved.providers else {})
                    _, complete = self.reserved.ordinary_normal(**opts)
                    if not complete:
                        return result("held-unsettled", 32)
                    ordinary_complete = True
                if self.managed_plan is not None:
                    # The read-only qualified planner owns eligibility and the
                    # normal no-change checkpoint. Do not call START discovery.
                    current = warm_admission.validated_vector(self.read_states())
                    self.rpc({"op":"observe","control":current})
                    if current != control:
                        return result("superseded")
                    if self.witnesses is not None:
                        self._recheck((), control, status["epoch"])
                        for n in (4, 25):
                            if control[str(n)]["mode"] == "START":
                                self._grant(n, control, status["epoch"])
                    opts = {}
                    proposal = (self.managed_plan(control, inventory_sample=samples[0])
                                if samples else self.managed_plan(control))
                    if self.witnesses is not None:
                        if proposal is not None:
                            rc2.require(isinstance(proposal, warm_routine.Prepared) and
                                        proposal.epoch == status["epoch"] and proposal.control == control
                                        and proposal.durable is not None)
                        if proposal is None or proposal.plan is None:
                            self.automatic.reset()
                        else:
                            work = [(self._grant(n, control, proposal.epoch), pair)
                                    for n, pair in rc2.changes(proposal)]
                            for n in set(self.automatic.progress) - {g.issue for g, _ in work}:
                                del self.automatic.progress[n]
                            ready = [self.automatic.ready(g.issue, (g, control, pair, proposal.before,
                                      proposal.initial, proposal.plan, proposal.direct_sources, proposal.followup)) for g, pair in work]
                            if not all(ready):
                                return result("held-stability")
                            self.automatic.reset()
                            started = self.witnesses.clock()
                            for grant, pair in work:
                                supplement = {}
                                if proposal.followup:
                                    rc2.require(grant.issue==25 and not grant.emergency)
                                    supplement["followup"]=proposal.direct_sources[25]
                                observed = self.witnesses.qualify(grant, expected=pair, retained=proposal.before,
                                                                  **supplement)
                                if proposal.direct_sources is not None:
                                    rc2.require(observed == proposal.direct_sources[grant.issue])
                            self._recheck([g for g, _ in work], control, proposal.epoch)
                            def latest_grant():
                                self._fresh([g for g, _ in work], control, proposal.epoch, started)
                                if proposal.valid_until is not None:
                                    rc2.require(self.witnesses.clock() < proposal.valid_until)
                            opts["check_grant"] = latest_grant
                    if proposal is not None:
                        before, initial, plan = proposal
                        if isinstance(proposal,warm_routine.Prepared) and proposal.durable is not None:
                            if plan is None:
                                self.managed_plan.durable.save_nochange(proposal,control)
                                return verified_cycle("routine-checkpoint-verified", proposal)
                            opts.update(routine_checkpoint=proposal.durable, expected_epoch=proposal.epoch)
                        _, complete = self.reserved.managed_normal(
                            before, initial, plan, expected_control=control, **opts)
                        if complete and opts:
                            return verified_cycle("routine-verified", proposal)
                        return result("routine-verified" if complete else "held-unsettled")
                return result("ordinary-verified", 32) if ordinary_complete else result("idle")
            # STOPs never invoke expensive managed DNS/HTTPS discovery and
            # always go first even if a START was the webhook wake-up.
            number = min(pending, key=lambda n: (control[str(n)]["mode"] != "STOP",
                                                control[str(n)]["revision"], n))
            mode = control[str(number)]["mode"]
            desired, history, grant = None, (), None
            if number in (4, 25):
                history = self.managed_history(number)
                if mode == "START":
                    if self.witnesses is not None:
                        grant = self._grant(number, control, status["epoch"])
                        self._recheck([grant], control, status["epoch"])
                        started = self.witnesses.clock()
                        desired = self.witnesses.qualify(grant)
                    elif (number==25 and isinstance(self.managed_plan,warm_routine.ManagedPlanner)
                            and self.managed_plan.durable is not None):
                        desired = self.managed_plan.start_bunny(control)
                    else:
                        desired = (self.controlled_discover(number, control) if self.controlled_discover is not None
                                   else self.discover_managed(number))
                    if not isinstance(desired, dict) or set(desired) != {"A", "AAAA"} or not all(desired.values()):
                        return result("held-eligibility", number, mode)
            current = warm_admission.validated_vector(self.read_states())
            self.rpc({"op":"observe","control":current})
            if current != control:
                return result("superseded", number, mode)
            # Reserved.switch performs independent state/source checks and
            # one-shot admitted provider stages; ambiguous writes hold.
            options = {}
            if grant is not None:
                self._recheck([grant], control, grant.epoch)
                options = {"expected_epoch":grant.epoch, "check_grant":lambda: self._fresh(
                    [grant], control, grant.epoch, started)}
            _, complete = self.reserved.switch(number, states[number], desired=desired, history=history, **options)
            if not complete:
                return result("held-unsettled", number, mode)
            # Extract the exact epoch receipt before releasing this runtime's
            # lock; a later operation must not cause a stale "last" report.
            # Candidate writer DO also persists the exact report atomically;
            # this preview is not the durable delivery source.
            try:
                work = warm_reporting.capture(self.rpc({"op":"status"}), prior_epoch=status["epoch"],
                                              control=control, number=number, state=states[number])
            except (dns.ControllerError, KeyError, TypeError, ValueError, OSError):
                return result("api-verified-report-held", number, mode)
            return Outcome("api-verified", number, mode, self.clock()-began, work)
        except warm_probe.Superseded:
            self.automatic.reset()
            return Outcome("discovery-superseded", elapsed=self.clock()-began)
        except (dns.ControllerError, KeyError, TypeError, ValueError, OSError):
            self.automatic.reset()
            return Outcome("held", elapsed=self.clock()-began)
        finally:
            self._lock.release()
