"""Simplified RC2 host assembly. Draft only, no listener or environment wiring.

The normal MTS authenticates the caller and serializes the state.mjs transitions.
It never dispatches provider calls. Independent provider-side exclusion and
signed authoritative publication must be supplied by trusted, pinned adapters.
A host's local journal cannot prove either. Never auto-recover a partial write.
"""
from copy import deepcopy
from threading import Lock
from time import monotonic

import rc2_history
from rc2_planner import FollowupPlanner
from warm_admission import validated_vector
from warm_broker import read_only
from warm_checkpoint import Durable
from warm_provider_adapters import Providers, Reserved, digest, require
from warm_runtime import Outcome, Runtime
from warm_scheduler import Scheduler


class Normal:
    """A single direct profile for both hosts. No broker or legacy fallback.

    mts handles only authenticated normal coordination and shared checkpoints.
    authorize(actor, release, op, exact_plan, command) must independently check
    the owner, one-use grant, scope, current epoch, verified source and expiry
    at each boundary. Real credentials must also enforce exclusion at the sink.
    published receives the exact plan and verified results. It must authenticate
    fresh signed publication or absence before managed completion.
    """
    def __init__(self, local, *, key, mts, authorize, published, cloudflare, bulk,
                 witnesses, managed_history, history_key, followup=None, clock=monotonic, wall=None):
        self.local, self.actor = local, local.actor
        self.key, self.mts = key, mts
        self.authorize, self.published = authorize, published
        require(witnesses.actor == self.actor and callable(authorize) and callable(published)
                and callable(mts) and callable(managed_history), "Unbound direct host")
        self._lock = Lock()
        writers = Providers(cloudflare, bulk, local)
        readers = read_only(writers)
        durable = Durable(self.request, providers=readers, read_controls=self.controls)
        history = rc2_history.Published(read=local.history, key=history_key, clock=clock,
                                        **({} if wall is None else {"wall":wall}))
        runner = Reserved(self.request, self.controls, writers)
        def runtime(plan):
            return Runtime(actor=self.actor, rpc=self.request, reserved=runner,
                           read_states=local.read_states, discover_managed=None,
                           managed_history=managed_history, witnesses=witnesses,
                           managed_plan=plan, clock=clock)
        options = dict(providers=readers, durable=durable, witnesses=witnesses)
        self.primary = runtime(rc2_history.planner(**options, history=history))
        self.retirement = runtime(rc2_history.planner(**options, history=history, background=True))
        self.extras = None if followup is None else runtime(
            FollowupPlanner(**options, read_verified=followup))
        self.schedule = Scheduler(self, clock=clock)

    def controls(self):
        return validated_vector(self.local.read_states())

    def check(self, op, plan, cmd):
        require(self.authorize(self.actor, self.local.release, op, deepcopy(plan),
                               deepcopy(cmd)) is True, "Direct authority unverified")

    def request(self, cmd):
        op = cmd["op"]
        require(op in {"status","observe","reserve","guard","receipt","begin-stage",
                       "cancel-unstarted","complete","checkpoint-get","checkpoint-save","probe-reserve"},
                "Unknown direct operation")
        if op in ("status","checkpoint-get"):
            return self.mts(cmd)
        if op in ("observe","checkpoint-save","probe-reserve"):
            state = self.local.snapshot()
            require(state["incident"] is None and state["controls"] == cmd["control"],
                    "Local intent superseded")
            self.check(op, None, cmd)
            return self.mts(cmd)
        if op == "reserve":
            plan = cmd["plan"]
            require(plan["targets"] == {k:digest(v) for k,v in
                    plan["journal"]["targets"].items()}, "Target differs from journal")
            self.check(op, cmd, cmd)
            # The local write-ahead record precedes any remote reservation.
            # A disconnect here must leave a visible, non-replayable hold.
            with self.local.transaction() as row:
                require(row["pending"] is None and row["incident"] is None and
                        row["controls"] == cmd["control"], "Pending operation or stale vector")
                row["pending"] = dict(request=cmd, targets=plan["targets"], receipts={},
                                      epoch=None)
            result = self.mts(cmd)
            with self.local.transaction() as row:
                row["pending"]["epoch"] = result["epoch"]
            return result

        record = self.local.snapshot()
        pending = record["pending"]
        require(record["incident"] is None and pending and pending["epoch"] == cmd["epoch"],
                "Unmatched reservation")
        request = pending["request"]
        if op == "receipt":
            result = self.mts(cmd)
            with self.local.transaction() as row:
                require(row["pending"]["epoch"] == cmd["epoch"], "Superseded receipt")
                row["pending"]["receipts"][cmd["stage"]] = result["status"]
            return result
        if op != "cancel-unstarted":
            require(request["control"] == record["controls"], "Intent changed")
            self.check(op, request, cmd)
        if op == "complete":
            require(pending["receipts"] == {k:"verified" for k in pending["targets"]},
                    "Incomplete local settlement")
            if request["kind"] == "routine" or request["issue"] in ("4","25"):
                require(self.published(deepcopy(pending)) is True,
                        "Managed publication unverified")
                self.check(op, request, cmd)
            require(self.controls() == request["control"], "Late reversal")
        result = self.mts(cmd)
        if op in ("complete","cancel-unstarted"):
            with self.local.transaction() as row:
                require(row["pending"]["epoch"] == cmd["epoch"], "Uncertain completion")
                row.update(last=dict(pending, outcome=op), pending=None)
        return result

    def wake(self, *args):
        # The legacy issue-webhook path cannot supply native control evidence.
        return Outcome("rejected-event")

    def command(self, body, signature):
        self.local.accept(body, signature, key=self.key)
        return self.tick(scheduled=False)

    def tick(self, *, scheduled=True, background=None):
        if not self._lock.acquire(blocking=False):
            return Outcome("busy")
        try:
            local = self.local.snapshot()
            if local["pending"] or local["incident"]:
                return Outcome("held-unsettled")
            which = {None:self.primary, "add":self.extras, "retire":self.retirement}[background]
            require(which is not None, "Missing supplemental verifier")
            return which.tick(scheduled=scheduled, routine_only=background is not None)
        except Exception:
            # No legacy client, fallback, auto-repair or live retry on failure.
            return Outcome("held")
        finally:
            self._lock.release()
