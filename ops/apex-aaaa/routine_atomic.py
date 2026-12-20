"""Join routine A and AAAA reconciliation at both provider write boundaries.

The caller must hold the shared apex writer lock. No network client is created
here; the transport and family readers are supplied by the caller. A family
that fails planning/ownership checks prevents a joined provider write. The legacy
controllers remain the default until a separately approved workflow rollout.
"""
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from threading import Lock
from typing import Callable

import controller as dns
from desec_atomic import apply_atomic, AtomicUpdateError, BULK_URL, KINDS, PROTECTED_ADDRESSES
from desec_bulk_transport import BulkAPIError
from provider_settlement import readback_matches
from apex_priority import guard_mutation


CF_UNAVAILABLE = {"CF_API_TRANSPORT", "CF_API_HTTP_500", "CF_API_HTTP_502",
                  "CF_API_HTTP_503", "CF_API_HTTP_504"}


def emergency_guard(latest, baseline, *, cached, error):
    """Retain Cloudflare during confirmed DNS-down; never trust auth/config errors."""
    try:
        snapshot = latest()
    except error as exc:
        return cached and exc.code in CF_UNAVAILABLE
    return snapshot.ready and snapshot.baseline == baseline


def emergency_removal(initial, target, owned, checkpoint, *, cached):
    """Allow only withdrawal of owned values, with no additions or TTL changes.

    When Cloudflare API is unavailable, use an exact previously verified deSEC
    checkpoint, not an inferred or reconstructed ownership set.
    """
    current = set(initial.records) if initial else set()
    target = set(target)
    return (target <= current and current - target <= set(owned)
            and (initial is None or initial.ttl == 900)
            and (not cached or (checkpoint is not None and current == set(checkpoint))))


@dataclass(frozen=True)
class CloudflarePlan:
    initial: object
    target: tuple
    change: bool
    reader: Callable
    request: Callable
    guard: Callable
    comment: str


@dataclass(frozen=True)
class Plan:
    target: tuple
    initial: object
    needs_read: bool
    reader: Callable
    guard: Callable
    invalidate: Callable
    removal_guard: Callable | None = None


class RoutineBulk:
    """Two one-shot barriers; a missing participant or failed guard fails closed."""

    def __init__(self, request, *, wait=None, read_pair=None, cf_initial_rows=None):
        self.request = request
        self.wait = wait
        self.read_pair = read_pair
        self.cf_initial_rows = cf_initial_rows
        self.read_plans = {}
        self.read_result = Future()
        self.cf_plans = {}
        self.cf_result = Future()
        self.plans = {}
        self.result = Future()
        self.lock = Lock()
        self.may_have_written = False

    def initial_cf_snapshot(self, api):
        """Share only the initial inventory; all mutation guards read live."""
        if self.cf_initial_rows is None:
            return api.apex_snapshot()
        return api.apex_snapshot(rows=self.cf_initial_rows)

    def abandon(self, kind):
        with self.lock:
            if kind not in self.cf_plans and not self.cf_result.done():
                self.cf_result.set_exception(dns.ControllerError("Atomic Cloudflare family unavailable"))
            if kind not in self.read_plans and not self.read_result.done():
                self.read_result.set_exception(dns.ControllerError("Atomic deSEC read participant unavailable"))
            if kind not in self.plans and not self.result.done():
                self.result.set_exception(dns.ControllerError("Atomic routine family unavailable"))

    def join_cloudflare(self, kind, *, initial, target, change, reader, request, guard, comment):
        """One shared Cloudflare API transaction, before the deSEC barrier."""
        with self.lock:
            if self.cf_result.done():
                return self.cf_result.result()[kind]
            if kind not in KINDS or kind in self.cf_plans:
                raise dns.ControllerError("Invalid atomic Cloudflare participant")
            self.cf_plans[kind] = CloudflarePlan(initial, tuple(target), change,
                                                  reader, request, guard, comment)
            execute = set(self.cf_plans) == set(KINDS)
        if execute:
            try:
                outcome = self._apply_cloudflare()
            except Exception as exc:
                self.cf_result.set_exception(dns.ControllerError("Cloudflare atomic routine unconfirmed"))
                if not isinstance(exc, (dns.ControllerError, OSError, ValueError)):
                    raise
            else:
                self.cf_result.set_result(outcome)
        return self.cf_result.result()[kind]

    def _apply_cloudflare(self):
        from dual_controller import CFError
        plans = self.cf_plans
        changed = {kind: False for kind in KINDS}
        if not any(plan.change for plan in plans.values()):
            return changed
        active = {kind: plan for kind, plan in plans.items() if plan.initial is not None}
        if set(active) != set(KINDS) or not PROTECTED_ADDRESSES.issubset(active["A"].initial.baseline):
            raise dns.ControllerError("Both Cloudflare inventories and protected apex required")

        def read_both():
            with ThreadPoolExecutor(max_workers=2) as pool:
                jobs = {kind: pool.submit(plan.reader) for kind, plan in active.items()}
                return {kind: job.result() for kind, job in jobs.items()}

        def guard():
            with ThreadPoolExecutor(max_workers=2) as pool:
                return all(pool.map(lambda plan: plan.guard(), plans.values()))

        before = read_both()
        if any(value != active[kind].initial for kind, value in before.items()):
            raise dns.ControllerError("Cloudflare inventory changed before batch")
        ids = [row.id for snapshot in before.values() for row in snapshot.records]
        if len(ids) != len(set(ids)):
            raise dns.ControllerError("Conflicting Cloudflare ownership identifiers")
        batch = {"deletes": [], "patches": [], "posts": []}
        for kind, plan in plans.items():
            if not plan.change:
                continue
            initial = before.get(kind)
            if initial is None or not initial.ready or set(plan.target) & set(initial.baseline):
                raise dns.ControllerError("Cloudflare ownership or source unverified")
            remaining = set(plan.target)
            for row in initial.records:
                if row.address not in remaining:
                    batch["deletes"].append({"id": row.id})
                    changed[kind] = True
                else:
                    remaining.remove(row.address)
                    if row.ttl != 900 or row.proxied:
                        batch["patches"].append({"id": row.id, "type": kind, "name": dns.DOMAIN,
                                                 "content": row.address, "ttl": 900, "proxied": False})
                        changed[kind] = True
            for address in sorted(remaining):
                batch["posts"].append({"type": kind, "name": dns.DOMAIN, "content": address,
                                       "ttl": 900, "proxied": False, "comment": plan.comment})
                changed[kind] = True
        if not any(changed.values()):
            return changed
        # Never split an oversized or rejected batch or replay an ambiguous POST.
        if not guard():
            raise dns.ControllerError("Apex control changed before Cloudflare batch")
        uncertain = False
        request = next(plan.request for kind, plan in plans.items() if changed[kind])
        try:
            request("POST", payload=batch)
        except CFError as exc:
            if not exc.uncertain:
                raise
            uncertain = True

        def matches(after):
            for kind, plan in active.items():
                current = after[kind]
                if plan.change:
                    if current.baseline != plan.initial.baseline or not current.matches(plan.target):
                        return False
                elif current != plan.initial:
                    return False
            return True

        def check_pending_intent():
            guard_mutation()
            if not guard():
                raise dns.ControllerError("STOP or newer intent superseded Cloudflare settlement")

        options = {"wait": self.wait} if self.wait is not None else {}
        if not readback_matches(read_both, matches, uncertain=uncertain,
                                read_error=dns.ControllerError, before_retry=check_pending_intent, **options):
            raise dns.ControllerError("Cloudflare batch settlement or readback unconfirmed")
        return changed

    def initial_snapshot(self, kind, *, needs_read, reader):
        """One joined initial read if either family changed, zero on healthy ticks."""
        with self.lock:
            if self.read_result.done():
                return self.read_result.result()[kind]
            if kind not in KINDS or kind in self.read_plans:
                raise dns.ControllerError("Invalid combined deSEC read participant")
            self.read_plans[kind] = (needs_read, reader)
            execute = set(self.read_plans) == set(KINDS)
        if execute:
            try:
                if not any(needed for needed, _ in self.read_plans.values()):
                    result = dict.fromkeys(KINDS)
                elif self.read_pair is not None:
                    result = self.read_pair()
                    if set(result) != set(KINDS):
                        raise dns.ControllerError("Incomplete combined deSEC read")
                else:
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        futures = {k: pool.submit(r) for k, (_, r) in self.read_plans.items()}
                        result = {k: task.result() for k, task in futures.items()}
            except Exception as exc:
                self.read_result.set_exception(dns.ControllerError("Combined deSEC read unconfirmed"))
                if not isinstance(exc, (dns.ControllerError, OSError, ValueError)):
                    raise
            else:
                self.read_result.set_result(result)
        return self.read_result.result()[kind]

    def join(self, kind, *, target, initial, needs_read, reader, guard, invalidate, removal_guard=None):
        execute = False
        with self.lock:
            if self.result.done():
                return self.result.result()[kind]
            if kind not in KINDS or kind in self.plans:
                raise dns.ControllerError("Invalid atomic routine participant")
            self.plans[kind] = Plan(tuple(target), initial, needs_read, reader, guard, invalidate, removal_guard)
            execute = set(self.plans) == set(KINDS)
        if execute:
            try:
                outcome = self._apply()
            except Exception as exc:
                # Never disclose transport details, credentials, or API bodies.
                self.result.set_exception(dns.ApiError("deSEC atomic routine unconfirmed",
                                                        uncertain=self.may_have_written))
                if not isinstance(exc, (AtomicUpdateError, dns.ControllerError, OSError, ValueError)):
                    raise
            else:
                self.result.set_result(outcome)
        return self.result.result()[kind]

    def _apply(self):
        plans = self.plans
        targets = {kind: plans[kind].target for kind in KINDS}
        if not PROTECTED_ADDRESSES.issubset(targets["A"]):
            raise dns.ControllerError("Protected apex address missing")
        if not any(plan.needs_read for plan in plans.values()):
            # Existing verified checkpoints: do not touch deSEC on an unchanged tick.
            return {kind: {"api_verified": False, "changed": False} for kind in KINDS}
        def guard():
            # A source change or superseding switch invalidates the entire plan.
            with ThreadPoolExecutor(max_workers=2) as pool:
                return all(pool.map(lambda kind: plans[kind].guard(), KINDS))
        readers = {kind: plans[kind].reader for kind in KINDS}
        initial = {kind: plans[kind].initial for kind in KINDS}
        for kind in KINDS:
            plan = plans[kind]
            if not plan.needs_read:
                # Both snapshots were captured by the joined initial-read barrier.
                # A previously unchanged family must still match its checkpoint.
                # Do not overwrite newly discovered ownership/TTL drift.
                if not dns.matches(initial[kind], plan.target, 900):
                    plan.invalidate()
                    raise dns.ControllerError("Atomic routine checkpoint drift")
        for kind in KINDS:
            plan = plans[kind]
            if plan.removal_guard is not None and not plan.removal_guard(initial[kind]):
                raise dns.ControllerError("Unsafe emergency withdrawal")
        changed = {kind: not dns.matches(initial[kind], targets[kind], 900) for kind in KINDS}
        options = {"wait": self.wait} if self.wait is not None else {}
        def request(method, url, payload):
            self.may_have_written = True
            try:
                return self.request(method, url, payload)
            except BulkAPIError as exc:
                self.may_have_written = exc.uncertain
                raise

        try:
            apply_atomic(request=request, bulk_url=BULK_URL, readers=readers,
                         initial=initial, targets=targets, ttl=900, api_error=BulkAPIError,
                         guard=guard, read_error=(dns.ControllerError,), read_pair=self.read_pair,
                         retry_current=self.read_pair is not None, settlement_guard=guard_mutation, **options)
        except Exception:
            # Both readbacks were required; a previously unchanged checkpoint
            # must not be reused after an unconfirmed mutation of either set.
            if self.may_have_written:
                for plan in plans.values():
                    if not plan.needs_read:
                        plan.invalidate()
            raise
        return {kind: {"api_verified": True, "changed": changed[kind]} for kind in KINDS}

    def execute(self, run_a, run_aaaa):
        """Run both actual controllers, releasing the peer on an early return."""
        def participant(kind, run):
            try:
                return run(self)
            finally:
                self.abandon(kind)
        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(participant, "A", run_a)
            aaaa = pool.submit(participant, "AAAA", run_aaaa)
            return a.result(), aaaa.result()


def run_reconciliation(request, *, a_state, a_options, aaaa_options, wait=None, read_pair=None, cf_initial_rows=None):
    """Execute the actual pair with injected clients, state and ownership stores.

    This entry point intentionally is not connected to the production timer.
    Callers must supply existing verified state and writer serialization.
    """
    import apex_ipv4
    import dual_controller

    coordinator = RoutineBulk(request, wait=wait, read_pair=read_pair, cf_initial_rows=cf_initial_rows)
    return coordinator.execute(
        lambda bulk: apex_ipv4.run(a_state, apply=True, bulk=bulk, **a_options),
        lambda bulk: dual_controller.run(apply=True, bulk=bulk, **aaaa_options),
    )


def main(argv=None, *, environ=None):
    """Opt-in routine workflow entry; no fallback to individual family writers."""
    import argparse
    import os
    import requests
    import apex_ipv4
    import dual_controller
    import chat_notify as chat
    from desec_bulk_transport import BulkTransport

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--a-result-file", required=True)
    parser.add_argument("--aaaa-result-file", required=True)
    args = parser.parse_args(argv)
    env = os.environ if environ is None else environ
    expected = {
        "GITHUB_REPOSITORY": chat.REPOSITORY,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": f"{chat.REPOSITORY}/{chat.WORKFLOW_PATH}@refs/heads/main",
        "DESEC_APEX_ATOMIC_ENABLED": "true",
        "DESEC_APEX_ATOMIC_ROUTINE_ENABLED": "true",
        "APEX_DISTRIBUTED_STOP_PRIORITY": "true",
        "APEX_AAAA_DUAL_MODE": "enabled",
        "APEX_A_BACKUP_MODE": "enabled",
        "EXCLUSIVE_APEX_A_OWNER": "true",
        "EXCLUSIVE_APEX_AAAA_OWNER": "true",
    }
    durable = env.get("APEX_ORDINARY_DURABLE_STATE") == "true"
    if (any(env.get(key) != value for key, value in expected.items())
            or env.get("GITHUB_EVENT_NAME") not in {"schedule", "workflow_dispatch"}
            or env.get("APPLY_REQUESTED") != "true" or env.get("DUAL_PREVIEW") == "true"
            or (env.get("ORDINARY_PREPARATION_ALLOWED") if durable else env.get("ORDINARY_PREPARATION_SAFE")) != "true"
            or any(not env.get(key) for key in ("GITHUB_TOKEN", "GITHUB_REPOSITORY_ID",
                "GITHUB_OUTPUT", "DNS_STATE_PATH", "IPV4_STATE_PATH", "CLOUDFLARE_APEX_AAAA_TOKEN",
                "DESEC_APEX_A_TOKEN", "DESEC_APEX_AAAA_TOKEN", "DESEC_APEX_BULK_TOKEN"))):
        print("Atomic routine prerequisites unavailable; no routine writes authorized")
        return 1
    with requests.Session() as session:
        try:
            transport = BulkTransport(env["DESEC_APEX_BULK_TOKEN"], session, requests.RequestException)
        except AtomicUpdateError:
            print("Atomic routine credential configuration invalid")
            return 1
        rows = None
        if durable:
            # Ordinary learning must still complete successfully before any
            # routine managed writer starts. No extra durable cache is needed.
            import apex_switch
            try:
                rows = apex_switch.ordinary_tick(emit_output=False)
            except (dns.ControllerError, OSError, ValueError):
                print("Ordinary preparation unconfirmed; no managed routine writes authorized")
                return 1
        coordinator = RoutineBulk(transport.request, read_pair=transport.snapshot_pair,
                                  cf_initial_rows=rows)
        codes = coordinator.execute(
            lambda bulk: apex_ipv4.main(["--apply", "--result-file", args.a_result_file], bulk=bulk),
            lambda bulk: dual_controller.main(["--apply", "--result-file", args.aaaa_result_file], bulk=bulk),
        )
        if (any(codes) or not coordinator.result.done() or coordinator.result.exception() is not None
                or not coordinator.cf_result.done() or coordinator.cf_result.exception() is not None):
            print("Atomic routine held or unconfirmed; no split-write fallback")
            return 1
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
