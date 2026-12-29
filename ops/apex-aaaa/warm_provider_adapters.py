"""Draft, fenced apex provider adapters. Never invoked by production workflows.

Uses existing scoped Cloudflare, combined deSEC and GitHub CAS transports.
The caller must supply an independently authenticated private coordinator RPC,
a complete fresh issue-vector reader, and qualified managed START discovery.
No credential lookup, auto-enrollment, retry, takeover or DNS publication here.
"""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import asdict
import hashlib
import json
from ipaddress import ip_address
from threading import Lock

import apex_switch
import controller as dns
from desec_atomic import BULK_URL
import ordinary_apex as ordinary
import ordinary_state
from ordinary_fanout_preview import plan_active


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def require(value, message):
    if not value:
        raise dns.ControllerError(message)


def pair(snapshots):
    return {kind: None if snap is None else {"records": sorted(snap.records), "ttl": snap.ttl}
            for kind, snap in snapshots.items()}


def pair_target(targets):
    return {kind: {"records": sorted(addresses), "ttl": apex_switch.TTL} if addresses else None
            for kind, addresses in targets.items()}


def checkpoint(payload):
    return {"digest": digest(payload), "records": sorted(r["content"] for r in payload["records"])}


def live_view(rows):
    return {ip: row for ip, (_, row) in rows.items()}


class Providers:
    """One shot only, exact readback. Clients use independent HTTP sessions."""
    def __init__(self, cloudflare, bulk, store):
        self.cf, self.bulk, self.store = cloudflare, bulk, store
        self._cf_lock = Lock()

    def source(self):
        with self._cf_lock:
            return ordinary.inventory(self.cf)

    def recovery(self, target, guard, *, expected=None, prior_digest=None):
        current, revision = self.store.read()
        if expected is not None:
            require(current == expected[0] and revision == expected[1], "Recovery revision changed")
        else:
            # Normal fan-out cannot depend on storage for its deSEC target.
            # Still refuse to erase independently edited or unknown ownership.
            require(current["phase"] == "active", "Ordinary recovery is paused")
            require(digest(current) == prior_digest or current == target, "Untracked recovery ownership")
        guard()
        if current != target:
            # Store.save already verifies an authenticated exact GET and blob
            # SHA after CAS. Do not issue a redundant second readback.
            self.store.save(target, revision)
            return target
        return current

    def mirror(self, initial, targets, guard):
        current = self.bulk.snapshot_pair()
        require(current == initial, "deSEC revision changed")
        require(set(targets) == {"A", "AAAA"} and ordinary.PROTECTED_ADDRESSES.issubset(targets["A"]),
                "Invalid combined apex target")
        expected = pair_target(targets)
        patch = []
        for kind in ("A", "AAAA"):
            if pair(current)[kind] != expected[kind]:
                item = {"subname": "", "type": kind, "records": list(targets[kind])}
                if item["records"]:
                    item["ttl"] = apex_switch.TTL
                patch.append(item)
        guard()
        # Ambiguous exceptions propagate. Even a matching later GET cannot
        # authorize a new writer without independent settlement evidence.
        if patch:
            self.bulk.request("PATCH", BULK_URL, patch)
        actual = pair(self.bulk.snapshot_pair() if patch else current)
        require(actual == expected, "deSEC readback mismatch")
        return actual

    def cloudflare(self, before, plan, guard):
        # Reconstruct exact allowed batch from the vetted switch target:
        # no non-apex writes, arbitrary record IDs, puts or patches.
        target = plan.cloudflare_target
        require(ordinary.PROTECTED_ADDRESSES.issubset(target) and
                all(target[ip] == before[ip][1] for ip in ordinary.PROTECTED_ADDRESSES),
                "Protected Cloudflare record changed")
        for ip in before.keys() & target.keys():
            require(before[ip][1] == target[ip], "Unexpected Cloudflare metadata change")
        expected = {"deletes": [{"id": before[ip][0]} for ip in sorted(before.keys() - target.keys())],
                    "posts": [target[ip] for ip in sorted(target.keys() - before.keys())]}
        for row in expected["posts"]:
            require(ordinary.record(row) == row, "Invalid Cloudflare batch record")
        require({k: v for k, v in plan.cloudflare_batch.items() if v} ==
                {k: v for k, v in expected.items() if v}, "Unexpected Cloudflare batch")
        # Use the guard's fresh inventory, including IDs, immediately before dispatch.
        current = guard()
        require(current == before, "Cloudflare revision changed")
        if any(expected.values()):
            with self._cf_lock:
                self.cf.request("POST", payload={k: v for k, v in expected.items() if v})
            current = self.source()
        actual = live_view(current)
        require(actual == target, "Cloudflare readback mismatch")
        return actual


class Reserved:
    """Private RPC bridge. An RPC result must already be authenticated.

    Transport must bind actor to credentials, not caller JSON. The real
    coordinator holds the exact journal plus normalized provider target hashes.
    Each individual outcome is durably recorded by the coordinator itself.
    """
    def __init__(self, rpc, read_controls, providers):
        self.rpc, self.read_controls, self.providers = rpc, read_controls, providers

    def run(self, *, status, control, kind, issue, mode, before, initial, targets,
            next_checkpoint, journal, actions, source_ok, groups, final_source_ok=None):
        source = digest(before)
        prior = status["ordinaryCheckpoint"]
        full_journal = {"before": before, "initial": {k: None if v is None else asdict(v)
                        for k, v in initial.items()}, "targets": targets, "detail": journal}
        self.rpc({"op": "observe", "control": control})
        result = self.rpc({"op": "reserve", "epoch": status["epoch"], "kind": kind,
                           "issue": issue, "mode": mode, "control": control,
                           "previousOrdinaryCheckpoint": prior["digest"] if prior else None,
                           "plan": {"source": source, "targets": {k: digest(v) for k, v in targets.items()},
                                    "ordinaryCheckpoint": next_checkpoint, "journal": full_journal}})
        epoch = result["epoch"]

        def fresh(*, check_inventory=True):
            current = self.read_controls()
            self.rpc({"op": "observe", "control": current})
            require(current == control, "Issue vector changed")
            if not check_inventory:
                return None
            rows = self.providers.source()
            require(source_ok(rows), "Cloudflare source changed")
            return rows

        def stage(name):
            began = False
            actual = None
            try:
                response = self.rpc({"op": "begin-stage", "epoch": epoch, "stage": name, "source": source})
                require(response.get("admitted") is True, "Stage not admitted")
                began = True
                def guard():
                    # Both snapshots were validated before the switch. Check
                    # the deSEC revision independently, without waiting for a
                    # concurrent Cloudflare POST holding the client lock.
                    rows = fresh(check_inventory=not (kind == "switch" and name == "desec"))
                    response = self.rpc({"op": "guard", "epoch": epoch, "stage": name, "source": source})
                    require(response.get("admitted") is True, "Mutation not admitted")
                    return rows
                actual = actions[name](guard)
                # Receipts describe verified provider results even when
                # superseded. Completion independently rechecks all controls
                # and source; do not repeat identical post-write checks here.
            except Exception:
                actual = None
            if not began:
                return "unconfirmed"
            try:
                response = self.rpc({"op": "receipt", "epoch": epoch, "stage": name,
                                     "readback": digest(actual) if actual is not None else None})
                return "verified" if response.get("status") == "verified" else "unconfirmed"
            except Exception:
                return "unconfirmed"

        outcomes = {}
        try:
            fresh()
        except Exception:
            # No mutation was admitted; leave a held record if even
            # cancellation cannot be durably confirmed.
            try:
                self.rpc({"op": "cancel-unstarted", "epoch": epoch})
            except Exception:
                pass
            return outcomes, False
        for group in groups:
            # All manual provider pairs share a target and run concurrently.
            # Recovery still brackets the ordinary switch.
            with ThreadPoolExecutor(max_workers=len(group)) as pool:
                outcomes.update(zip(group, pool.map(stage, group)))
            if any(outcomes[k] != "verified" for k in group):
                return outcomes, False
        try:
            require((final_source_ok or source_ok)(fresh()), "Final source differs")
            self.rpc({"op": "complete", "epoch": epoch, "source": source})
            return outcomes, True
        except Exception:
            return outcomes, False

    def ordinary_normal(self, *, on_unchanged=None):
        status = self.rpc({"op": "status"})
        control = self.read_controls()
        require(status["applied"] == control and control["32"]["mode"] == "START",
                "Ordinary active completion is not verified")
        prior = status["ordinaryCheckpoint"]
        require(prior is not None, "Ordinary ownership absent")
        require(status["active"] is None, "Unsettled operation")
        before = self.providers.source()
        addresses = sorted(ordinary.ordinary(before))
        if addresses == sorted(prior["records"]):
            # Metadata-only changes cannot open the DNS API. Never claim
            # fresh provider verification on an inventory-only tick.
            require(checkpoint(ordinary_state.initial([row for _, row in ordinary.ordinary(before).values()])) == prior,
                    "Ordinary recovery metadata needs review")
            if on_unchanged is not None:
                on_unchanged(before)
            return {"desec": "standby"}, True
        require(self.read_controls() == control and self.providers.source() == before and
                self.rpc({"op":"status"}) == status, "Ordinary change superseded")
        initial = self.providers.bulk.snapshot_pair()
        # The coordinator's prior independently verified addresses are used
        # only for deletion ownership, not as a source of current records.
        owned = [{"name": dns.DOMAIN, "type": "A" if ip_address(ip).version == 4 else "AAAA",
                  "content": ip, "ttl": apex_switch.TTL, "proxied": False} for ip in prior["records"]]
        plan = plan_active(before, initial, verified_ordinary_ownership=owned, active_confirmed=True)
        recovery = ordinary_state.initial(plan.recovery_records)
        targets = {"recovery": recovery, "desec": pair_target(plan.desec_targets)}
        actions = {
            "recovery": lambda guard: self.providers.recovery(recovery, guard, prior_digest=prior["digest"]),
            "desec": lambda guard: self.providers.mirror(initial, plan.desec_targets, guard),
        }
        return self.run(status=status, control=control, kind="ordinary-normal", issue=None, mode=None,
                        before=before, initial=initial, targets=targets, next_checkpoint=checkpoint(recovery),
                        journal={"retired": plan.retired_ordinary}, actions=actions,
                        source_ok=lambda rows: rows == before, groups=[("recovery", "desec")])

    def managed_normal(self, before, initial, plan, *, expected_control, routine_checkpoint=None, expected_epoch=None, check_grant=None):
        """Commit an exact routine proposal from a separately qualified planner.

        This deliberately restrictive bridge is not a discovery or eligibility
        planner. Emergency deSEC-only withdrawal, metadata repair, unknown
        ownership and historical-only deletions remain outside this bridge.
        Never call it with START discovery treated as a routine decision.
        """
        status, control = self.rpc({"op": "status"}), self.read_controls()
        require(expected_epoch is None or status["epoch"]==expected_epoch, "Routine epoch changed")
        require(status["applied"] == control == expected_control and
                status["active"] is None, "Routine superseded or held")
        require(set(initial) == set(apex_switch.VALIDATE) and
                set(plan.desec_targets) == set(apex_switch.VALIDATE), "Both routine families required")
        live, target = live_view(before), plan.cloudflare_target

        def managed_active(row):
            return any(control[str(n)]["mode"] == "START" and
                       row.get("type") in labels and row.get("comment") == labels[row["type"]]
                       for n, labels in apex_switch.MANAGED.items())

        removed, added = set(live) - set(target), set(target) - set(live)
        require(ordinary.PROTECTED_ADDRESSES.issubset(target) and initial["A"] is not None and
                ordinary.PROTECTED_ADDRESSES.issubset(initial["A"].records) and
                ordinary.PROTECTED_ADDRESSES.issubset(plan.desec_targets["A"]),
                "Protected routine record missing")
        expected_batch = {"deletes": [{"id": before[ip][0]} for ip in sorted(removed)],
                          "posts": [target[ip] for ip in sorted(added)]}
        require({k:v for k,v in plan.cloudflare_batch.items() if v} ==
                {k:v for k,v in expected_batch.items() if v}, "Unexpected routine batch")
        require(all(live[ip] == target[ip] for ip in live.keys() & target.keys()) and
                all(managed_active(live[ip]) for ip in removed) and
                all(managed_active(target[ip]) and ordinary.record(target[ip]) == target[ip]
                    and target[ip]["content"] == ip for ip in added),
                "Routine proposal modifies non-managed, paused or existing metadata")
        for kind, validate in apex_switch.VALIDATE.items():
            previous = set(initial[kind].records if initial[kind] else ())
            wanted = set(plan.desec_targets[kind])
            require(tuple(plan.desec_targets[kind]) == validate(sorted(wanted)),
                    "Routine target is not normalized")
            validate(sorted(ip for ip, row in target.items() if row["type"] == kind))
            eligible = {ip for ip, row in target.items() if row["type"] == kind and managed_active(row)}
            retired = {ip for ip in removed if live[ip]["type"] == kind}
            require(previous - wanted <= retired and wanted - previous <= eligible,
                    "Routine proposal touches unknown or non-managed deSEC records")
        require(any(set(initial[k].records if initial[k] else ()) != set(plan.desec_targets[k])
                    for k in apex_switch.VALIDATE), "No confirmed address change")
        require(self.providers.source() == before and self.providers.bulk.snapshot_pair() == initial,
                "Routine snapshots changed")
        targets = {"cloudflare": target, "desec": pair_target(plan.desec_targets)}
        actions = {
            "cloudflare": lambda guard: self.providers.cloudflare(before, plan, guard),
            "desec": lambda guard: self.providers.mirror(initial, plan.desec_targets, guard),
        }
        if check_grant is not None:
            check_grant()
        return self.run(status=status, control=control, kind="routine", issue=None, mode=None,
                        before=before, initial=initial, targets=targets, next_checkpoint=None,
                        journal={"batch": plan.cloudflare_batch, **({"routineCheckpoint":routine_checkpoint}
                                 if routine_checkpoint is not None else {})}, actions=actions,
                        source_ok=lambda rows: rows == before or live_view(rows) == target,
                        groups=[("cloudflare",), ("desec",)],
                        final_source_ok=lambda rows: live_view(rows) == target)

    def switch(self, number, state, *, desired=None, history=(), expected_epoch=None, check_grant=None):
        """Caller must qualify managed START discovery/witness before entry."""
        status, control = self.rpc({"op": "status"}), self.read_controls()
        if expected_epoch is not None:
            require(status["epoch"] == expected_epoch and callable(check_grant), "Stale witness epoch")
        issue = str(number)
        mode = "START" if state.state == "open" else "STOP"
        require(number in (4, 25, 32) and state.state in ("open", "closed") and control[issue] ==
                {"mode": mode, "revision": state.updated_at}, "Switch revision mismatch")
        before, initial = self.providers.source(), self.providers.bulk.snapshot_pair()
        recovery = loaded = cp = None
        journal = None
        if number == 32:
            loaded = self.providers.store.read()
            prior = loaded[0]
            own = status["ordinaryCheckpoint"]
            require(own is not None and own["digest"] == digest(prior) and set(own["records"]) ==
                    {r["content"] for r in prior["records"]}, "Recovery ownership mismatch")
            require(not prior["retired"], "Pending ordinary retirement must be settled first")
            # A close/reopen burst can end in the phase already committed.
            # Trust the last applied phase, never infer it from arrival order.
            active = prior["phase"] == "active"
            require(prior["phase"] in ("active", "paused") and
                    status["applied"][issue]["mode"] == ("START" if active else "STOP"),
                    "Recovery phase disagrees with applied control")
            # Empty paused DNS is intentional. Preserve its recovery inventory.
            # While active, manual removals must not be resurrected.
            records = ordinary_state.learn(prior["records"], before, exact=active)
            if mode == "STOP":
                recovery = ordinary_state.validate_state({**prior, "phase": "paused", "closed_at": state.closed_at,
                                                           "records": records})
                history = tuple(set(own["records"]) | {r["content"] for r in records})
                # Persist exact prior and next records before either sink.
            else:
                recovery = ordinary_state.initial(records)
                history = tuple(own["records"])
            journal = {"phase": "paused", "closed_at": state.closed_at or prior["closed_at"], "records": records}
            cp = checkpoint(recovery)
        plan = apex_switch.plan_switch(number, state, before, initial, journal=journal,
                                       desired=desired, history=history)
        targets = {"cloudflare": plan.cloudflare_target, "desec": pair_target(plan.desec_targets)}
        actions = {
            "cloudflare": lambda guard: self.providers.cloudflare(before, plan, guard),
            "desec": lambda guard: self.providers.mirror(initial, plan.desec_targets, guard),
        }
        groups = [("cloudflare", "desec")]
        if number == 32:
            targets["recovery"] = recovery
            actions["recovery"] = lambda guard: self.providers.recovery(recovery, guard, expected=loaded)
            groups = [("recovery",), ("cloudflare", "desec")] if mode == "STOP" else [
                ("cloudflare", "desec"), ("recovery",)]
        if check_grant is not None:
            check_grant()
        return self.run(status=status, control=control, kind="switch", issue=issue, mode=mode,
                        before=before, initial=initial, targets=targets, next_checkpoint=cp,
                        journal={"batch": plan.cloudflare_batch, "prior_recovery": loaded,
                                 "event_at": state.closed_at if mode == "STOP" else state.updated_at},
                        actions=actions, source_ok=lambda rows: rows == before or
                        live_view(rows) == plan.cloudflare_target, groups=groups,
                        final_source_ok=lambda rows: live_view(rows) == plan.cloudflare_target)
