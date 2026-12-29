"""Read-only planning bridge for the existing managed routine controllers.

All writes made by legacy routines land on private in-memory inventory copies.
Only the fenced Reserved.managed_normal path can apply the returned proposal.
No synthetic verification or notification escapes this module as live evidence.
"""
from copy import deepcopy
from dataclasses import dataclass
from threading import Lock
from time import monotonic

import apex_ipv4
import apex_switch
import bunny_watch
import controller as dns
import dual_controller
import ordinary_apex
import routine_atomic
from desec_atomic import BULK_URL
from warm_provider_adapters import live_view, require

ENV = {"APEX_A_BACKUP_MODE":"enabled", "EXCLUSIVE_APEX_A_OWNER":"true",
       "APEX_AAAA_DUAL_MODE":"enabled", "EXCLUSIVE_APEX_AAAA_OWNER":"true"}


class Inventory:
    def __init__(self, before, read_pair):
        self.rows = {identifier: {**deepcopy(row), "id":identifier}
                     for identifier, row in before.values()}
        self.read_pair = read_pair
        self.initial = self.current = None
        self.lock = Lock()

    def list_name(self, name):
        require(name == dns.DOMAIN, "Planner apex scope only")
        with self.lock:
            return deepcopy(list(self.rows.values()))

    def cf_request(self, method, *, payload):
        require(method == "POST" and set(payload) <= {"deletes","patches","posts"}
                and not payload.get("patches"), "Planner metadata repair held")
        with self.lock:
            for row in payload.get("deletes", []):
                require(set(row) == {"id"} and row["id"] in self.rows, "Unexpected planned deletion")
                self.rows.pop(row["id"])
            for row in payload.get("posts", []):
                normalized = ordinary_apex.record(row)
                require(normalized == row, "Invalid planned addition")
                # IDs are never sent to a provider. Reserve arbitrary unique
                # virtual IDs only to let original readback logic inspect rows.
                n = 1
                while f"{n:032x}" in self.rows:
                    n += 1
                identifier = f"{n:032x}"
                self.rows[identifier] = {**row, "id":identifier}

    def pair(self):
        with self.lock:
            if self.current is None:
                self.initial = deepcopy(self.read_pair())
                require(set(self.initial) == {"A","AAAA"}, "Incomplete planned pair")
                self.current = deepcopy(self.initial)
            return deepcopy(self.current)

    def ds_request(self, method, url, payload):
        require(method == "PATCH" and url == BULK_URL, "Planner deSEC scope only")
        self.pair()
        with self.lock:
            for row in payload:
                require(row["subname"] == "" and row["type"] in ("A","AAAA"), "Planner deSEC scope only")
                records = apex_switch.VALIDATE[row["type"]](row["records"])
                require(not records or row["ttl"] == apex_switch.TTL, "Planner TTL mismatch")
                self.current[row["type"]] = dns.Snapshot(records, row["ttl"]) if records else None


class _CF:
    def __init__(self, inventory, source_ready):
        self.inventory, self._source_ready = inventory, source_ready

    def list_name(self, name):
        return self.inventory.list_name(name)

    def request(self, method, *, payload):
        return self.inventory.cf_request(method, payload=payload)

    def source_ready(self):
        return self._source_ready() is True


class CFA(_CF, apex_ipv4.CloudflareA):
    pass


class CFAAAA(_CF, dual_controller.Cloudflare):
    pass


class DS:
    def __init__(self, inventory, kind, minimum):
        self.inventory, self.kind, self.minimum = inventory, kind, minimum

    def snapshot(self):
        return self.inventory.pair()[self.kind]

    def minimum_ttl(self):
        return self.minimum()


@dataclass(frozen=True)
class Prepared:
    before: dict
    initial: dict
    plan: apex_switch.Plan | None
    checkpoints: dict
    durable: dict | None = None
    epoch: int | None = None
    control: dict | None = None
    held_families: tuple[str, ...] = ()
    direct_sources: dict | None = None
    followup: bool = False
    valid_until: float | None = None

    def __iter__(self):
        yield self.before
        yield self.initial
        yield self.plan


class ManagedPlanner:
    """Qualified source/ownership/checkpoint readers supplied by the caller.

    Original routines maintain discovery state and determine safe changes.
    Checkpoints are proposals only; a separate verified persistence step is
    necessary after actual provider settlement, never from virtual readbacks.
    Bunny's existing overlap publication guard reads real signed authorities,
    before the virtual Cloudflare inventory changes. It is not fabricated.
    """
    def __init__(self, *, providers, read_states, load_checkpoints, source_ready,
                 minimum_ttl, verify_bunny_mirror, now, a_observer=apex_ipv4.observe,
                 bunny_cycle=bunny_watch.production_cycle, durable=None, start_token=None, probes=None):
        self.pending_pair = None
        self.providers, self.read_states, self.load = providers, read_states, load_checkpoints
        self.source_ready, self.minimum_ttl = source_ready, minimum_ttl
        self.verify_bunny_mirror, self.now = verify_bunny_mirror, now
        self.a_observer, self.bunny_cycle = a_observer, bunny_cycle
        self.durable, self.start_token, self.probes = durable, start_token, probes

    def start_bunny(self, control):
        require(self.durable is not None and isinstance(self.start_token,str) and self.start_token,
                "Durable Bunny START not configured")
        return self.durable.start_bunny(control=control,token=self.start_token,
                  **({"probe_runner":self.probes.run} if self.probes is not None else {}))

    def __call__(self, control, *, inventory_sample=None):
        # Single scheduler. Consume evidence even on exceptions/restarts:
        # a prior observation cannot authorize a write by itself.
        previous, self.pending_pair = self.pending_pair, None
        import warm_admission
        def fresh_states():
            value = self.read_states()
            if warm_admission.validated_vector(value) != control:
                if self.probes is not None:
                    from warm_probe import Superseded
                    raise Superseded("Routine superseded")
                require(False, "Routine superseded")
            return value
        captured = fresh_states()
        # Legacy barrier guards may be called repeatedly; they are checking
        # virtual sinks only. Re-read the complete vector at the boundary
        # rather than multiplying GitHub reads in the planning sandbox.
        def states():
            return captured
        before = self.providers.source() if inventory_sample is None else inventory_sample
        inventory = Inventory(before, self.providers.bulk.snapshot_pair)
        ready = None
        ready_lock = Lock()
        def source_ready():
            nonlocal ready
            with ready_lock:
                if ready is None:
                    # A failed first attempt must not let the sibling family retry.
                    ready = False
                    ready = self.source_ready() is True
                return ready
        a, aaaa = CFA(inventory, source_ready), CFAAAA(inventory, source_ready)
        loaded = self.durable.load(control) if self.durable is not None else None
        saved = ({k:deepcopy(loaded["payload"][k]) for k in ("A","AAAA","bunny")} if loaded
                 else deepcopy(self.load()))
        require(set(saved) == {"A","AAAA","bunny"}, "Incomplete managed checkpoints")
        probe_options = ({"reserve_probe":self.durable.budget(epoch=loaded["epoch"],control=control,scope="routine")}
                         if loaded else {})
        # All learned state is local; no provisional flags written externally.
        now = self.now()
        probe_args = {}
        verify = self.verify_bunny_mirror
        if self.probes is not None:
            require(loaded is not None, "Warm probe planning requires durable budget")
            def probe(task, payload, **kwargs):
                return self.probes.run(task, payload, control=control, **kwargs)
            probe_args = {"probe_runner": probe}
            def verify(expected, *, rrtype):
                return probe("publication", {"expected": list(expected), "rrtype": rrtype})["verified"] is True
        _, alerts, _, bunny_control, error = self.bunny_cycle(
            saved["bunny"], now, aaaa, lambda: states()[25].state, verify=verify, **probe_options, **probe_args)
        require(error is None and bunny_control == states()[25].state, "Bunny routine held")
        coordinator = routine_atomic.RoutineBulk(inventory.ds_request, read_pair=inventory.pair,
                                                  cf_initial_rows=inventory.list_name(dns.DOMAIN),
                                                  wait=lambda _: None)
        try:
            ar, vr = coordinator.execute(
                lambda bulk: apex_ipv4.run(saved["A"],apply=True,environ=ENV,reader=lambda:states()[4],
                    cf_api=a,ds_api=DS(inventory,"A",self.minimum_ttl),invalidate=lambda:None,
                    now=now,observer=self.a_observer,bulk=bulk,**probe_args),
                lambda bulk: dual_controller.run(apply=True,environ=ENV,maintenance_reader=lambda:states()[4],
                    cf_api=aaaa,ds_api=DS(inventory,"AAAA",self.minimum_ttl),saved=saved["AAAA"],
                    invalidate=lambda:None,now=now,bulk=bulk,**probe_args))
        except Exception:
            if self.probes is not None:
                fresh_states()
            raise
        require(coordinator.cf_result.done() and coordinator.cf_result.exception() is None
                and coordinator.result.done() and coordinator.result.exception() is None
                and set(coordinator.plans)=={"A","AAAA"}, "Managed routine pair held")
        fresh_states()
        after = ordinary_apex.inventory_rows(inventory.list_name(dns.DOMAIN))
        live, target = live_view(before), live_view(after)
        targets = {kind: coordinator.plans[kind].target for kind in ("A","AAAA")}
        require(all(live[ip] == target[ip] for ip in live.keys() & target.keys()),
                "Planner metadata repair held")
        # Only routine Cloudflare managed replacements. Never delay a
        # withdrawal, bootstrapping an empty family, or a manual switch.
        decisions = {"A":ar[0], "AAAA":vr["decision"]}
        for kind, sibling, comment in (
                ("A","AAAA",apex_ipv4.COMMENT),
                ("AAAA","A",dual_controller.MANAGED_AAAA_COMMENT)):
            if decisions[kind]["action"] != "sync" or decisions[sibling]["action"] != "hold":
                continue
            def managed(rows):
                return sorted(ip for ip,row in rows.items() if row.get("comment")==comment)
            old, new = managed(live), managed(target)
            if old and new and old != new:
                evidence = (deepcopy(control), kind, old, new, decisions[sibling]["reason"],
                            loaded["epoch"] if loaded else None)
                stamp = monotonic()
                if not previous or previous[0] != evidence or not 45 <= stamp-previous[1] <= 150:
                    self.pending_pair = (evidence, stamp)
                    raise dns.ControllerError("Managed pair held: repeat discovery required")
        # A settled provider inventory can still contain a retained family.
        # Keep this local observation separate from the durable write proof.
        held = tuple(k for k in ("A","AAAA") if decisions[k]["action"] == "hold")
        checkpoints={"A":ar[1],"AAAA":vr.get("checkpoint",saved["AAAA"]),"bunny":saved["bunny"]}
        durable=self.durable.prepared(loaded,checkpoints,alerts) if loaded else None
        epoch=loaded["epoch"] if loaded else None
        # No read of deSEC solely to recreate an unchanged checkpoint.
        def unchanged():
            return Prepared(before, inventory.initial, None, checkpoints,durable,epoch,deepcopy(control),held) if loaded else None
        if target == live and inventory.initial is None:
            return unchanged()
        current = inventory.pair()
        require(all(dns.matches(current[k],targets[k],apex_switch.TTL) for k in targets),
                "Virtual routine targets incomplete")
        initial = inventory.initial
        if target == live and current == initial:
            return unchanged()
        # Reconfirm managed-source eligibility only when a write is proposed.
        if ready is True:
            require(self.source_ready() is True, "Managed source changed during planning")
        batch = {"deletes":[{"id":before[ip][0]} for ip in sorted(live.keys()-target.keys())],
                 "posts":[target[ip] for ip in sorted(target.keys()-live.keys())]}
        return Prepared(before, initial, apex_switch.Plan(batch,target,targets),
                        checkpoints,durable,epoch,deepcopy(control),held)
