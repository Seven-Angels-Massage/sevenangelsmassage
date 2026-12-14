"""Dedicated Bunny-only admission. No issue switches or scheduled heartbeats."""
from copy import deepcopy

import apex_switch
import bunny_watch
import ordinary_apex
import warm_admission
from warm_broker import BrokerReserved
from warm_provider_adapters import live_view, require
from warm_routine import CFAAAA, Inventory, Prepared


def propose(planner, control):
    """Reconstruct separately on the writer and the private broker."""
    def fresh():
        states = planner.read_states()
        require(warm_admission.validated_vector(states) == control, "Bunny control changed")
        return states[25].state

    require(fresh() == "open", "Bunny is paused")
    loaded = planner.durable.load(control)
    before = planner.providers.source()
    inventory = Inventory(before, planner.providers.bulk.snapshot_pair)
    initial = inventory.pair()
    saved = deepcopy(loaded["payload"])
    prior = live_view(before)
    labels = apex_switch.MANAGED[25]

    def owned(rows):
        return {ip for ip, row in rows.items() if row.get("comment") == labels[row["type"]]}

    require(owned(prior) == set(saved["bunny"]["published"]), "Bunny ownership changed")
    for kind, snapshot in initial.items():
        require(snapshot and snapshot.ttl == apex_switch.TTL and
                set(snapshot.records) == {ip for ip, row in prior.items() if row["type"] == kind},
                "Bunny needs matching provider baselines")

    def probe(task, payload, **options):
        require(task in ("bunny", "publication"), "Unexpected Bunny probe")
        return planner.probes.run(task, payload, control=control, **options)

    def verify(expected, *, rrtype):
        return probe("publication", {"expected": list(expected), "rrtype": rrtype})["verified"] is True

    _, alerts, _, mode, error = bunny_watch.production_cycle(
        saved["bunny"], planner.now(), CFAAAA(inventory, planner.source_ready), fresh,
        verify=verify, probe_runner=probe,
        reserve_probe=planner.durable.budget(epoch=loaded["epoch"], control=control, scope="routine"))
    require(error is None and mode == fresh(), "Bunny reconciliation held")
    target = live_view(ordinary_apex.inventory_rows(inventory.list_name(bunny_watch.APEX)))
    removed, added = prior.keys() - target.keys(), target.keys() - prior.keys()
    require(removed <= owned(prior) and added <= owned(target) and
            all(prior[ip] == target[ip] for ip in prior.keys() & target.keys()) and
            owned(target) == set(saved["bunny"]["published"]), "Bunny scope mismatch")
    checkpoints = {k: saved[k] for k in ("A", "AAAA", "bunny")}
    durable = planner.durable.prepared(loaded, checkpoints, alerts)
    plan = None
    if added or removed:
        batch = {"deletes": [{"id": before[ip][0]} for ip in sorted(removed)],
                 "posts": [target[ip] for ip in sorted(added)]}
        pair = {k: validate(sorted(ip for ip, row in target.items() if row["type"] == k))
                for k, validate in apex_switch.VALIDATE.items()}
        plan = apex_switch.Plan(batch, target, pair)
    return Prepared(before, initial, plan, checkpoints, durable, loaded["epoch"], deepcopy(control))


def reconcile(components):
    require(isinstance(components.runner, BrokerReserved) and components.actor == "actions",
            "Dedicated broker runner required")
    status = components.rpc({"op": "status"})
    control = status["observed"]
    require(status["owner"] == "actions" and status["active"] is None and
            control == status["applied"], "Bunny admission held")
    prepared = propose(components.planner, control)
    if prepared.plan is None:
        components.durable.save_nochange(prepared, control)
    else:
        _, complete = components.runner.managed_normal(
            prepared.before, prepared.initial, prepared.plan, expected_control=control,
            routine_checkpoint=prepared.durable, expected_epoch=prepared.epoch)
        require(complete, "Bunny settlement held")
    after = components.rpc({"op": "checkpoint-get"})
    return (not after["active"] and after["control"] == control and
            after["checkpoint"]["payload"] == prepared.durable["payload"] and
            warm_admission.validated_vector(components.planner.read_states()) == control)
