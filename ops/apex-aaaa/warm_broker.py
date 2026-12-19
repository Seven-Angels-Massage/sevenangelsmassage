"""Broker-only planner execution; provider mutations remain with the private broker.

The transport must authenticate both parties and independently authorize every
reservation and dispatch. This module holds no write grant or operator identity.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from types import SimpleNamespace

import controller as dns
from warm_provider_adapters import Reserved, digest


def read_only(providers):
    """Expose only the three read interfaces needed by the apex planner."""
    return SimpleNamespace(source=providers.source,
        bulk=SimpleNamespace(snapshot_pair=providers.bulk.snapshot_pair),
        store=SimpleNamespace(read=providers.store.read))


class Capture(Reserved):
    """Use exact existing planner, stop before any reservation or provider call."""
    def run(self, *, status, control, kind, issue, mode, before, initial, targets,
            next_checkpoint, journal, **unused):
        prior = status["ordinaryCheckpoint"]
        return {"op":"reserve","epoch":status["epoch"],"kind":kind,"issue":issue,"mode":mode,
                "control":control,"previousOrdinaryCheckpoint":prior["digest"] if prior else None,
                "plan":{"source":digest(before),"targets":{k:digest(v) for k,v in targets.items()},
                        "ordinaryCheckpoint":next_checkpoint,
                        "journal":{"before":before,"initial":{k:None if v is None else asdict(v) for k,v in initial.items()},
                                   "targets":targets,"detail":journal}}}

class BrokerReserved(Reserved):
    """Reuse all exact planner methods, but never call their mutation callbacks."""
    def run(self, *, status, control, kind, issue, mode, before, initial, targets,
            next_checkpoint, journal, actions, source_ok, groups, final_source_ok=None):
        proposed = Capture.run(self, status=status, control=control, kind=kind,
                    issue=issue, mode=mode, before=before, initial=initial, targets=targets,
                    next_checkpoint=next_checkpoint, journal=journal)
        self.rpc({"op":"observe","control":control})
        epoch=self.rpc(proposed)["epoch"]
        source=proposed["plan"]["source"]

        def stage(name):
            try:
                result=self.rpc({"op":"dispatch","epoch":epoch,"stage":name,"source":source})
                return "verified" if result.get("status")=="verified" else "unconfirmed"
            except dns.ControllerError:
                return "unconfirmed"

        # Ordinary normal and manual provider fan-out are independent.
        # Manual STOP persists recovery first; START finalizes it last.
        if kind!="ordinary-normal" and not (kind=="switch" and issue=="32"):
            groups=[(stage,) for group in groups for stage in group]
        outcomes={}
        for group in groups:
            with ThreadPoolExecutor(max_workers=len(group)) as pool:
                outcomes.update(zip(group,pool.map(stage,group)))
            if any(outcomes[name]!="verified" for name in group):
                return outcomes,False
        try:
            self.rpc({"op":"complete","epoch":epoch,"source":source})
            return outcomes,True
        except dns.ControllerError:
            return outcomes,False
