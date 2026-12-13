"""Isolated integration of the resident service and scoped private broker.

No real provider, network coordinator, or production credentials are loaded.
The writer has read-only inventory adapters; only the test broker dispatches
to synthetic sinks. Independent planning uses injected *fixture* evidence;
this does not independently attest real discovery, TLS or provider settlement.
"""
from concurrent.futures import ThreadPoolExecutor
from threading import RLock
from copy import deepcopy
import json

import broker_integration_shadow as base
import controller as dns
from warm_provider_adapters import Reserved, digest, require, live_view


class BrokerReserved(Reserved):
    """Reuse all exact planner methods, but never call their mutation callbacks."""
    def run(self, *, status, control, kind, issue, mode, before, initial, targets,
            next_checkpoint, journal, actions, source_ok, groups, final_source_ok=None):
        proposed = base.Capture.run(self, status=status, control=control, kind=kind,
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


class ServiceBroker(base.Broker):
    """Test-only private admission for routine + outbox, never wire credentials.

    independent_plan must reconstruct from trusted fixture source and checkpoint
    using captured synthetic observations. No second external discovery spend.
    Checkpoint saves and seeds are checked by independent fixture callbacks.
    """
    def __init__(self,*args,independent_plan,independent_checkpoint,**kw):
        super().__init__(*args,**kw)
        self.independent_plan=independent_plan
        self.independent_checkpoint=independent_checkpoint
        self.lock=RLock()

    def independent_reserve(self,state,command):
        if command["kind"]!="routine":
            return super().independent_reserve(state,command)
        control=self.controls()
        prepared=self.independent_plan(control)
        require(prepared is not None and prepared.plan is not None and prepared.durable is not None,
                "Independent routine proof absent")
        reader=base.Capture(lambda c:deepcopy(state) if c=={"op":"status"} else None,
                            self.controls,self.sink.readers)
        return json.loads(base.raw(reader.managed_normal(prepared.before,prepared.initial,prepared.plan,
               expected_control=control,routine_checkpoint=prepared.durable,expected_epoch=prepared.epoch)))

    def _compile(self,state,stage):
        active=state["active"]
        if (active["kind"]=="routine" or (active["kind"]=="switch" and active["issue"]!="32")) and stage=="desec":
            require(active["stages"]["cloudflare"]=="verified","Cloudflare routine first")
        return super()._compile(state,stage)

    def finish_claim(self,claim,evidence):
        with self.lock:
            return super().finish_claim(claim,evidence)

    def request(self,envelope,**kw):
        # Serialize snapshot/claim only, not the synthetic provider dispatch:
        # two normal fan-out branches may execute independently. Never retry
        # an uncertain claim or receipt.
        self.lock.acquire()
        locked=True
        def claimed():
            nonlocal locked
            self.lock.release()
            locked=False
            if "after_claim" in kw:kw["after_claim"]()
        try:
            c=self.coordinator.authenticate_writer(envelope)
            op=c["op"]
            if op.startswith(("checkpoint-","probe-","report-","routine-report-","notification-","cycle-")):
                state=self.coordinator.state()
                if op in ("checkpoint-seed","checkpoint-save"):
                    require(self.independent_checkpoint(c,state),"Unverified checkpoint proof")
                if op in ("checkpoint-save","checkpoint-seed","probe-reserve","cycle-record") and c.get("control") is not None:
                    require(c["control"]==self.controls(),"Stale checkpoint/control")
                return self.coordinator.call("writer",{"envelope":envelope,"before":state,"verified":None})
            return super().request(envelope,after_claim=claimed,after_send=kw.get("after_send",lambda:None))
        except Exception:
            return {"accepted":False}
        finally:
            if locked:self.lock.release()


class RPC:
    """Writer-only protocol client for the isolated fixture. No direct stage API."""
    def __init__(self,broker,actor,key):
        self.broker,self.actor,self.key=broker,actor,key

    def __call__(self,command):
        if command["op"] in {"begin-stage","guard","receipt","finish","bootstrap","handoff"}:
            raise dns.ControllerError("Direct write route forbidden")
        envelope=self.broker.coordinator.writer_envelope(self.actor,self.key,command)
        response=self.broker.request(envelope)
        require(response.get("accepted") is True,"Broker request rejected or uncertain")
        return response["result"]
