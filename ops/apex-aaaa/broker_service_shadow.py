"""Isolated integration of the resident service and scoped private broker.

No real provider, network coordinator, or production credentials are loaded.
The writer has read-only inventory adapters; only the test broker dispatches
to synthetic sinks. Independent planning uses injected *fixture* evidence;
this does not independently attest real discovery, TLS or provider settlement.
"""
from threading import RLock
from copy import deepcopy
import json
import hashlib

import broker_integration_shadow as base
import controller as dns
from warm_provider_adapters import digest, require, live_view
from warm_broker import BrokerReserved


class ServiceBroker(base.Broker):
    """Test-only private admission for routine + outbox, never wire credentials.

    independent_plan must reconstruct from trusted fixture source and checkpoint
    using captured synthetic observations. No second external discovery spend.
    Checkpoint saves and seeds are checked by independent fixture callbacks.
    """
    def __init__(self,*args,independent_plan,independent_checkpoint,rc2_evidence=None,**kw):
        super().__init__(*args,**kw)
        self.rc2_evidence=rc2_evidence
        self.independent_plan=independent_plan
        self.independent_checkpoint=independent_checkpoint
        self.lock=RLock()

    def reservation_proof(self, state, command, envelope):
        # Called only after independent reconstruction and exact equality.
        # The private envelope covers this proof. It is never a writer field.
        if self.rc2_evidence is None or not (command["kind"]=="routine" or
                command["kind"]=="switch" and command["mode"]=="START" and
                command["issue"] in ("4","25")):
            return None
        require(state["owner"]==envelope["actor"] and state["epoch"]==command["epoch"],
                "RC2 authority changed")
        return dict(actor=state["owner"], epoch=state["epoch"], nonce=envelope["nonce"],
                    digest=hashlib.sha256(envelope["body"].encode()).hexdigest())

    def independent_reserve(self,state,command):
        if self.rc2_evidence is not None and command["kind"]=="switch" and command["issue"] in ("4","25") and command["mode"]=="START":
            # The live control vector decides which route is eligible. No
            # caller-supplied pair, HTTP body, keys or nonce enter this path.
            n = int(command["issue"])
            control = self.controls()
            require(control==state["observed"]==command["control"] and
                    control[str(n)]["mode"]=="START", "Stale RC2 intent")
            pair = self.rc2_evidence(state, n)
            reader = base.Capture(lambda c:deepcopy(state) if c=={"op":"status"} else None,
                                  self.controls, self.sink.readers)
            issue = dns.MaintenanceState("open", updated_at=control[str(n)]["revision"])
            return json.loads(base.raw(reader.switch(n,issue,desired=pair,history=self.history(n))))
        if command["kind"]!="routine":
            return super().independent_reserve(state,command)
        control=self.controls()
        prepared=self.independent_plan(control)
        require(prepared is not None and prepared.plan is not None and prepared.durable is not None,
                "Independent routine proof absent")
        if self.rc2_evidence is not None:
            from parallel_witness import changes
            require(prepared.direct_sources and prepared.control==control==state["observed"]
                    and prepared.epoch==state["epoch"], "Missing RC2 source proof")
            for number, _ in changes(prepared):
                require(self.rc2_evidence(state,number)==prepared.direct_sources[number],
                        "RC2 routine source differs")
        reader=base.Capture(lambda c:deepcopy(state) if c=={"op":"status"} else None,
                            self.controls,self.sink.readers)
        return json.loads(base.raw(reader.managed_normal(prepared.before,prepared.initial,prepared.plan,
               expected_control=control,routine_checkpoint=prepared.durable,expected_epoch=prepared.epoch)))

    def _compile(self,state,stage):
        active=state["active"]
        if active["kind"]=="routine" and stage=="desec":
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
