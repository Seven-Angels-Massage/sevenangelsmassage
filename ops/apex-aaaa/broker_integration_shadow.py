"""Offline private broker integration; no HTTP listener, real tokens or deployment.

The injected sink is a synthetic provider API. The planner and compiler are
the existing exact apex implementation, but managed discovery inputs are fixture
proofs, not live eligibility. A separate Node SQLite process authenticates and
atomically claims stages. No network client or automatic retries in this module.
"""
from copy import deepcopy
from dataclasses import asdict
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import re
import subprocess
import time

import broker_scope_shadow as scope
import controller as dns
import ordinary_apex as ordinary
from warm_provider_adapters import Reserved, digest, require, pair, live_view

KEYS = ("APEX_ADMISSION_ACTIONS_KEY", "APEX_ADMISSION_NORTHFLANK_KEY",
        "APEX_OPERATOR_APPROVAL_KEY", "APEX_OPERATOR_VERIFIER_KEY", "SHADOW_BROKER_KEY")
SCRIPT = Path(__file__).parent / "apex-coordinator/broker_sqlite_fixture.mjs"

def raw(value):
    return json.dumps(value, separators=(",", ":"))

def mac(key, value):
    return hmac.new(bytes.fromhex(key), value.encode(), hashlib.sha256).hexdigest()

def writer_envelope(actor, key, command, *, path="/v1/apex-broker-shadow", nonce=None, stamp=None):
    body = raw(command)
    stamp = str(int(time.time() * 1000)) if stamp is None else str(stamp)
    nonce = nonce or secrets.token_hex(16)
    text = f"sam-apex-writer-v1\nPOST\n{path}\n{actor}\n{stamp}\n{nonce}\n{hashlib.sha256(body.encode()).hexdigest()}"
    return {"body": body, "actor": actor, "stamp": stamp, "nonce": nonce,
            "signature": mac(key, text)}

class Coordinator:
    """Subprocess fixture with independent persisted coordinator, not a DO."""
    def __init__(self, database, keys):
        require(set(keys) == set(KEYS) and len(set(keys.values())) == len(KEYS), "Distinct fixture identities")
        self.database, self.keys = str(database), dict(keys)

    def call(self, op, data=None, *, key=None):
        body = raw({"stamp": int(time.time()*1000), "op":op, "data":data})
        envelope = {"body":body,"signature":mac(key or self.keys["SHADOW_BROKER_KEY"],
                                                "sam-private-broker-shadow-v1\n"+body)}
        # Explicit minimal process environment: no API tokens from host.
        env = {"PATH":os.environ["PATH"], **self.keys}
        result = subprocess.run(["node",str(SCRIPT),self.database], input=raw(envelope),
                                text=True,capture_output=True,env=env,timeout=15,check=True)
        return json.loads(result.stdout)

    def now(self):
        return int(time.time()*1000)

    def writer_envelope(self, actor, key, command):
        return writer_envelope(actor,key,command,stamp=self.now())

    def authenticate_writer(self, envelope):
        require(set(envelope)=={"actor","stamp","nonce","body","signature"}, "Writer envelope")
        actor,stamp,nonce,body,signature=(envelope[k] for k in ("actor","stamp","nonce","body","signature"))
        now=self.now()
        require(actor in ("actions","northflank") and re.fullmatch(r"[0-9]{13}",stamp)
                and now-30000<=int(stamp)<=now+5000 and re.fullmatch(r"[a-f0-9]{32}",nonce)
                and re.fullmatch(r"[a-f0-9]{64}",signature) and len(body.encode())<=65536,
                "Writer identity/age/body")
        canonical=f"sam-apex-writer-v1\nPOST\n/v1/apex-broker-shadow\n{actor}\n{stamp}\n{nonce}\n{hashlib.sha256(body.encode()).hexdigest()}"
        require(hmac.compare_digest(signature,mac(self.keys["APEX_ADMISSION_"+actor.upper()+"_KEY"],canonical)),
                "Writer authentication")
        return json.loads(body)

    def state(self):
        return self.call("inspect")["state"]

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

class Broker:
    def __init__(self, coordinator, sink, controls, discovery, history=lambda _: ()):
        self.coordinator, self.sink, self.controls = coordinator, sink, controls
        self.discovery, self.history = discovery, history

    def independent_reserve(self, state, command):
        """Rebuild using only private fresh reads, not client journal/desired."""
        c = self.controls()
        reader = Capture(lambda cmd: deepcopy(state) if cmd == {"op":"status"} else None,
                         self.controls,self.sink.readers)
        if command["kind"]=="ordinary-normal":
            return json.loads(raw(reader.ordinary_normal()))
        require(command["kind"]=="switch","Only six switches and ordinary normal qualified")
        number = int(command["issue"])
        v = c[str(number)]
        closed = v["mode"]=="STOP"
        issue = dns.MaintenanceState("closed" if closed else "open",
                                     closed_at=v["revision"] if closed else None,
                                     updated_at=v["revision"])
        desired = self.discovery(number) if not closed and number != 32 else None
        hist = self.history(number) if number != 32 else ()
        return json.loads(raw(reader.switch(number,issue,desired=desired,history=hist)))

    def _fresh(self, state, *, final=False):
        a = state["active"]
        require(a and self.controls()==a["control"]==state["observed"],"Fresh authoritative controls required")
        j=a["plan"]["journal"]
        rows=self.sink.readers.source()
        current=live_view(rows)
        cf=a["stages"].get("cloudflare")
        unchanged=digest(rows)==a["plan"]["source"]
        changed=current==j["targets"].get("cloudflare")
        require((unchanged if cf in (None,"reserved") else
                 changed if cf=="verified" or final else unchanged or changed),
                "Cloudflare source drift")
        if final:
            if "desec" in a["stages"]:
                require(pair(self.sink.readers.bulk.snapshot_pair())==j["targets"]["desec"],"Final deSEC drift")
            if "recovery" in a["stages"]:
                require(self.sink.readers.store.read()[0]==j["targets"]["recovery"],"Final inventory drift")
        return rows

    def _compile(self,state,stage):
        self._fresh(state)
        a=state["active"]; p=a["plan"]; j=p["journal"]
        require(stage in p["targets"],"Stage not in approved plan")
        if a["kind"]=="switch" and a["issue"]!="32" and stage=="desec":
            require(a["stages"]["cloudflare"]=="verified","Managed Cloudflare stage first")
        target=j["targets"][stage]; expected=p["targets"][stage]
        if stage=="cloudflare":
            return scope.cloudflare(self.sink.cf_rows(),target,expected,source=p["source"])
        if stage=="desec":
            current=self.sink.readers.bulk.snapshot_pair()
            require(json.loads(raw({k:None if v is None else asdict(v) for k,v in current.items()}))==j["initial"],
                    "deSEC revision changed")
            initial={k:None if v is None else {"records":v["records"],"ttl":v["ttl"]} for k,v in j["initial"].items()}
            return scope.desec(pair(current),target,expected,initial=initial)
        require(stage=="recovery","Unknown sink")
        before,revision=self.sink.readers.store.read()
        prior=j["detail"].get("prior_recovery")
        if a["kind"]=="switch":
            require(prior and before==prior[0],"Recovery revision changed")
        return scope.recovery(before,revision,target,expected,
                              previous_digest=state["ordinaryCheckpoint"]["digest"],
                              expected_revision=prior[1] if prior else None)

    def _readback(self,stage):
        r=self.sink.readers
        if stage=="cloudflare": return live_view(r.source())
        if stage=="desec": return pair(r.bulk.snapshot_pair())
        return r.store.read()[0]

    def finish_claim(self,claim,evidence):
        return self.coordinator.call("finish",{"claim":claim,"evidence":evidence})

    def request(self,envelope,*,after_claim=lambda:None,after_send=lambda:None):
        """Broker alone compiles and dispatches; writer gets no raw request."""
        try:
            command=self.coordinator.authenticate_writer(envelope)
            op=command["op"]
            state=self.coordinator.state()
            verified=None; request=None
            if op=="reserve":
                require(command==self.independent_reserve(state,command),"Proposed plan differs from private planner")
            elif op=="observe":
                require(command["control"]==self.controls(),"False issue vector")
            elif op=="complete":
                self._fresh(state,final=True)
            elif op=="dispatch":
                stage=command["stage"]
                request=self._compile(state,stage)
                verified={"state":state,"stage":stage,"target":state["active"]["plan"]["targets"][stage]}
            elif op not in ("status","cancel-unstarted"):
                return {"accepted":False}
            result=self.coordinator.call("writer",{"envelope":envelope,"before":state,"verified":verified})
            if not result["accepted"] or op!="dispatch":return result
            claim=result["result"]
            # A lost process here leaves persisted in-flight, never reissued.
            after_claim()
            evidence={"terminal":False,"disposition":"unknown","readback":None}
            try:
                # One newly checked control vector before a single mutation.
                # A race after this check still holds the stage until settlement.
                require(self.controls()==result["state"]["active"]["control"],"Superseded after claim")
                require(self._compile(result["state"],stage)==request,"Source changed after claim")
                if request is not None:
                    self.sink.send(stage,request)
                after_send()
                evidence={"terminal":True,"disposition":"committed" if request else "no-op",
                          "readback":digest(self._readback(stage))}
            except Exception:
                pass
            return self.finish_claim(claim,evidence)
        except Exception:
            # A crash before receipt remains held. No repeat submit.
            return {"accepted":False}
