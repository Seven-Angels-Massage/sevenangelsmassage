"""Draft Actions admission, NOT a DNS proxy. No fallback to direct providers.

The private receiver must obtain owner, issue state, policy and a new plan
independently. Only its authenticated terminal result can release a receipt.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import time
from threading import Condition, Lock

import requests

import apex_switch
import chat_notify
from warm_provider_adapters import require

PATH = "/v1/apex-actions-wake"
MAX = 96 * 1024
KINDS = ("routine", "bunny", "switch")


def mac(key, purpose, data):
    require(isinstance(key,str) and re.fullmatch("[a-f0-9]{64}",key),"Missing admission key")
    return hmac.new(bytes.fromhex(key),b"sam-apex-actions-v1\n"+purpose+b"\n"+data,hashlib.sha256).hexdigest()


def encode(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def event_id(event):
    if event is None:
        return None
    number,state,_,stamp=event
    require(number in (4,25,32) and state in ("open","closed"),"Unknown switch")
    return [number,state,chat_notify.stamp(stamp)]


def validate_result(value,kind,event):
    require(type(value) is dict and set(value)=={"status","receipt"},"Unexpected broker response")
    if kind=="switch":
        require(event is not None and value["status"]=="api-verified","Switch not confirmed")
        apex_switch.validate_receipt(value["receipt"],event,apex_switch.VALIDATE)
    else:
        require(event is None and value=={"status":"routine-verified","receipt":None},
                "Routine not confirmed")


def receive(raw,signature,*,key,revision,consume,authorize,execute,now=time.time):
    """Trusted service only. consume must atomically persist run ID + nonce.
    authorize compares live control, deployment, owner and pause policy.
    execute uses broker-backed runtime only; never expose these callbacks.
    """
    require(type(raw) is bytes and len(raw)<=2048 and
            hmac.compare_digest(mac(key,b"wake",raw),signature),"Invalid wake")
    req=json.loads(raw)
    require(type(req) is dict and encode(req)==raw and
            set(req)=={"run","nonce","stamp","kind","event","revision"} and
            req["kind"] in KINDS and req["revision"]==revision and
            re.fullmatch("[a-f0-9]{40}",revision) and re.fullmatch("[1-9][0-9]{0,19}",req["run"]) and
            re.fullmatch("[a-f0-9]{32}",req["nonce"]) and type(req["stamp"]) is int and
            -5<=now()-req["stamp"]<=30,"Invalid wake context")
    kind=req["kind"]
    allowed,event=authorize(kind)
    require(allowed is True,"Controller not authorized")
    require((kind=="switch")== (event is not None) and event_id(event)==req["event"],
            "Stale or mismatched event")
    require(consume(req["run"],req["nonce"],req["stamp"]) is True,"Duplicate wake")
    value=execute(kind,event)
    validate_result(value,kind,event)
    result=encode({"request":hashlib.sha256(raw).hexdigest(),"result":value})
    require(len(result)<=MAX,"Oversize result")
    return result,mac(key,b"receipt",result)


def submit(kind,event,*,origin,key,revision,run,session):
    require(kind in KINDS and (kind=="switch")== (event is not None) and
            re.fullmatch(r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)+",origin),"Invalid broker enrollment")
    raw=encode(dict(run=run,nonce=secrets.token_hex(16),stamp=int(time.time()),
                    kind=kind,event=event_id(event),revision=revision))
    session.trust_env=False
    with session.post(origin+PATH,data=raw,headers={"Content-Type":"application/json","Accept-Encoding":"identity",
                      "X-SAM-Signature":mac(key,b"wake",raw)},timeout=(5,180),
                      allow_redirects=False,verify=True,stream=True) as response:
        require(response.status_code==200,"Broker rejected or uncertain")
        # The MAC covers canonical JSON, never the compressed transfer bytes.
        # Refuse unexpected encodings without decompressing an unbounded response.
        require(response.headers.get("Content-Encoding","identity").strip().lower()=="identity",
                "Unexpected receipt encoding")
        data=response.raw.read(MAX+1)
        require(len(data)<=MAX and hmac.compare_digest(mac(key,b"receipt",data),
                response.headers.get("X-SAM-Signature","")),"Invalid receipt signature")
    obj=json.loads(data)
    require(encode(obj)==data and set(obj)=={"result","request"} and
            obj["request"]==hashlib.sha256(raw).hexdigest(),"Unbound receipt")
    validate_result(obj["result"],kind,event)
    return obj["result"]["receipt"]


def runtime_executor(components, *, bunny_only):
    """Service-side binding. The isolated Bunny path must never run a full tick."""
    from warm_broker import BrokerReserved
    from warm_notifications import VERIFIED
    runtime=components.runtime
    require(runtime.actor=="actions" and isinstance(runtime.reserved,BrokerReserved),
            "Actions requires broker-only runtime")

    writer = Lock()
    progress = Condition()
    generation = 0

    def run(kind,event):
        if kind=="bunny":
            require(bunny_only() is True,"Bunny completion not verified")
        elif kind=="routine":
            outcome=runtime.tick(scheduled=True, routine_only=True)
            reported=components.reporter.scheduled(outcome)
            require(outcome.status in VERIFIED and outcome.cycle and
                    reported in ("acknowledged","no-heartbeat"),"Routine held")
        elif kind=="switch":
            outcome=runtime.tick(scheduled=False, requested=event)
            if outcome.status in ("stop-pending","superseded","discovery-superseded"):
                return outcome.status
            require(outcome.status=="api-verified" and outcome.report is not None,
                    "Switch proof missing")
            result={"status":"api-verified","receipt":outcome.report.receipt}
            validate_result(result,kind,event)
            return result
        else:
            raise ValueError("Unknown operation")
        return {"status":"routine-verified","receipt":None}

    def execute(kind, event, *, recheck=None):
        nonlocal generation
        # Authentication and durable replay protection precede this gate.
        # Interrupt read-only discovery immediately, never an in-flight write.
        if kind == "switch":
            components.probes.wake()
        deadline = time.monotonic() + 150
        for _ in range(80):
            remaining = deadline - time.monotonic()
            require(remaining > 0 and writer.acquire(timeout=remaining), "Writer wait expired")
            try:
                if recheck is not None:
                    recheck()
                result = run(kind, event)
                if isinstance(result, dict):
                    if kind == "switch":
                        with progress:
                            generation += 1
                            progress.notify_all()
                    return result
                with progress:
                    seen = generation
            finally:
                writer.release()
            # Only pre-reservation outcomes reach here. A pending STOP must
            # get its own authenticated request and its own exact receipt.
            if result == "stop-pending":
                with progress:
                    progress.wait_for(lambda: generation != seen,
                                      timeout=min(2.0, max(0, deadline-time.monotonic())))
        require(False, "Switch revisions did not settle")
    return execute


def main():
    e=os.environ
    require(e.get("GITHUB_REPOSITORY")==chat_notify.REPOSITORY and
            e.get("GITHUB_REF")=="refs/heads/main" and e.get("GITHUB_RUN_ATTEMPT")=="1" and
            e.get("ENROLLED")=="true","No verified Actions enrollment")
    kind=e["WAKE_KIND"]
    require(e["GITHUB_EVENT_NAME"] in (("issues",) if kind=="switch" else
            ("workflow_dispatch","schedule")),"Unexpected event")
    event=apex_switch.read_event() if kind=="switch" else None
    with requests.Session() as session:
        receipt=submit(kind,event,origin=e["BROKER_ORIGIN"],key=e["ACTIONS_WAKE_KEY"],
                       revision=e["GITHUB_SHA"],run=e["GITHUB_RUN_ID"],session=session)
    if receipt is not None:
        with Path(e["APEX_SWITCH_TARGET_PATH"]).open("xb") as f:
            f.write(encode(receipt))
        with open(e["GITHUB_OUTPUT"],"a",encoding="utf-8") as f:
            print("applied=true",file=f)


if __name__=="__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Broker admission or result unconfirmed. Hold for independent reconciliation.") from None
