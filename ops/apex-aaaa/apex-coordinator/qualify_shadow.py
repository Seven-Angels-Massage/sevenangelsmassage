"""Explicit isolated HTTPS fixture qualification; never invoke production DNS.
Tokens supplied by the caller's temporary environment, never printed.
"""
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict
from copy import deepcopy
import http.client
import json
import os
import statistics
import threading
import time
import urllib.parse

HOST = "sam-apex-coordinator-shadow.sevenangelsmassage.workers.dev"
TOKENS = {a: os.environ["SHADOW_" + a.upper() + "_TOKEN"]
          for a in ("actions", "northflank", "operator")}
assert len(set(TOKENS.values())) == 3
thread = threading.local()
lock = threading.Lock()
timings = defaultdict(list)
checks = []
switches = []


def call(actor, command=None, *, path="/v1/fixture", expect=200):
    connection = getattr(thread, "connection", None)
    if connection is None:
        connection = thread.connection = http.client.HTTPSConnection(HOST, timeout=10)
    headers = {"Content-Type": "application/json"}
    if actor:
        headers["Authorization"] = "Bearer " + TOKENS.get(actor, "0" * 64)
    body = json.dumps(command if command is not None else {}, separators=(",", ":"))
    started = time.perf_counter()
    # Never retry mutation requests after an uncertain transport.
    connection.request("POST", path, body, headers)
    response = connection.getresponse()
    content = response.read()
    elapsed = 1000 * (time.perf_counter() - started)
    try:
        data = json.loads(content)
    except ValueError:
        data = {"non_json_status": response.status}
    if expect is not None:
        assert response.status == expect, (path, command.get("op") if command else None, response.status, data)
    with lock:
        if response.status == 200:
            timings[command.get("op", path) if command else path].append(elapsed)
    return response.status, data.get("result", data)


def status(actor="operator"):
    return call(actor, {"op": "status"})[1]


def checkpoint(digest, addresses):
    return {"digest": digest * 64, "records": sorted(addresses)}


def vector():
    return {str(k): {"revision": "2000-01-01T00:00:00Z", "mode": "START"}
            for k in (4, 25, 32)}


def change(c, issue, mode, second, actor="actions"):
    c = deepcopy(c)
    c[issue] = {"revision": f"2000-01-01T00:00:{second:02d}Z", "mode": mode}
    call(actor, {"op": "observe", "control": c})
    return c


def activation(actor, c, cp):
    return call("operator", {"op":"activate","epoch":status()["epoch"],"owner":actor,
                "control":c,"evidence":"e"*64,"ordinaryCheckpoint":cp})[1]["epoch"]


def reserve_cmd(c, kind="ordinary-normal", issue=None, mode=None, proposed=None):
    s = status()
    stages = ["recovery", "desec"] if kind == "ordinary-normal" else (
        ["recovery","cloudflare","desec"] if issue == "32" else ["cloudflare","desec"])
    return {"op":"reserve","epoch":s["epoch"],"control":c,"kind":kind,"issue":issue,"mode":mode,
            "previousOrdinaryCheckpoint":s["ordinaryCheckpoint"]["digest"],
            "plan":{"source":"b"*64,"targets":{k:{"recovery":"1","cloudflare":"3","desec":"2"}[k]*64
                                               for k in stages},"ordinaryCheckpoint":proposed}}


def begin(actor, e, stage, expect=200):
    return call(actor, {"op":"begin-stage","epoch":e,"stage":stage,"source":"b"*64},expect=expect)


def receipt(actor, e, stage, uncertain=False):
    return call(actor, {"op":"receipt","epoch":e,"stage":stage,
                "readback":None if uncertain else {"recovery":"1","cloudflare":"3","desec":"2"}[stage]*64})[1]


def settle(actor, e, stage):
    begin(actor,e,stage)
    assert receipt(actor,e,stage)["status"] == "verified"


def complete(actor,e,expect=200):
    return call(actor,{"op":"complete","epoch":e,"source":"b"*64},expect=expect)[1]


def mark(name):
    checks.append(name)


def main():
    c = vector()
    old = checkpoint("a",["192.0.2.10","2001:db8::10"])
    new = checkpoint("c",["192.0.2.20","2001:db8::20"])
    call(None,{"op":"status"},expect=401)
    call("unknown",{"op":"status"},expect=401)
    call("actions",{"op":"status","actor":"operator"},expect=400)
    invalid = deepcopy(c); invalid["4"]["revision"]="2026-12-13T00:00:00Z"
    call("actions",{"op":"observe","control":invalid},expect=400)
    call("actions",path="/v1/fixture-restart",expect=403)
    mark("auth/spoof/live revision rejected")
    assert status()["owner"] is None
    mark("starts frozen")
    activation("actions",c,old)
    cmd=reserve_cmd(c,proposed=new)
    # Independent HTTPS clients race against the same persisted epoch.
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses=list(pool.map(lambda actor:call(actor,cmd,expect=None),["actions","northflank"]))
    assert sorted(r[0] for r in responses)==[200,409] and responses[0][0]==200
    e=responses[0][1]["epoch"]
    assert status()["active"]["epoch"]==e
    mark("cross-identity exclusive reservation")
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda stage:begin("actions",e,stage),["recovery","desec"]))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda stage:receipt("actions",e,stage),["recovery","desec"]))
    assert all(r["status"]=="verified" for r in results)
    complete("actions",e)
    assert status()["ordinaryCheckpoint"]==new
    mark("parallel normal-only stages")
    cmd=reserve_cmd(c,proposed=old)
    with ThreadPoolExecutor(max_workers=2) as pool:
        rr=list(pool.map(lambda _:call("actions",cmd,expect=None),range(2)))
    assert sorted(r[0] for r in rr)==[200,409]
    e=next(r[1]["epoch"] for r in rr if r[0]==200)
    call("actions",{"op":"cancel-unstarted","epoch":e})
    mark("same-identity simultaneous reservation and replay rejected")
    for second,(issue,mode) in enumerate([("32","STOP"),("32","START"),("4","STOP"),("4","START"),
                                         ("25","STOP"),("25","START")],1):
        started=time.perf_counter()
        c=change(c,issue,mode,second)
        cmd=reserve_cmd(c,"switch",issue,mode,new if issue=="32" else None)
        e=call("actions",cmd)[1]["epoch"]
        if issue=="32" and mode=="STOP":
            begin("actions",e,"desec",409)
            begin("actions",e,"cloudflare",409)
            settle("actions",e,"recovery")
        if issue=="32" and mode=="START":
            begin("actions",e,"recovery",409)
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda stage:settle("actions",e,stage),["cloudflare","desec"]))
        if issue=="32" and mode=="START":
            settle("actions",e,"recovery")
        complete("actions",e)
        assert status()["applied"][issue]==c[issue]
        call("actions",{**cmd,"epoch":status()["epoch"]},expect=409)
        switches.append({"case":issue+" "+mode,"synthetic_receipt_ms":round((time.perf_counter()-started)*1000,2)})
    mark("six switch receipts and switch replay rejected")
    c=change(c,"4","STOP",7)
    c=change(c,"25","START",8)
    call("actions",reserve_cmd(c,"switch","25","START"),expect=409)
    e=call("actions",reserve_cmd(c,"switch","4","STOP"))[1]["epoch"]
    for stage in ("cloudflare","desec"):settle("actions",e,stage)
    complete("actions",e)
    e=call("actions",reserve_cmd(c,"switch","25","START"))[1]["epoch"]
    for stage in ("cloudflare","desec"):settle("actions",e,stage)
    complete("actions",e)
    mark("pending STOP outranks START")
    e=call("actions",reserve_cmd(c,proposed=old))[1]["epoch"]
    settle("actions",e,"recovery")
    begin("actions",e,"desec")
    assert receipt("actions",e,"desec",True)["status"]=="uncertain"
    before=status()
    assert before["ordinaryCheckpoint"]==new and before["active"]["plan"]["ordinaryCheckpoint"]==old
    inst=call("operator",path="/v1/fixture-instance")[1]["instance"]
    call("operator",path="/v1/fixture-restart",expect=503)
    after=status()
    newinst=call("operator",path="/v1/fixture-instance")[1]["instance"]
    assert newinst!=inst and after==before
    complete("actions",e,409)
    begin("actions",e,"desec",409)
    call("northflank",reserve_cmd(c,proposed=old),expect=409)
    mark("actual forced restart: state, in-flight uncertainty, old ownership persisted")
    call("actions",{"op":"recover-to-frozen","epoch":e,"evidence":"e"*64},expect=409)
    call("operator",{"op":"recover-to-frozen","epoch":e,"evidence":"e"*64})
    assert status()["owner"] is None
    activation("northflank",c,new)
    call("actions",reserve_cmd(c,proposed=old),expect=409)
    e=call("northflank",reserve_cmd(c,proposed=old))[1]["epoch"]
    for stage in ("desec","recovery"):settle("northflank",e,stage)
    complete("northflank",e)
    call("operator",{"op":"freeze","epoch":status()["epoch"],"evidence":"f"*64})
    assert status()["owner"] is None and status()["active"] is None
    mark("separate operator recovery/freeze and Northflank enrollment")
    # Ten steady-state status calls from the same warm connection.
    for _ in range(10):status()
    print("QUALIFICATION_OK",len(checks),json.dumps(checks,separators=(",",":")),flush=True)
    print("SWITCH_FIXTURES",json.dumps(switches,separators=(",",":")),flush=True)
    for step in ("status","reserve","begin-stage","receipt","complete"):
        v=timings[step]
        print("HTTPS_MS",step,len(v),*(round(x,2) for x in (min(v),statistics.median(v),max(v))),flush=True)
    print("FINAL_FROZEN",status()["owner"] is None,flush=True)


if __name__=="__main__":
    main()
