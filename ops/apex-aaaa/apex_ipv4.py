#!/usr/bin/env python3
"""Opt-in IPv4 backups in the existing serialized apex workflow.
Fixed Netlify A is never deleted; no DNSSEC or www writes.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import controller as c
import dual_controller as d
import chat_notify as n
import reconcile_state as m
import requests

ARTIFACT = "apex-ipv4-backup-state-v1"
A_URL = c.API_DOMAIN + "rrsets/@/A/"
TTL = d.TTL
FIXED = d.APEX_A
COMMENT = d.MANAGED_A_COMMENT

def empty():
    return {"version":1,"source":None,"providers":{"cloudflare":None,"desec":None},
            "control":"unknown","endpoints":None,"endpoints_verified_at":None,
            "alert":None,"pending":[],"saved_at":None,
            "baseline":None,"known_desec":[],"publication_verified":False}

def validate(v):
    new_fields = {"baseline", "known_desec", "publication_verified"}
    if isinstance(v, dict) and set(v) == set(empty()) - new_fields:
        # The first controller stored only the managed addresses for deSEC.
        providers = v.get("providers")
        if isinstance(providers, dict) and isinstance(providers.get("desec"), list):
            values = sorted([FIXED, *d.cf_ipv4_records(providers["desec"])])
            v = {**v, "providers": {**providers, "desec": values},
                 "baseline": [FIXED], "known_desec": values, "publication_verified": False}
        else:
            v = {**v, "baseline": None, "known_desec": [], "publication_verified": False}
    if not isinstance(v,dict) or set(v)!=set(empty()) or type(v["version"]) is not int or v["version"]!=1:
        raise n.NotificationError("Invalid IPv4 checkpoint")
    if v["control"] not in ("open","closed","unknown") or not isinstance(v["providers"],dict) or set(v["providers"])!={"cloudflare","desec"}:
        raise n.NotificationError("Invalid IPv4 checkpoint")
    for values in (v["source"], v["providers"]["cloudflare"]):
        if values is not None and (not isinstance(values, list) or list(d.cf_ipv4_records(values)) != values):
            raise n.NotificationError("Invalid managed IPv4 checkpoint addresses")
    for values in (v["baseline"], v["providers"]["desec"]):
        if values is not None and (not isinstance(values, list) or FIXED not in values
                                  or list(d.apex_ipv4_records(values)) != values):
            raise n.NotificationError("Invalid apex IPv4 checkpoint addresses")
    if (not isinstance(v["known_desec"], list)
            or list(d.apex_ipv4_records(v["known_desec"], limit=130)) != v["known_desec"]
            or type(v["publication_verified"]) is not bool):
        raise n.NotificationError("Invalid IPv4 reconciliation checkpoint")
    if v["endpoints"] is None:
        if v["endpoints_verified_at"] is not None:raise n.NotificationError("Invalid IPv4 endpoints")
    else:
        if m.normalize_endpoints(v["endpoints"])!=v["endpoints"]:raise n.NotificationError("Invalid IPv4 endpoints")
        n.parsed_time(v["endpoints_verified_at"])
    if v["saved_at"] is not None:n.parsed_time(v["saved_at"])
    if v["alert"] is not None and (not isinstance(v["alert"],str) or not re.fullmatch(r"[a-f0-9]{64}",v["alert"])):
        raise n.NotificationError("Invalid IPv4 alert checkpoint")
    if not isinstance(v["pending"],list) or len(v["pending"])>8 or any(not isinstance(x,str) or not 1<=len(x)<=8000 for x in v["pending"]):
        raise n.NotificationError("Invalid IPv4 notification queue")
    return v

class Store(m.Store):
    def __init__(self,token,repository_id,http=None):
        n.GitHub.__init__(self,token,repository_id,http,artifact_name=ARTIFACT,validator=validate)

@dataclass(frozen=True)
class CFIPv4State:
    fixed_id: str
    records: tuple
    ready: bool
    baseline: tuple = (FIXED,)

    def matches(self,desired):
        return self.ready and tuple(sorted(r.address for r in self.records))==desired

class CloudflareA(d.Cloudflare):
    def apex_snapshot(self):
        apex = [r for r in self.list_name(c.DOMAIN) if r.get("type") == "A"]
        if not d.apex_a_ready(apex):
            raise d.CFError("CF_CONFIG_GUARD")
        if (any(not isinstance(r.get("id"), str) or not re.fullmatch(r"[0-9a-f]{32}", r["id"]) for r in apex)
                or len({r["id"] for r in apex}) != len(apex)):
            raise d.CFError("CF_API_RESPONSE")
        fixed = next(r["id"] for r in apex if r["content"] == FIXED)
        baseline = tuple(sorted(r["content"] for r in apex if r.get("comment") != COMMENT))
        backups = tuple(sorted((d.CFRecord(r["id"], r["content"], TTL, False)
                                for r in apex if r.get("comment") == COMMENT), key=lambda r: r.id))
        return CFIPv4State(fixed, backups, True, baseline)

    def snapshot(self):
        cn = [r for r in self.list_name(d.SOURCE) if r.get("type") in {"A", "AAAA", "CNAME"}]
        if (len(cn) != 1 or cn[0].get("type") != "CNAME"
                or cn[0].get("content") != d.SOURCE_CNAME or cn[0].get("proxied") is not True):
            raise d.CFError("CF_CONFIG_GUARD")
        return self.apex_snapshot()
    def replace(self,initial,desired,*,guard=None):
        desired=d.cf_ipv4_records(desired)
        current=self.snapshot()
        if current!=initial:raise d.CFError("CF_CONCURRENT_CHANGE")
        if set(desired) & set(current.baseline):raise d.CFError("CF_SCOPE_GUARD")
        if current.matches(desired):return False
        existing={r.address:r for r in current.records}
        deletes=[{"id":r.id} for ip,r in existing.items() if ip not in desired]
        posts=[{"type":"A","name":c.DOMAIN,"content":ip,"ttl":TTL,"proxied":False,"comment":COMMENT}
               for ip in desired if ip not in existing]
        if any(x["id"]==current.fixed_id for x in deletes):raise d.CFError("CF_SCOPE_GUARD")
        if guard is None or not guard():raise d.CFError("CF_CONCURRENT_CHANGE")
        self.request("POST",payload={"deletes":deletes,"patches":[],"posts":posts})
        try:after=self.snapshot()
        except c.ControllerError as exc:raise d.CFError("CF_API_WRITE_VERIFY",uncertain=True) from exc
        if after.fixed_id != current.fixed_id or after.baseline != current.baseline or not after.matches(desired):
            raise d.CFError("CF_API_WRITE_VERIFY", uncertain=True)
        return True

class DeSECA:
    """Exact apex A RRset, always containing the Netlify address."""
    def __init__(self,token,session=None):
        if not token or "\n" in token or "\r" in token:raise c.ControllerError("DESEC_A_TOKEN_MISSING")
        self.token=token;self.session=session or requests.Session()
    def request(self,method,records=None):
        if method=="GET" and records is None:url,payload=A_URL,None
        elif method=="PATCH" and records is not None:
            addresses = d.apex_ipv4_records(records)
            if FIXED not in addresses:
                raise c.ControllerError("DESEC_A_SCOPE_GUARD")
            url = c.API_BULK
            payload = [{"subname": "", "type": "A", "ttl": TTL, "records": list(addresses)}]
        else:raise c.ControllerError("DESEC_A_SCOPE_GUARD")
        try:
            r=self.session.request(method,url,json=payload,headers={"Authorization":"Token "+self.token,"Accept":"application/json"},timeout=(3,5),verify=True,allow_redirects=False)
        except requests.RequestException as e:raise c.ApiError("DESEC_A_TRANSPORT",uncertain=method=="PATCH") from e
        if r.status_code not in (200,201,204):
            raise c.ApiError("DESEC_A_HTTP_"+str(r.status_code),uncertain=method=="PATCH" and r.status_code>=500)
        if method=="PATCH":return None
        try:return r.json()
        except ValueError as e:raise c.ApiError("DESEC_A_RESPONSE") from e
    def snapshot(self):
        r=self.request("GET")
        if (not isinstance(r,dict) or r.get("domain",c.DOMAIN)!=c.DOMAIN or r.get("subname")!="" or r.get("type")!="A" or r.get("ttl")!=TTL or not isinstance(r.get("records"),list) or r["records"].count(FIXED)!=1):
            raise c.ControllerError("DESEC_A_CONFIG_GUARD")
        try:
            records = d.apex_ipv4_records(r["records"])
        except c.ControllerError as exc:
            raise c.ControllerError("DESEC_A_CONFIG_GUARD") from exc
        touched=r.get("touched")
        if touched is not None and not isinstance(touched,str):raise c.ControllerError("DESEC_A_RESPONSE")
        return c.Snapshot(records,TTL,touched)
    def replace(self,initial,desired,guard):
        desired = d.apex_ipv4_records(desired)
        if FIXED not in desired:
            raise c.ControllerError("DESEC_A_SCOPE_GUARD")
        current=self.snapshot()
        if current!=initial:raise c.ControllerError("DESEC_A_CONCURRENT_CHANGE")
        if current.records==desired:return False
        if not guard():raise c.ControllerError("DESEC_A_CONTROL_HOLD")
        self.request("PATCH",desired)
        after=self.snapshot()
        if after.records!=desired:raise c.ApiError("DESEC_A_WRITE_VERIFY",uncertain=True)
        return True

def https_ok(ip):
    try:
        if ip != FIXED:
            d.cf_ipv4_records([ip])
        r=subprocess.run(["curl","--noproxy","*","--silent","--show-error","--head","--max-time","5","--connect-timeout","3",
            "--resolve",c.DOMAIN+":443:"+ip,"--dump-header","-","--output","/dev/null","https://"+c.DOMAIN+"/"],
            capture_output=True,text=True,timeout=6)
        headers={};lines=r.stdout.splitlines()
        if r.returncode or not lines or not re.match(r"HTTP/\S+\s+301(?:\s|$)",lines[0]):return False
        for line in lines[1:]:
            if ":" in line:
                k,v=line.split(":",1);headers[k.lower()]=v.strip()
        sts=headers.get("strict-transport-security","").lower()
        ma=re.search(r"(?:^|;)\s*max-age=(\d+)(?:;|$)",sts)
        return (headers.get("location")=="https://www."+c.DOMAIN+"/" and ma is not None
                and int(ma.group(1))>=31536000 and "includesubdomains" in sts and "preload" in sts)
    except (OSError,subprocess.SubprocessError,c.ControllerError,ValueError):return False

def observe(state,now,sleep=time.sleep):
    diag={};samples=[];endpoints={};trusted=False;previous=m.recent_endpoints(state,now);candidate=None
    for i in range(c.ROUNDS):
        if i:sleep(c.ROUND_INTERVAL)
        endpoints,trusted=c.discover(diag,include_desec=False)
        if trusted:break
        if previous:
            next_candidate=d.fallback_candidates(previous,diag)
            if next_candidate is None:samples=[];candidate=None
            else:
                if next_candidate!=candidate:samples=[];candidate=next_candidate
                samples.append(d.sample(candidate,suspected=bool(samples and samples[-1].all_cf_down),rrtype="A"))
                previous=candidate
    if not trusted:
        action,desired,reason=d.decide(samples,False,len(samples)==c.ROUNDS)
    else:
        samples=[d.sample(endpoints,rrtype="A")]
        source=d.common_records(samples)
        if source and samples[0].cf_soa_ok and state["source"]==list(source):
            action,desired,reason="sync",source,"DUAL_SYNC"
        else:
            for _ in range(c.ROUNDS-1):
                sleep(c.ROUND_INTERVAL)
                samples.append(d.sample(endpoints,suspected=samples[-1].all_cf_down,rrtype="A"))
            action,desired,reason=d.decide(samples,True)
    if action=="sync":
        with ThreadPoolExecutor(max_workers=min(8,len(desired))) as pool:
            tls=list(pool.map(https_ok,desired))
        if not all(tls):return "hold",(),"A_HTTPS_HOLD",len(samples)
    if trusted and (action=="sync" or reason=="DUAL_SOURCE_NODATA"):
        m.remember_endpoints(state,endpoints,now);state["source"]=list(desired)
    return action,desired,reason,len(samples)

def run(state,apply=False,*,environ=None,reader=None,cf_api=None,ds_api=None,invalidate=None,now=None,observer=observe):
    env=os.environ if environ is None else environ
    now=now or datetime.now(timezone.utc);state=deepcopy(validate(state))
    reader=reader or (lambda:c.read_maintenance_state(env.get("GITHUB_TOKEN","")))
    maintenance=c.checked_maintenance(reader)
    result={"rrtype":"A","source_query":d.SOURCE,"fixed_netlify":FIXED,"ttl":TTL,"mode":"apply" if apply else "observe",
            "control":maintenance.state,"status":"HOLD","action":"hold","reason":"A_CONTROL_HOLD","rounds":0,
            "backup_addresses":[],"providers":{"cloudflare":"RETAINED","desec":"RETAINED"}}
    if maintenance.state not in ("open","closed"):return result,state
    if apply and (env.get("APEX_A_BACKUP_MODE")!="enabled" or env.get("EXCLUSIVE_APEX_A_OWNER")!="true" or env.get("APEX_AAAA_DUAL_MODE")!="enabled" or env.get("EXCLUSIVE_APEX_AAAA_OWNER")!="true"):
        return result,state
    if maintenance.state=="closed":action,desired,reason,rounds="withdraw",(),"DUAL_STOP",0
    else:action,desired,reason,rounds=observer(state,now)
    desired=d.cf_ipv4_records(desired)
    result.update(action=action,reason=reason,rounds=rounds,backup_addresses=list(desired))
    if action=="hold":return result,state
    if not apply:
        result["status"]="OBSERVE";return result,state
    if (cf_api is None and not env.get("CLOUDFLARE_APEX_AAAA_TOKEN")) or (ds_api is None and not env.get("DESEC_APEX_A_TOKEN")):
        result.update(status="HOLD",reason="A_CREDENTIALS_MISSING");return result,state
    cf_api=cf_api or CloudflareA(env["CLOUDFLARE_APEX_AAAA_TOKEN"])
    ds_api=ds_api or DeSECA(env["DESEC_APEX_A_TOKEN"])
    force_stop = maintenance.state == "closed" and (
        state["control"] != "closed" or env.get("MAINTENANCE_REQUEST") == "true")
    cf_down = reason == "DUAL_DNS_DOWN"
    try:
        cf_initial = cf_api.apex_snapshot()
        baseline = cf_initial.baseline
    except d.CFError as exc:
        unavailable = exc.code in {"CF_API_TRANSPORT", "CF_API_HTTP_500", "CF_API_HTTP_502",
                                   "CF_API_HTTP_503", "CF_API_HTTP_504"}
        if not (cf_down and unavailable and state["baseline"]):
            result.update(reason=exc.code)
            return result, state
        cf_initial = None
        baseline = tuple(state["baseline"])

    # Untagged values are Cloudflare's ordinary apex A records. When one also
    # appears in the discovered source, its ordinary ownership wins.
    desired = tuple(address for address in desired if address not in baseline)
    desec_target = d.apex_ipv4_records(sorted({*baseline, *desired}))
    managed_cf = {r.address for r in cf_initial.records} if cf_initial else set()
    known_desec = {*baseline, *managed_cf, *desired, *state["known_desec"],
                   *(state["providers"]["desec"] or ())}
    result.update(backup_addresses=list(desired), ordinary_addresses=list(baseline))
    state["baseline"] = list(baseline)
    state["control"] = maintenance.state
    need_cf = not cf_down and not cf_initial.matches(desired)
    need_ds = force_stop or state["providers"]["desec"] != list(desec_target)
    guard = lambda: c.checked_maintenance(reader).state == maintenance.state
    if need_cf or need_ds:
        if invalidate is None or not guard():
            result.update(reason="A_STATE_OR_CONTROL_HOLD")
            return result, state
        if cf_initial is not None:
            try:
                if cf_api.snapshot() != cf_initial:
                    raise d.CFError("CF_CONCURRENT_CHANGE")
            except d.CFError as exc:
                result.update(reason=exc.code)
                return result, state
        try:
            invalidate()
        except (n.NotificationError, OSError):
            result.update(reason="A_STATE_INVALIDATION_FAILED")
            return result, state
        state["publication_verified"] = False
        if need_cf:
            state["providers"]["cloudflare"] = None
        if need_ds:
            state["providers"]["desec"] = None

    def error_code(exc):
        code = str(exc)
        return code if re.fullmatch(r"(?:CF|DESEC_A)_[A-Z0-9_]{1,80}", code) else "API_UNCONFIRMED"

    def reconcile_desec():
        if not need_ds:
            return "CHECKPOINT_VERIFIED"
        try:
            initial = ds_api.snapshot()
            if not set(initial.records) <= known_desec:
                return "DESEC_A_UNMANAGED_ADDRESSES"
            # Remember only values actually read or attempted so a retry can
            # recognize our previous writes and preserve everything else.
            state["known_desec"] = sorted({*initial.records, *desec_target})

            def desec_guard():
                return guard() and (cf_initial is None or cf_api.apex_snapshot().baseline == baseline)

            changed = ds_api.replace(initial, desec_target, desec_guard)
            state["known_desec"] = list(desec_target)
            return "API_CHANGED_VERIFIED" if changed else "API_VERIFIED"
        except c.ControllerError as exc:
            return error_code(exc)

    def reconcile_cloudflare():
        if cf_down:
            return "RETAINED_DNS_DOWN"
        if not need_cf:
            return "API_VERIFIED"
        try:
            changed = d.safe_cf_replace(cf_api, cf_initial, desired, guard)
            return "API_CHANGED_VERIFIED" if changed else "API_VERIFIED"
        except c.ControllerError as exc:
            return error_code(exc)

    # Classify deSEC values before removing Cloudflare's ownership metadata.
    # The writes may still finish independently when a provider is unavailable.
    ds_result = reconcile_desec()
    cf_result = reconcile_cloudflare()
    result["providers"] = {"cloudflare": cf_result, "desec": ds_result}
    valid = {"API_CHANGED_VERIFIED", "API_VERIFIED", "CHECKPOINT_VERIFIED"}
    if cf_result in valid:
        state["providers"]["cloudflare"] = list(desired)
    if ds_result in valid:
        state["providers"]["desec"] = list(desec_target)
    complete = ds_result in valid and (cf_result in valid or cf_down)
    result["status"] = ("STOPPED" if maintenance.state == "closed" else
                        "ACTIVE" if action == "sync" else "AUTO_WITHDRAWN") if complete else "PARTIAL"
    return result,state

def verify_publication(expected, sleep=time.sleep):
    """Read the signed apex A RRset directly from every published nameserver."""
    names = (*c.CF_NS, *c.DESEC_NS)
    endpoints, trusted = c.discover()
    if not trusted or any(not endpoints.get(name) for name in names):
        print("IPv4 publication audit: authoritative nameserver discovery uncertain", flush=True)
        return False
    targets = [(name, ip) for name in names for ip in endpoints[name]]

    def probe(target):
        name, ip = target
        answer, signed_at_ttl = d.probe(ip, c.OWNER, rrtype="A")
        return {"nameserver": name, "endpoint": ip, "addresses": list(answer.records),
                "signed_at_ttl": signed_at_ttl,
                "verified": signed_at_ttl and answer.state == "healthy" and answer.records == expected}

    for attempt in range(3):
        if attempt:
            sleep(5)
        with ThreadPoolExecutor(max_workers=min(12, len(targets))) as pool:
            rows = list(pool.map(probe, targets))
        print(json.dumps({"ipv4_authoritative_audit": rows}, sort_keys=True), flush=True)
        if all(row["verified"] for row in rows):
            netlify_ok = https_ok(FIXED)
            print(json.dumps({"netlify_pinned_https_verified": netlify_ok}), flush=True)
            return netlify_ok
    return False


def transition(state,result,run_url):
    stable={k:result[k] for k in ("status","reason","control","backup_addresses")}
    stable["providers"]={k:("VERIFIED" if v in ("API_VERIFIED","API_CHANGED_VERIFIED","CHECKPOINT_VERIFIED") else v) for k,v in result["providers"].items()}
    fp=n.fingerprint(stable)
    if state["alert"]!=fp:
        message=("SAM APEX IPv4 Backup — "+result["status"]+"\n"+c.DOMAIN+"\nFixed Netlify A protected: "+FIXED+
                 "\nDesired Cloudflare backups: "+(", ".join(result["backup_addresses"]) or "none")+
                 "\nDecision: "+result["reason"]+"\n"+json.dumps(result["providers"],sort_keys=True)+"\n"+run_url)
        state["pending"]=(state["pending"]+[message])[-8:];state["alert"]=fp
    return state

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--apply",action="store_true");p.add_argument("--prune",action="store_true")
    args=p.parse_args()
    trusted=os.getenv("GITHUB_REPOSITORY")==n.REPOSITORY and os.getenv("GITHUB_REF")=="refs/heads/main" and os.getenv("GITHUB_WORKFLOW_REF")==n.REPOSITORY+"/"+n.WORKFLOW_PATH+"@refs/heads/main"
    if (args.apply or args.prune) and not trusted:raise SystemExit("IPv4 writes restricted to the existing main workflow")
    if args.prune:
        Store(os.environ["GITHUB_TOKEN"],os.environ["GITHUB_REPOSITORY_ID"]).prune();return 0
    store=None
    if args.apply:
        try:
            store=Store(os.environ["GITHUB_TOKEN"],os.environ["GITHUB_REPOSITORY_ID"])
            saved,_=store.restore()
        except (n.NotificationError,c.ControllerError,ValueError,OSError):
            print("IPv4 checkpoint unavailable; no DNS writes authorized");return 1
    else:saved=None
    before=deepcopy(saved if saved is not None else empty())
    invalidated=False
    def invalidate():
        nonlocal invalidated
        store.invalidate();invalidated=True
    result,state=run(before,args.apply,invalidate=invalidate if store else None)
    print(json.dumps(result,sort_keys=True),flush=True)
    if not args.apply:
        netlify_ok = https_ok(FIXED)
        print(json.dumps({"netlify_pinned_https_verified": netlify_ok}), flush=True)
        return 0 if result["status"] == "OBSERVE" and netlify_ok else 1
    publication_required = result["status"] in ("ACTIVE", "STOPPED")
    if publication_required and not state["publication_verified"]:
        state["publication_verified"] = verify_publication(tuple(state["providers"]["desec"]))
    transition(state,result,"https://github.com/"+n.REPOSITORY+"/actions/runs/"+os.environ["GITHUB_RUN_ID"])
    sent=0
    for message in state["pending"][:2]:
        try:n.deliver({"message":message},os.getenv("GOOGLE_CHAT_WEBHOOK_URL",""),store.http)
        except n.NotificationError:break
        state["pending"].pop(0);sent+=1
    if invalidated or before!=state or state["saved_at"] is None or (datetime.now(timezone.utc)-n.parsed_time(state["saved_at"])).total_seconds()>=86400:
        state["saved_at"]=n.stamp(datetime.now(timezone.utc))
        path=Path(os.environ["IPV4_STATE_PATH"])
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(json.dumps(validate(state),sort_keys=True)+"\n",encoding="utf8")
        with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf8") as f:f.write("persist_ipv4=true\n")
    print(f"IPv4 Chat acknowledged={sent}; pending={len(state['pending'])}")
    return 0 if (result["status"] in ("ACTIVE", "STOPPED", "AUTO_WITHDRAWN")
                 and (not publication_required or state["publication_verified"]) and not state["pending"]) else 1

if __name__=="__main__":sys.exit(main())
