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
            "alert":None,"pending":[],"saved_at":None}

def validate(v):
    if not isinstance(v,dict) or set(v)!=set(empty()) or type(v["version"]) is not int or v["version"]!=1:
        raise n.NotificationError("Invalid IPv4 checkpoint")
    if v["control"] not in ("open","closed","unknown") or not isinstance(v["providers"],dict) or set(v["providers"])!={"cloudflare","desec"}:
        raise n.NotificationError("Invalid IPv4 checkpoint")
    for values in (v["source"],*v["providers"].values()):
        if values is not None and (not isinstance(values,list) or list(d.cf_ipv4_records(values))!=values):
            raise n.NotificationError("Invalid IPv4 checkpoint addresses")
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
    def matches(self,desired):
        return self.ready and tuple(sorted(r.address for r in self.records))==desired

class CloudflareA(d.Cloudflare):
    def snapshot(self):
        apex=[r for r in self.list_name(c.DOMAIN) if r.get("type")=="A"]
        cn=[r for r in self.list_name(d.SOURCE) if r.get("type") in {"A","AAAA","CNAME"}]
        if (not d.apex_a_ready(apex) or len(cn)!=1 or cn[0].get("type")!="CNAME"
                or cn[0].get("content")!=d.SOURCE_CNAME or cn[0].get("proxied") is not True):
            raise d.CFError("CF_CONFIG_GUARD")
        if any(not isinstance(r.get("id"),str) or not re.fullmatch(r"[0-9a-f]{32}",r["id"]) for r in apex):
            raise d.CFError("CF_API_RESPONSE")
        if len({r["id"] for r in apex})!=len(apex):raise d.CFError("CF_API_RESPONSE")
        fixed=next(r["id"] for r in apex if r["content"]==FIXED)
        backups=tuple(sorted((d.CFRecord(r["id"],r["content"],TTL,False) for r in apex if r["content"]!=FIXED),key=lambda r:r.id))
        return CFIPv4State(fixed,backups,True)
    def replace(self,initial,desired,*,guard=None):
        desired=d.cf_ipv4_records(desired)
        current=self.snapshot()
        if current!=initial:raise d.CFError("CF_CONCURRENT_CHANGE")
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
        if after.fixed_id!=current.fixed_id or not after.matches(desired):raise d.CFError("CF_API_WRITE_VERIFY",uncertain=True)
        return True

class DeSECA:
    """Exact apex A RRset, always containing the Netlify address."""
    def __init__(self,token,session=None):
        if not token or "\n" in token or "\r" in token:raise c.ControllerError("DESEC_A_TOKEN_MISSING")
        self.token=token;self.session=session or requests.Session()
    def request(self,method,records=None):
        if method=="GET" and records is None:url,payload=A_URL,None
        elif method=="PATCH" and records is not None:
            extras=d.cf_ipv4_records(records)
            url=c.API_BULK
            payload=[{"subname":"","type":"A","ttl":TTL,"records":sorted([FIXED,*extras])}]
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
        extras=d.cf_ipv4_records([x for x in r["records"] if x!=FIXED])
        if len(extras)!=len(r["records"])-1:raise c.ControllerError("DESEC_A_CONFIG_GUARD")
        touched=r.get("touched")
        if touched is not None and not isinstance(touched,str):raise c.ControllerError("DESEC_A_RESPONSE")
        return c.Snapshot(extras,TTL,touched)
    def replace(self,initial,desired,guard):
        desired=d.cf_ipv4_records(desired)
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
    force_stop=maintenance.state=="closed" and (state["control"]!="closed" or env.get("MAINTENANCE_REQUEST")=="true")
    state["control"]=maintenance.state;desired_list=list(desired);cf_down=reason=="DUAL_DNS_DOWN"
    need_cf=not cf_down and (force_stop or state["providers"]["cloudflare"]!=desired_list)
    need_ds=force_stop or state["providers"]["desec"]!=desired_list
    guard=lambda:c.checked_maintenance(reader).state==maintenance.state
    if need_cf or need_ds:
        if invalidate is None or not guard():
            result.update(status="HOLD",reason="A_STATE_OR_CONTROL_HOLD");return result,state
        try:invalidate()
        except (n.NotificationError,OSError):
            result.update(status="HOLD",reason="A_STATE_INVALIDATION_FAILED");return result,state
        if need_cf:state["providers"]["cloudflare"]=None
        if need_ds:state["providers"]["desec"]=None
    def one(name,api,needed):
        if name=="cloudflare" and cf_down:return "RETAINED_DNS_DOWN"
        if not needed:return "CHECKPOINT_VERIFIED"
        try:
            initial=api.snapshot()
            if name=="cloudflare":changed=d.safe_cf_replace(api,initial,desired,guard)
            else:changed=api.replace(initial,desired,guard)
            return "API_CHANGED_VERIFIED" if changed else "API_VERIFIED"
        except c.ControllerError as e:
            s=str(e)
            return s if re.fullmatch(r"(?:CF|DESEC_A)_[A-Z0-9_]{1,80}",s) else "API_UNCONFIRMED"
    with ThreadPoolExecutor(max_workers=2) as pool:
        a=pool.submit(one,"cloudflare",cf_api,need_cf);b=pool.submit(one,"desec",ds_api,need_ds)
        result["providers"]={"cloudflare":a.result(),"desec":b.result()}
    valid={"API_CHANGED_VERIFIED","API_VERIFIED","CHECKPOINT_VERIFIED"}
    for name,value in result["providers"].items():
        if value in valid:state["providers"][name]=desired_list
    complete=result["providers"]["desec"] in valid and (result["providers"]["cloudflare"] in valid or cf_down)
    result["status"]=("STOPPED" if maintenance.state=="closed" else "ACTIVE" if action=="sync" else "AUTO_WITHDRAWN") if complete else "PARTIAL"
    return result,state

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
    if not args.apply:return 0 if result["status"]=="OBSERVE" else 1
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
    return 0 if result["status"] in ("ACTIVE","STOPPED","AUTO_WITHDRAWN") and not state["pending"] else 1

if __name__=="__main__":sys.exit(main())
