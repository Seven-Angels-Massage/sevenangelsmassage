#!/usr/bin/env python3
"""Read-only, full-key DNSSEC monitoring. Never calls DNS management APIs."""
from __future__ import annotations
import argparse
import concurrent.futures as futures
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset

# Reuse the reviewed bounded HTTP transport, artifact restore, and Chat delivery.
# No modification to the apex AAAA controller or its state.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apex-aaaa"))
import chat_notify as notify
from monthly_event import capture_dnssec

ROOT = Path(__file__).resolve().parent
ZONE = dns.name.from_text("sevenangelsmassage.com.")
REPO = "Seven-Angels-Massage/sevenangelsmassage"
WORKFLOW = ".github/workflows/dnssec-monitor.yml"
ARTIFACT = "sam-dnssec-monitor-state-v1"
SERVERS = ("hazel.ns.cloudflare.com", "nick.ns.cloudflare.com", "ns1.desec.io", "ns2.desec.org")
PARENT = ("a.gtld-servers.net", "b.gtld-servers.net")
RESOLVERS = {"Google": "8.8.8.8", "Quad9": "9.9.9.9", "Cloudflare": "1.1.1.1"}
FIELDS = ("dnskey", "cds", "cdnskey", "dnskey_signers", "soa_signers", "a_signers", "cds_signers", "cdnskey_signers")
ALLOWED_EVENTS = {"push", "schedule", "workflow_dispatch"}
MAX_PENDING = 8
REFRESH_SECONDS = 86400

class CheckError(Exception):
    pass

def jsonbytes(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
def fingerprint(v):
    return hashlib.sha256(jsonbytes(v)).hexdigest()
def nowstamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
def canon(record):
    typ = record.rdtype
    if typ in (dns.rdatatype.DNSKEY, dns.rdatatype.CDNSKEY):
        return " ".join(str(record).split()[:3]) + " " + "".join(str(record).split()[3:])
    if typ in (dns.rdatatype.DS, dns.rdatatype.CDS):
        return f"{record.key_tag} {record.algorithm} {record.digest_type} {record.digest.hex()}"
    raise CheckError("unsupported record type")
def canonical_set(rrset):
    return sorted({canon(x) for x in rrset})
def tag(key):
    return dns.dnssec.key_id(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DNSKEY, key))
def label(key):
    return f"tag {tag(key)} (flag {key.split()[0]}, SHA256 {fingerprint(key)[:12]})"

def canonical_records(values, typ, *, empty=False):
    if not isinstance(values, list) or len(values) > 32 or (not values and not empty):
        raise ValueError("invalid record list")
    if any(not isinstance(x,str) or len(x)>4096 for x in values):
        raise ValueError("invalid record text")
    parsed = sorted({canon(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(typ), x)) for x in values})
    if parsed != values:
        raise ValueError("noncanonical or duplicate record")
    return values

def validate_baseline(v):
    if v.get("schema") != 1 or v.get("domain") != str(ZONE) or set(v["servers"]) != set(SERVERS):
        raise ValueError("invalid approved baseline")
    canonical_records(v["parent"], "DS")
    for s in v["servers"].values():
        if set(s) != set(FIELDS):raise ValueError("invalid baseline fields")
        for f in FIELDS:
            canonical_records(s[f], "CDS" if f=="cds" else "CDNSKEY" if f=="cdnskey" else "DNSKEY")
        if any(not set(s[f]).issubset(s["dnskey"]) for f in FIELDS if f.endswith("_signers")):
            raise ValueError("baseline signer missing")
    return v

def request(ip, owner, typ, recursive=False):
    q = dns.message.make_query(owner, typ, want_dnssec=True, payload=1232)
    if not recursive:q.flags &= ~dns.flags.RD
    try:
        r = dns.query.udp(q, ip, timeout=3)
        if not r.flags & dns.flags.TC:return r
    except (OSError, dns.exception.DNSException):
        pass
    return dns.query.tcp(q, ip, timeout=4)

def rrset(r, owner, typ, section="answer", covers=None):
    t = dns.rdatatype.from_text(typ)
    return next((x for x in getattr(r,section) if x.name==owner and x.rdtype==t and (covers is None or x.covers==dns.rdatatype.from_text(covers))),None)

def answer(r, owner, typ, *, authoritative=False, authenticated=False):
    if r.rcode()!=dns.rcode.NOERROR:raise CheckError("rcode:"+dns.rcode.to_text(r.rcode()))
    if authoritative and not r.flags & dns.flags.AA:raise CheckError("not_authoritative")
    if authenticated and not r.flags & dns.flags.AD:raise CheckError("missing_AD")
    x=rrset(r,owner,typ)
    if not x:raise CheckError("missing_"+typ)
    if len(x)>32:raise CheckError("oversized_"+typ)
    return x

def parallel(fn, items):
    with futures.ThreadPoolExecutor(max_workers=min(12,len(items))) as pool:
        return list(pool.map(fn,items))

def safe_error(e):
    return str(e) if isinstance(e,CheckError) and re.fullmatch(r"[A-Za-z0-9_:.-]{1,100}",str(e)) else type(e).__name__

def discover(host):
    name=dns.name.from_text(host+".")
    def get(ip):
        try:return set(str(x) for x in answer(request(ip,name,"A",True),name,"A"))
        except Exception:return set()
    answers=parallel(get,list(RESOLVERS.values()))
    candidates=sorted({ip for a in answers for ip in a if sum(ip in b for b in answers)>=2})
    if not candidates:raise CheckError("address_quorum_failed")
    return candidates

def at_server(host, fn):
    # Retry other quorum-discovered addresses only for transport failures.
    addresses=discover(host)
    for ip in addresses[:4]:
        try:return fn(ip),ip
        except (OSError,dns.exception.Timeout):
            continue
    raise CheckError("authoritative_unreachable")

def parent_query(host):
    try:
        def get(ip):
            return canonical_set(answer(request(ip,ZONE,"DS"),ZONE,"DS",authoritative=True))
        data,ip=at_server(host,get)
        return {"server":host,"ip":ip,"ds":data}
    except Exception as e:return {"server":host,"error":safe_error(e)}

def recursive_query(item):
    name,ip=item
    result={"resolver":name}
    try:
        result["ds"]=canonical_set(answer(request(ip,ZONE,"DS",True),ZONE,"DS",authenticated=True))
        answer(request(ip,ZONE,"A",True),ZONE,"A",authenticated=True)
        result["apex_ad"]=True
    except Exception as e:result["error"]=safe_error(e)
    return result

def parent_trust(parent, rec):
    if len(parent)!=2 or any("ds" not in x for x in parent) or parent[0]["ds"]!=parent[1]["ds"]:
        return None,"parent_authoritative_disagreement"
    ds=parent[0]["ds"]
    matches=sum(x.get("ds")==ds and x.get("apex_ad") is True for x in rec)
    if matches<2:return None,"parent_validation_quorum_failed"
    return ds,None

def matching_keys(keys, records):
    matches=[]
    for k in keys:
        for value in records:
            ds=dns.rdata.from_text(dns.rdataclass.IN,dns.rdatatype.DS,value)
            if ds.key_tag!=dns.dnssec.key_id(k) or ds.algorithm!=k.algorithm:continue
            try:
                if dns.dnssec.make_ds(ZONE,k,ds.digest_type,validating=True)==ds:
                    matches.append(k);break
            except (dns.exception.DNSException,ValueError):
                continue
    return matches

def verified_signers(response, record, keys):
    signatures=rrset(response,record.name,"RRSIG",covers=dns.rdatatype.to_text(record.rdtype))
    if not signatures:raise CheckError("missing_signature_"+dns.rdatatype.to_text(record.rdtype))
    valid=[]
    for signature in signatures:
        for k in keys:
            if signature.algorithm!=k.algorithm or signature.key_tag!=dns.dnssec.key_id(k):continue
            # Validate one exact key and one exact signature, not just the tag.
            try:
                one=dns.rrset.from_rdata_list(ZONE,3600,[k])
                dns.dnssec.validate_rrsig(record,signature,{ZONE:one})
                valid.append(canon(k))
            except (dns.exception.DNSException,ValueError):
                continue
    if not valid:raise CheckError("signature_invalid_"+dns.rdatatype.to_text(record.rdtype))
    return sorted(set(valid))

def authoritative(host, parent):
    result={"server":host}
    def get(ip):
        observed={"ip":ip}
        r=request(ip,ZONE,"DNSKEY")
        keys=answer(r,ZONE,"DNSKEY",authoritative=True)
        observed["dnskey"]=canonical_set(keys)
        # Log raw public key evidence even if the following validation fails.
        # It is not compared as authenticated data unless all checks succeed.
        result["unverified_dnskey"]=observed["dnskey"]
        if not parent:raise CheckError("parent_trust_unavailable")
        trusted=matching_keys(keys,parent)
        if not trusted:raise CheckError("no_parent_DS_match")
        observed["dnskey_signers"]=verified_signers(r,keys,trusted)
        # DNSKEY RRset is authenticated by at least one key matching parent DS.
        for typ in ("SOA","A","CDS","CDNSKEY"):
            resp=request(ip,ZONE,typ)
            record=answer(resp,ZONE,typ,authoritative=True)
            observed[typ.lower()+"_signers"]=verified_signers(resp,record,keys)
            if typ in ("CDS","CDNSKEY"):observed[typ.lower()]=canonical_set(record)
        return observed
    try:
        values,ip=at_server(host,get)
        result.update(values)
        result.pop("unverified_dnskey",None)
    except Exception as e:result["error"]=safe_error(e)
    return result

def observe():
    # Direct .com servers and recursive DS/A queries in parallel.
    items=[("parent",h) for h in PARENT]+[("recursive",x) for x in RESOLVERS.items()]
    first=parallel(lambda x:parent_query(x[1]) if x[0]=="parent" else recursive_query(x[1]),items)
    parent,rec=first[:2],first[2:]
    ds,error=parent_trust(parent,rec)
    auth=parallel(lambda host:authoritative(host,ds),list(SERVERS))
    return {"parent":parent,"recursive":rec,"trusted_ds":ds,"parent_error":error,"servers":auth}

def assess(observed, baseline):
    # Stable comparison only: never fingerprint TTL decrements, IP selection,
    # signature bytes, timestamps, or transient HTTP details.
    issues=[];changes=[]
    if observed["parent_error"]:issues.append(observed["parent_error"])
    ds=observed["trusted_ds"]
    if ds is not None and ds!=baseline["parent"]:
        changes.append({"scope":"parent","field":"DS","added":sorted(set(ds)-set(baseline["parent"])),"removed":sorted(set(baseline["parent"])-set(ds))})
    for r in observed["recursive"]:
        if r.get("error"):issues.append(r["resolver"]+":"+r["error"])
        elif ds is not None and r.get("ds")!=ds:issues.append(r["resolver"]+":DS_view_differs")
    for s in observed["servers"]:
        host=s["server"]
        if s.get("error"):issues.append(host+":"+s["error"]);continue
        for field in FIELDS:
            before=baseline["servers"][host][field]
            after=s.get(field,[])
            if before!=after:
                changes.append({"scope":host,"field":field,"added":sorted(set(after)-set(before)),"removed":sorted(set(before)-set(after))})
    status="DEGRADED" if issues else "CHANGE_DETECTED" if changes else "HEALTHY"
    return {"status":status,"issues":sorted(issues),"changes":changes}

def confirm(baseline, observer=observe, sleep=time.sleep):
    one=observer();a=assess(one,baseline)
    if a["status"]=="HEALTHY":return a,one,1
    sleep(5)
    two=observer();b=assess(two,baseline)
    if a==b:return b,two,2
    # A transient fault or changing answer is evidence to recheck, not a
    # verified rollover. Do not mutate or silently accept a new baseline.
    return {"status":"UNSTABLE","issues":["two_observations_differ"],"changes":[]},two,2

def validate_state(v):
    if not isinstance(v,dict) or set(v)!={"schema","baseline","observed","pending","saved_at"} or v["schema"]!=1:
        raise ValueError("invalid state schema")
    for k in ("baseline","observed"):
        if not isinstance(v[k],str) or not re.fullmatch(r"[0-9a-f]{64}",v[k]):raise ValueError("invalid state fingerprint")
    datetime.fromisoformat(v["saved_at"])
    p=v["pending"]
    if not isinstance(p,list) or len(p)>MAX_PENDING:raise ValueError("invalid notification queue")
    for e in p:
        if not isinstance(e,dict) or set(e)!={"id","message"} or not re.fullmatch(r"[0-9a-f]{64}",e["id"]) or not isinstance(e["message"],str) or not 1<=len(e["message"])<=16000:
            raise ValueError("invalid pending event")
    return v

class StateGitHub(notify.GitHub):
    def __init__(self, token, repository_id):
        super().__init__(token,repository_id,artifact_name=ARTIFACT,validator=validate_state)
    def trusted(self,artifact):
        run=self.get("/actions/runs/"+str(artifact["workflow_run"]["id"]))
        return (isinstance(run,dict) and run.get("path")==WORKFLOW and run.get("head_branch")=="main"
                and run.get("event") in ALLOWED_EVENTS and (run.get("repository") or {}).get("id")==self.repository_id
                and (run.get("head_repository") or {}).get("id")==self.repository_id)

def describe_change(c):
    def desc(values):
        if c["field"] in ("DS","cds"):return ", ".join(" ".join(x.split()[:3]) for x in values) or "none"
        return ", ".join(label(x) for x in values) or "none"
    return f'{c["scope"]} / {c["field"]}: + {desc(c["added"])}; - {desc(c["removed"])}'

def message(result, run_url, baseline_changed=False, initial=False):
    heading="SAM DNSSEC Monitor — "+result["status"]
    if initial and result["status"]=="HEALTHY":heading="SAM DNSSEC Monitor — activated / HEALTHY"
    parts=[heading,"sevenangelsmassage.com | READ-ONLY | "+nowstamp()]
    if baseline_changed:parts.append("Approved baseline changed in GitHub; review the committed values.")
    parts += result["issues"]+[describe_change(c) for c in result["changes"][:24]]
    if len(result["changes"])>24:parts.append("Additional changes in run logs.")
    if result["status"]=="HEALTHY":parts.append("Approved key sets, signer identities, CDS/CDNSKEY and parent DS verified.")
    else:parts.append("Review the exact public records in the run logs. Do not replace keys or parent DS until a safe rollover is coordinated.")
    parts += ["No DNS/DNSSEC writes were performed.",run_url]
    return "\n".join(parts)[:15500]

def transition(state, result, basehash, run_url, now):
    current=fingerprint(result)
    initial=state is None
    old=state or {"schema":1,"baseline":basehash,"observed":"","pending":[],"saved_at":now}
    new={**old,"baseline":basehash,"observed":current,"pending":list(old["pending"])}
    changed=old["observed"]!=current or old["baseline"]!=basehash
    if changed:
        event={"id":fingerprint([basehash,current,run_url]),"message":message(result,run_url,old["baseline"]!=basehash,initial)}
        if len(new["pending"])>=MAX_PENDING:
            new["pending"]=new["pending"][:MAX_PENDING-1]
            event["message"]="Notification backlog coalesced; inspect previous GitHub runs.\n"+event["message"]
        new["pending"].append(event)
    age=(datetime.fromisoformat(now)-datetime.fromisoformat(old["saved_at"])).total_seconds()
    return new,changed or age>=REFRESH_SECONDS

def safe_context():
    return (os.getenv("GITHUB_REPOSITORY")==REPO and os.getenv("GITHUB_REF")=="refs/heads/main"
            and os.getenv("GITHUB_WORKFLOW_REF")==REPO+"/"+WORKFLOW+"@refs/heads/main"
            and os.getenv("GITHUB_EVENT_NAME") in ALLOWED_EVENTS)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--preview",action="store_true")
    parser.add_argument("--prune",action="store_true")
    args=parser.parse_args()
    if args.prune:
        if not safe_context():raise SystemExit("Unsafe state context")
        g=StateGitHub(os.environ["GITHUB_TOKEN"],os.environ["GITHUB_REPOSITORY_ID"])
        print("Pruned",g.prune());return 0
    base=validate_baseline(json.loads((ROOT/"baseline.json").read_text()))
    result,observed,rounds=confirm(base)
    print(json.dumps({"status":result["status"],"rounds":rounds,"result":result,"observation":observed,"approved_baseline":fingerprint(base)},sort_keys=True),flush=True)
    print(f'SAM DNSSEC: {result["status"]}; rounds={rounds}; DNS management API writes=0',flush=True)
    if args.preview:return 0 if result["status"]=="HEALTHY" else 1
    if not safe_context():raise SystemExit("Unsafe notification context")
    g=StateGitHub(os.environ["GITHUB_TOKEN"],os.environ["GITHUB_REPOSITORY_ID"])
    previous,_=g.restore()
    now=nowstamp();url="https://github.com/"+REPO+"/actions/runs/"+os.environ["GITHUB_RUN_ID"]
    state,save=transition(previous,result,fingerprint(base),url,now)
    failed=False;sent=0
    for event in state["pending"][:2]:
        try:
            notify.deliver(event,os.getenv("GOOGLE_CHAT_WEBHOOK_URL",""),g.http)
        except Exception as e:
            print("Google Chat not acknowledged:",type(e).__name__,flush=True)
            failed=True;break
        state["pending"].pop(0);sent+=1;save=True
    if save or failed:
        state["saved_at"]=now
        path=Path(os.environ["STATE_PATH"]);path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(json.dumps(validate_state(state),sort_keys=True)+"\n")
        with open(os.environ["GITHUB_OUTPUT"],"a") as f:f.write("persist_state=true\n")
    print(f"Google Chat: acknowledged={sent}; pending={len(state['pending'])}; checkpoint={'save' if save or failed else 'unchanged'}")
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as f:
        f.write("## SAM DNSSEC monitor\n\n"+message(result,url).replace("\n","\n\n")+"\n")
    with open(os.environ["GITHUB_OUTPUT"],"a") as f:f.write("check_completed=true\n")
    if os.getenv("GITHUB_EVENT_NAME") in {"schedule", "workflow_dispatch"}:
        try:
            recovered = previous is not None and previous["observed"] != fingerprint(result)
            capture_dnssec(result["status"], recovered)
        except (KeyError, OSError):
            print("::warning::Could not record DNSSEC monthly summary telemetry.")
    return 0 if result["status"]=="HEALTHY" and not failed else 1

if __name__=="__main__":sys.exit(main())
