"""Bounded, one-shot Northflank read-only experiment.
54 direct DNS queries; <=6 Manila DNS and <=4 pinned Manila HTTP(S) probes.
Does not modify DNS, storage, issue state, routing, credentials or schedules.
"""
from concurrent.futures import ThreadPoolExecutor
from time import monotonic, sleep
import argparse
import json
import bunny_ecs_shadow as ecs
import bunny_edge_shadow as edge
from bunny_ecs_qualification import manila, url_json, API


def feed(family):
    try:
        return edge.fetch_feed(family)
    except Exception as exc:
        print("FEED_UNKNOWN", family, type(exc).__name__,flush=True)
        return None


def manila_http(ip, protocol):
    start = monotonic()
    try:
        r = url_json(API, {"type":"http","target":ip,"limit":1,"locations":[{"magic":"Manila"}],
                           "measurementOptions":{"protocol":protocol,"request":{"host":edge.APEX,"method":"HEAD","path":"/"}}})
        ident = r["id"]
        if not isinstance(ident,str) or not ident.isalnum() or len(ident)>64:
            raise ValueError("invalid measurement")
        while monotonic()-start<20:
            data = url_json(API+"/"+ident)
            if data.get("status")=="finished":
                rows=data.get("results",[])
                if len(rows)!=1:break
                row=rows[0]; p=row.get("probe") or {}; v=row.get("result") or {}
                validator = edge.pinned_result(v,ip,protocol) if (p.get("city")=="Manila" and p.get("country") in ("PH","Philippines")) else "unknown"
                heads = v.get("headers") or {}
                return {"ip":ip,"protocol":protocol,"city":p.get("city"),"country":p.get("country"),"asn":p.get("asn"),
                        "result":validator,"status":v.get("status"),"code":v.get("statusCode"),"tls":(v.get("tls") or {}).get("authorized"),
                        "location":heads.get("location"),"hsts":heads.get("strict-transport-security"),
                        "ms":round((monotonic()-start)*1000,1),"measurement":ident}
            if data.get("status")!="in-progress":break
            sleep(.7)
    except Exception:
        pass
    return {"ip":ip,"protocol":protocol,"result":"unknown","ms":round((monotonic()-start)*1000,1)}


def main(profile="baseline"):
    # No credentials or production modules. Independent requests run in parallel.
    with ThreadPoolExecutor(max_workers=9) as pool:
        dnsjobs=[pool.submit(manila,ns.rstrip("."),rr) for rr in ecs.FAMILIES for ns in ecs.AUTHORITIES]
        feeds={family:pool.submit(feed,family) for family in (4,6)}
        start=monotonic()
        direct=ecs.survey({},profile=profile)
        print("PROFILE",profile,flush=True)
        print("DIRECT_MATRIX_MS",round((monotonic()-start)*1000,1),flush=True)
        remote=[x.result() for x in dnsjobs]
        lists={k:v.result() for k,v in feeds.items()}
    observed={}
    for rr,family in ecs.FAMILIES.items():
        valid=[v for row in direct[rr].values() for v in row["observations"].values() if v["reply"]]
        candidates={ip for v in valid for ip in v["reply"]["records"]}
        times=[v["ms"] for v in valid]
        print("DIRECT",rr,len(valid),"of",len(ecs.PROFILE_HINTS[profile])*len(ecs.ORDER),"MIN_MAX_MS",min(times,default=None),max(times,default=None),"CANDIDATES",sorted(candidates),flush=True)
        actual=set()
        for row in remote:
            if row["rr"]!=rr:continue
            for p in row.get("rows",[]):
                if p["city"]!="Manila" or p["country"] not in ("PH","Philippines") or p["status"]!="finished" or p["rcode"]!=0 or not p["aa"]:
                    continue
                try:
                    ips={edge.literal(ip,family) for ip in p["answers"]}
                except (ValueError,TypeError):continue
                actual |= ips
                print("MANILA_DNS",rr,row["ns"],row["ms"],p["asn"],sorted(ips),flush=True)
        report=edge.membership(candidates,lists[family],family)
        print("FEED",rr,len(lists[family]) if lists[family] is not None else None,json.dumps(report,sort_keys=True),flush=True)
        print("COMPARE",rr,"SHARED",sorted(candidates & actual),"MANILA_ONLY",sorted(actual-candidates),"ECS_ONLY",sorted(candidates-actual),flush=True)
        # One listed ECS-only candidate per family, not a claim about the full pool.
        choice=sorted(set(report["listed"])-actual) or report["listed"]
        if choice:observed[rr]=choice[0]
    with ThreadPoolExecutor(max_workers=4) as pool:
        checks=[pool.submit(manila_http,ip,proto) for ip in observed.values() for proto in ("HTTP","HTTPS")]
        for j in checks:
            print("PINNED_MANILA",json.dumps(j.result(),sort_keys=True),flush=True)
    print("BUNNY_EDGE_SHADOW_COMPLETE",flush=True)

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile",choices=tuple(ecs.PROFILE_HINTS),default="baseline")
    main(parser.parse_args().profile)
