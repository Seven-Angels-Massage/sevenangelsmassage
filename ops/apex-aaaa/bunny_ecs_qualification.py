"""One-shot read-only Bunny ECS comparison on Northflank; no production use.
Test direct UDP DNS and the current six Globalping Manila DNS measurements.
The screenshot's subnets are test hints, not verified representations of Manila.
No token, file write, HTTPS eligibility check or DNS mutation.
"""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import secrets
import socket
import struct
import time
from urllib.request import Request, urlopen
from urllib.parse import urlencode

SOURCE = "sam-apex-redirect.b-cdn.net"
CURRENT = ("ns1.bunnydns.com", "ns2.bunnydns.com", "ns3.bunnydns.com")
SUGGESTED = ("kiki.bunny.net", "coco.bunny.net")
HINTS = (None, "112.198.0.0/16", "49.144.0.0/16", "136.158.0.0/16",
         "2001:4450::/32")
RR = {"A": 1, "AAAA": 28}
API = "https://api.globalping.io/v1/measurements"

def url_json(url, data=None):
    req = Request(url, data=None if data is None else json.dumps(data).encode(),
                  headers={"Accept":"application/json","Content-Type":"application/json"})
    with urlopen(req, timeout=8) as r:
        return json.load(r)

def wire_name(name):
    return b"".join(bytes([len(x)])+x.encode("ascii") for x in name.rstrip(".").split("."))+b"\0"

def read_name(data, off):
    labels=[]; original=None; seen=set()
    while True:
        if off in seen or off>=len(data): raise ValueError("bad DNS name")
        seen.add(off); n=data[off]
        if n&192==192:
            if original is None: original=off+2
            off=((n&63)<<8)|data[off+1];continue
        off+=1
        if n==0:return ".".join(labels).lower(), original or off
        if n>63 or off+n>len(data):raise ValueError("bad DNS label")
        labels.append(data[off:off+n].decode("ascii"));off+=n

def query_packet(rr, hint):
    ident=secrets.randbits(16)
    opt=b""
    if hint:
        net=ipaddress.ip_network(hint)
        n=(net.prefixlen+7)//8
        ecs=struct.pack("!HBB",1 if net.version==4 else 2,net.prefixlen,0)+net.network_address.packed[:n]
        opt=struct.pack("!HH",8,len(ecs))+ecs
    return ident,struct.pack("!6H",ident,0,1,0,0,1)+wire_name(SOURCE)+struct.pack("!HH",RR[rr],1)+b"\0"+struct.pack("!HHIH",41,1232,0,len(opt))+opt

def parse(data, ident, rr, hint):
    rid,flags,qd,an,ns,ar=struct.unpack_from("!6H",data)
    if rid!=ident or not flags&0x8000 or qd!=1:raise ValueError("bad identity")
    name,off=read_name(data,12)
    qtype,qclass=struct.unpack_from("!HH",data,off);off+=4
    if (name,qtype,qclass)!=(SOURCE,RR[rr],1):raise ValueError("question mismatch")
    ips=[]; ecs=[]; extra=[]; ttl=[]
    for i in range(an+ns+ar):
        name,off=read_name(data,off)
        typ,cls,t,ln=struct.unpack_from("!HHIH",data,off);off+=10
        body=data[off:off+ln];off+=ln
        if len(body)!=ln:raise ValueError("short record")
        if i<an:
            if name==SOURCE and typ==RR[rr] and cls==1 and ln in (4,16):
                ip=ipaddress.ip_address(body)
                if not ip.is_global or ip.is_multicast or ip.version!=(4 if rr=="A" else 6):
                    raise ValueError("wrong address")
                ips.append(str(ip));ttl.append(t)
            else:extra.append((name,typ))
        if typ==41:
            while body:
                code,n=struct.unpack_from("!HH",body);value=body[4:4+n];body=body[4+n:]
                if len(value)!=n:raise ValueError("short EDNS")
                if code==8:
                    fam,source,scope=struct.unpack_from("!HBB",value)
                    size={1:4,2:16}[fam]
                    subnet=str(ipaddress.ip_address(value[4:].ljust(size,b"\0")))+"/"+str(source)
                    ecs.append({"subnet":subnet,"scope":scope})
    valid=bool(flags&0x0400) and not flags&0x0200 and (flags&15)==0 and not extra and bool(ips)
    return {"aa":bool(flags&0x0400),"tc":bool(flags&0x0200),"rcode":flags&15,
            "answers":sorted(set(ips)), "ecs":ecs, "ttl":sorted(set(ttl)), "valid":valid,
            "ecs_match": bool(hint and len(ecs)==1 and ecs[0]["subnet"]==hint
                              and 0<=ecs[0]["scope"]<=ipaddress.ip_network(hint).max_prefixlen)}

def direct(ns,rr,hint,addr):
    start=time.monotonic()
    try:
        ident,packet=query_packet(rr,hint)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.5);sock.connect((addr,53));sock.send(packet);data=sock.recv(65535)
        result=parse(data,ident,rr,hint)
    except Exception as exc:
        result={"error":type(exc).__name__}
    return {"ns":ns,"rr":rr,"hint":hint,"ms":round((time.monotonic()-start)*1000,1),**result}

def recursive_google(rr,hint):
    start=time.monotonic()
    try:
        q=urlencode({"name":SOURCE,"type":rr,"edns_client_subnet":hint or "0.0.0.0/0"})
        r=url_json("https://dns.google/resolve?"+q)
        ips=sorted({str(ipaddress.ip_address(x["data"])) for x in r.get("Answer",[])
            if x["name"].rstrip(".").lower()==SOURCE and x["type"]==RR[rr]})
        return {"rr":rr,"hint":hint,"rcode":r.get("Status"),"answers":ips,
                "ecs":r.get("edns_client_subnet"),"ms":round((time.monotonic()-start)*1000,1)}
    except Exception as exc:return {"rr":rr,"hint":hint,"error":type(exc).__name__}

def manila(ns,rr):
    start=time.monotonic()
    try:
        r=url_json(API,{"type":"dns","target":SOURCE,"limit":1,"locations":[{"magic":"Manila"}],
                        "measurementOptions":{"query":{"type":rr},"resolver":ns}})
        ident=r["id"]
        if not isinstance(ident,str) or not ident.isalnum():raise ValueError("invalid measurement ID")
        while time.monotonic()-start<25:
            result=url_json(API+"/"+ident)
            if result.get("status")!="in-progress":
                rows=[]
                for row in result.get("results",[]):
                    probe=row["probe"];v=row["result"]
                    a=[x["value"] for x in v.get("answers",[]) if x.get("name","").rstrip(".").lower()==SOURCE and x.get("type")==rr]
                    flags=next((line for line in v.get("rawOutput","").splitlines() if line.startswith(";; flags:")), "")
                    rows.append({"city":probe.get("city"),"country":probe.get("country"),
                                 "asn":probe.get("asn"),"status":v.get("status"),"rcode":v.get("statusCode"),
                                 "aa":" aa" in flags,"answers":sorted(a),"query_ms":(v.get("timings") or {}).get("total")})
                return {"ns":ns,"rr":rr,"measurement":ident,"ms":round((time.monotonic()-start)*1000,1),"rows":rows}
            time.sleep(.7)
        raise TimeoutError()
    except Exception as exc:return {"ns":ns,"rr":rr,"error":type(exc).__name__,"ms":round((time.monotonic()-start)*1000,1)}

def main():
    d=url_json("https://dns.google/resolve?"+urlencode({"name":"b-cdn.net","type":"NS","edns_client_subnet":"0.0.0.0/0"}))
    delegated=sorted(x["data"].rstrip(".") for x in d.get("Answer",[]) if x["type"]==2 and x["name"].rstrip(".").lower()=="b-cdn.net")
    print("DELEGATION",json.dumps(delegated),flush=True)
    rows=[]
    addresses={}
    for ns in dict.fromkeys((*CURRENT,*SUGGESTED,*delegated)):
        try:addresses[ns]=socket.getaddrinfo(ns,53,socket.AF_INET,socket.SOCK_DGRAM)[0][4][0]
        except OSError: addresses[ns]=None
    print("AUTH_ADDRESSES",json.dumps(addresses,sort_keys=True),flush=True)
    # Parallel remote benchmark and direct/recursive DNS measurements. 6
    # Globalping tests only; no HTTP redirect tests or write operations.
    with ThreadPoolExecutor(max_workers=12) as pool:
        remote=[pool.submit(manila,ns,rr) for ns in CURRENT for rr in RR]
        jobs=[pool.submit(direct,ns,rr,hint,addresses[ns]) for ns in CURRENT if addresses[ns]
                for rr in RR for hint in HINTS]
        jobs += [pool.submit(direct,ns,rr,HINTS[1],addresses[ns]) for ns in SUGGESTED if addresses[ns] for rr in RR]
        doh=[pool.submit(recursive_google,rr,hint) for rr in RR for hint in HINTS]
        direct_rows=[job.result() for job in jobs]
        doh_rows=[job.result() for job in doh]
        remote_rows=[job.result() for job in remote]
    for rr in RR:
        print("FAMILY",rr,flush=True)
        for hint in HINTS:
            items=[r for r in direct_rows if r["ns"] in CURRENT and r["rr"]==rr and r["hint"]==hint]
            brief=[("|".join(r["answers"]) if r["valid"] else "rcode="+str(r["rcode"]))+
                   ("/scope="+str(r["ecs"][0]["scope"]) if r["ecs_match"] else "/no-match")
                   if "valid" in r else "err="+r["error"] for r in items]
            times=[r["ms"] for r in items]
            d=next(r for r in doh_rows if r["rr"]==rr and r["hint"]==hint)
            print("HINT",hint or "none","NS1/2/3",",".join(brief),
                  "ms",min(times,default=0),max(times,default=0),
                  "GOOGLE",",".join(d.get("answers",[])) or d.get("error","empty"), d.get("ms"),flush=True)
        for r in remote_rows:
            if r["rr"]!=rr:continue
            print("MANILA",r["ns"],r["ms"],r.get("measurement",""),
                  [(a["city"],a["country"],a["asn"],a["aa"],a["rcode"],a["answers"],a["query_ms"]) for a in r.get("rows",[])] or r.get("error"),flush=True)
    for r in direct_rows:
        if r["ns"] in SUGGESTED:
            print("SUGGESTED",r["ns"],r["rr"],r.get("aa"),r.get("rcode"),r.get("answers"),r.get("error"),flush=True)
    print("ECS_QUALIFICATION_COMPLETE",flush=True)

if __name__=="__main__":main()
