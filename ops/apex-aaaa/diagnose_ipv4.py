import concurrent.futures as cf, json, subprocess, re
import dns.message, dns.query, dns.flags, dns.rdatatype, dns.rcode
import controller as c
import dual_controller as d
DOMAIN=c.DOMAIN
SRC=d.SOURCE
FIXED=d.APEX_A
def log(**kw):print(json.dumps(kw,sort_keys=True),flush=True)
def get(ip,name,typ):
    q=dns.message.make_query(name,typ,want_dnssec=True,payload=1232)
    q.flags&=~dns.flags.RD
    try:
        r=dns.query.udp(q,ip,timeout=3)
        if r.flags&dns.flags.TC:r=dns.query.tcp(q,ip,timeout=4)
    except Exception:r=dns.query.tcp(q,ip,timeout=4)
    return r
diag={}
endpoints, trusted=c.discover(diag,include_desec=True)
log(kind="discovery",trusted=trusted,endpoints=endpoints)
candidates=set()
for host, ips in endpoints.items():
    for ip in ips[:1]:
        for name,typ in [(DOMAIN,"A"),(SRC,"A"),(DOMAIN,"AAAA")]:
            try:
                r=get(ip,name,typ)
                rr=[x for x in r.answer if x.rdtype==dns.rdatatype.from_text(typ)]
                data=sorted(str(y) for x in rr for y in x)
                log(kind="dns",server=host,ip=ip,name=name,type=typ,aa=bool(r.flags&dns.flags.AA),rcode=dns.rcode.to_text(r.rcode()),records=data,ttl=[x.ttl for x in rr],signed=any(x.rdtype==dns.rdatatype.RRSIG for x in r.answer))
                if host in c.CF_NS and name==SRC and typ=="A" and r.flags&dns.flags.AA:
                    candidates.update(x for x in data if c.ipaddress.ip_address(x).is_global and any(c.ipaddress.ip_address(x) in net for net in c.CF_V4))
            except Exception as e:log(kind="error",server=host,name=name,type=typ,error=type(e).__name__)
def probe(item):
    ip, scheme, path = item
    port=443 if scheme=="https" else 80
    url=scheme+"://"+DOMAIN+path
    out=subprocess.run(["curl","--silent","--show-error","--max-time","12","--connect-timeout","5","--resolve",DOMAIN+":"+str(port)+":"+ip,"--head","--dump-header","-","--output","/dev/null","--write-out","\nAUDIT status=%{http_code} ssl=%{ssl_verify_result} remote=%{remote_ip}\n",url],capture_output=True,text=True,timeout=15)
    headers={}
    for line in out.stdout.splitlines():
        if ":" in line and not line.startswith("AUDIT"):
            k,v=line.split(":",1)
            if k.lower() in {"location","strict-transport-security","server","cf-ray"}:headers[k.lower()]=v.strip()
    m=re.search(r"AUDIT status=(\d+) ssl=(\d+) remote=([^\s]*)",out.stdout)
    log(kind="http",ip=ip,scheme=scheme,path=path,exit=out.returncode,status=int(m.group(1)) if m else None,tls_verify=int(m.group(2)) if m else None,remote=m.group(3) if m else None,headers=headers,error=out.stderr[:200])
items=[(ip,scheme,path) for ip in sorted(candidates|{FIXED}) for scheme,path in [("https","/"),("https","/contact-us?sam_audit=ipv4"),("http","/")]]
with cf.ThreadPoolExecutor(max_workers=9) as pool:list(pool.map(probe,items))
log(kind="complete",candidates=sorted(candidates))
