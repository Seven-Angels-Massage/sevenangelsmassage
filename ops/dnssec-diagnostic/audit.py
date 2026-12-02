import concurrent.futures as cf, json, socket, subprocess, sys
import dns.message, dns.query, dns.rdatatype, dns.rcode, dns.flags, dns.dnssec, dns.name

zone=dns.name.from_text("sevenangelsmassage.com.")
www=dns.name.from_text("www.sevenangelsmassage.com.")
nonexistent=dns.name.from_text("dnssec-audit-20261203-0107.sevenangelsmassage.com.")
servers=["hazel.ns.cloudflare.com","nick.ns.cloudflare.com","ns1.desec.io","ns2.desec.org"]
resolvers={"Google":"8.8.8.8","Quad9":"9.9.9.9","Cloudflare":"1.1.1.1"}
def emit(kind,**kw):print(json.dumps({"kind":kind,**kw},sort_keys=True),flush=True)
def query(ip,name,typ,recursive=False):
    q=dns.message.make_query(name,typ,want_dnssec=True,payload=1232)
    if not recursive:q.flags &= ~dns.flags.RD
    try:
        r=dns.query.udp(q,ip,timeout=4)
        if r.flags&dns.flags.TC:r=dns.query.tcp(q,ip,timeout=5)
        return r
    except Exception:
        return dns.query.tcp(q,ip,timeout=5)
def rr(r,typ,name=None):
    return next((x for x in r.answer if x.rdtype==dns.rdatatype.from_text(typ) and (name is None or x.name==name)),None)
def sig(r,record):
    return next((x for x in r.answer+r.authority if x.rdtype==dns.rdatatype.RRSIG and x.name==record.name and x.covers==record.rdtype),None)
def rows(records):
    return [{"owner":str(x.name),"type":dns.rdatatype.to_text(x.rdtype),"ttl":x.ttl,"data":sorted(str(y) for y in x)} for x in records]
def validate(r,keyset):
    out=[]
    for x in r.answer+r.authority:
        typ=dns.rdatatype.to_text(x.rdtype)
        if typ in ("RRSIG","OPT") or not x.name.is_subdomain(zone):continue
        s=sig(r,x)
        if s is None:
            out.append({"type":typ,"owner":str(x.name),"result":"unsigned","tags":[]})
            continue
        try:dns.dnssec.validate(x,s,{zone:keyset});result="valid"
        except Exception as e:result=type(e).__name__+": "+str(e)
        out.append({"type":typ,"owner":str(x.name),"result":result,"tags":sorted({y.key_tag for y in s})})
    return out
def ips(host):
    # Use the public recursive resolver to obtain actual address sets. On
    # failure, fall back to the runner's system resolution; log exact addresses.
    found=set()
    for ip in resolvers.values():
        try:
            r=query(ip,dns.name.from_text(host+"."),"A",True)
            a=rr(r,"A")
            if a:found.update(str(y) for y in a)
        except Exception:pass
    if not found:
        found.update(x[4][0] for x in socket.getaddrinfo(host,53,socket.AF_INET,socket.SOCK_DGRAM))
    return sorted(found)
# Parent DS records from two different authoritative .com servers plus three
# validating recursive resolvers. A resolver's AD flag authenticates DS to
# its configured trust anchor; direct parent replies provide consistency check.
parent=[]
for host in ["a.gtld-servers.net","b.gtld-servers.net"]:
    try:
        ip=ips(host)[0];r=query(ip,zone,"DS");ds=rr(r,"DS",zone)
        parent.append(ds);emit("parent",server=host,ip=ip,rcode=dns.rcode.to_text(r.rcode()),aa=bool(r.flags&dns.flags.AA),ds=rows([ds]) if ds else [])
    except Exception as e:emit("parent_error",server=host,error=str(e))
public_ds=[]
for label,ip in resolvers.items():
    try:
        r=query(ip,zone,"DS",True);ds=rr(r,"DS",zone)
        if ds and r.flags&dns.flags.AD:public_ds.append(ds)
        emit("validated_parent",resolver=label,rcode=dns.rcode.to_text(r.rcode()),ad=bool(r.flags&dns.flags.AD),ds=rows([ds]) if ds else [])
    except Exception as e:emit("resolver_error",resolver=label,type="DS",error=str(e))
dsset=public_ds[0] if public_ds and all(set(d)==set(public_ds[0]) for d in public_ds) else None
if dsset is not None and any(d is None or set(d)!=set(dsset) for d in parent):dsset=None
emit("parent_consistency",verified=dsset is not None,validating_resolvers=len(public_ds),authoritative_parent_replies=len(parent))
def server_audit(host):
    try:
        addr=ips(host);ip=addr[0]
        r=query(ip,zone,"DNSKEY");keys=rr(r,"DNSKEY",zone)
        if keys is None:raise RuntimeError("Missing DNSKEY")
        tags=[{"tag":dns.dnssec.key_id(k),"flags":k.flags,"algorithm":k.algorithm} for k in keys]
        trusted=[]
        if dsset:
            for k in keys:
                for ds in dsset:
                    if ds.key_tag==dns.dnssec.key_id(k) and ds.algorithm==k.algorithm:
                        try:
                            if dns.dnssec.make_ds(zone,k,ds.digest_type,validating=True)==ds:trusted.append(k);break
                        except Exception:pass
        ks=dns.rrset.from_rdata_list(zone,keys.ttl,trusted) if trusted else None
        result="no_matching_parent_ds"
        if ks:
            try:dns.dnssec.validate(keys,sig(r,keys),{zone:ks});result="valid"
            except Exception as e:result=type(e).__name__+": "+str(e)
        emit("keys",server=host,ip=ip,addresses=addr,aa=bool(r.flags&dns.flags.AA),tags=sorted(tags,key=lambda k:k["tag"]),trusted_tags=sorted(dns.dnssec.key_id(k) for k in trusted),keyset_validation=result,records=rows([keys]))
        for name,typ in [(zone,"CNAME"),(zone,"NSEC3PARAM"),(zone,"CDS"),(zone,"CDNSKEY"),(zone,"A"),(zone,"AAAA"),(zone,"NS"),(zone,"SOA"),(zone,"MX"),(www,"CNAME"),(nonexistent,"A")]:
            try:
                r=query(ip,name,typ)
                proofs=[]
                for p in r.authority:
                    if p.rdtype==dns.rdatatype.NSEC:
                        proofs.extend({"type":"NSEC","owner":str(p.name),"next":str(x.next),"bitmap":str(x).split()[1:],"exact_owner":p.name==name} for x in p)
                    elif p.rdtype==dns.rdatatype.NSEC3:
                        for x in p:
                            exact=dns.dnssec.nsec3_hash(name,x.salt,x.iterations,x.algorithm).lower()==str(p.name.labels[0],"ascii").lower()
                            proofs.append({"type":"NSEC3","owner":str(p.name),"bitmap":str(x).split()[5:],"exact_owner":exact})
                emit("auth",server=host,ip=ip,name=str(name),type=typ,rcode=dns.rcode.to_text(r.rcode()),aa=bool(r.flags&dns.flags.AA),answer=rows([x for x in r.answer if x.rdtype!=dns.rdatatype.RRSIG]),proofs=proofs,validation=validate(r,keys) if result=="valid" else [])
            except Exception as e:emit("auth_error",server=host,name=str(name),type=typ,error=str(e))
        # Verify UDP/TCP handling and both address-family paths where reachable.
        for typ in ["CNAME","NSEC3PARAM","CDS","CDNSKEY"]:
            if not shutil.which("dig"):break
            try:
                proc=subprocess.run(["dig","@"+ip,str(zone),typ,"+dnssec","+norecurse","+time=3","+tries=1","+noall","+comments","+answer","+authority"],capture_output=True,text=True,timeout=7)
                print("DIG "+host+" "+typ+"\n"+proc.stdout,flush=True)
            except Exception as e:emit("dig_error",server=host,type=typ,error=str(e))
    except Exception as e:emit("server_error",server=host,error=str(e))
def recursive_audit(item):
    label,ip=item
    for name,typ in [(zone,"A"),(zone,"AAAA"),(zone,"CNAME"),(zone,"NSEC3PARAM"),(zone,"CDS"),(zone,"CDNSKEY"),(zone,"DNSKEY"),(www,"A"),(www,"CNAME"),(nonexistent,"A")]:
        try:
            r=query(ip,name,typ,True)
            emit("recursive",resolver=label,name=str(name),type=typ,rcode=dns.rcode.to_text(r.rcode()),ad=bool(r.flags&dns.flags.AD),answer=rows([x for x in r.answer if x.rdtype!=dns.rdatatype.RRSIG]),proof_types=sorted({dns.rdatatype.to_text(x.rdtype) for x in r.authority if x.rdtype in [dns.rdatatype.NSEC,dns.rdatatype.NSEC3]}))
        except Exception as e:emit("resolver_error",resolver=label,name=str(name),type=typ,error=str(e))
import shutil
with cf.ThreadPoolExecutor(max_workers=7) as pool:
    list(pool.map(server_audit,servers))
    list(pool.map(recursive_audit,resolvers.items()))
emit("complete")
