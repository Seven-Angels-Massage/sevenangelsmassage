"""Draft only: verified direct ECS observations, never a production write gate.

The ECS prefix is an approximation, not a Manila probe or HTTPS witness. Keep
the existing Globalping authority quorum and pinned HTTPS checks unchanged.
No code in the production controller imports this module.
"""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
from time import monotonic

import dns.edns
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver

SOURCE = "sam-apex-redirect.b-cdn.net."
ZONE = "b-cdn.net."
DELEGATION = ("ns1.bunnydns.com.", "ns2.bunnydns.com.", "ns3.bunnydns.com.")
# Dashboard-assigned nameservers for the user's Bunny DNS zone, NOT the
# b-cdn.net delegation. Require their complete IPv4 address sets to match
# the corresponding delegated CDN authorities before using them.
DASHBOARD_ALIAS = {"ns3.bunnydns.com.": "kiki.bunny.net.", "ns2.bunnydns.com.": "coco.bunny.net."}
PRIMARY = ("ns3.bunnydns.com.", "ns2.bunnydns.com.")
# Verify the entire b-cdn.net delegation, but query only Kiki and Coco.
# Only one absent primary per family and hint may be replaced by NS1.
BACKUP = "ns1.bunnydns.com."
AUTHORITIES = ORDER = PRIMARY
# Representative registered/routed Philippine ISP hints, not proof of
# Manila location or client reachability. DITO /24 is within its announced
# /18; both 2403:4c0::/32 and 2405:3200::/32 are routed by AS17639.
HINTS = ("112.198.0.0/16", "49.144.0.0/16", "136.158.0.0/16", "2001:4450::/32",
         "131.226.74.0/24", "2001:fd8::/32", "2403:4c0::/32", "2405:8d40::/32",
         "2405:3200::/32")
# Narrower candidate profile verified with RIPE RIS covering routes on
# 2026-12-13. Keep broad baseline available for repeat comparisons. A
# BGP origin/covering route is not proof of subscriber or Manila location.
NARROW_HINTS = ("49.146.0.0/24", "112.198.0.0/24", "136.158.0.0/24",
                "131.226.64.0/24", "2001:4450::/48", "2001:fd8::/48",
                "2405:3200::/48", "2403:4c0::/48", "2405:8d40:4400::/48")
PROFILE_HINTS = {"baseline": HINTS, "narrow": NARROW_HINTS}
FAMILIES = {"A": 4, "AAAA": 6}


def ip(value, family):
    try:
        address = ipaddress.ip_address(value)
        if address.version == family and address.is_global and not address.is_multicast and not getattr(address, "ipv4_mapped", None):
            return str(address)
    except (ValueError, TypeError):
        pass
    raise ValueError("nonpublic or wrong-family address")


def request(rrtype, hint):
    if rrtype not in FAMILIES or hint not in frozenset(HINTS + NARROW_HINTS):
        raise ValueError("unapproved observation profile")
    prefix = ipaddress.ip_network(hint)
    return dns.message.make_query(SOURCE, rrtype, use_edns=0, payload=1232,
            options=[dns.edns.ECSOption(str(prefix.network_address), prefix.prefixlen, 0)], flags=0)


def validate_reply(q, reply, rrtype, hint):
    """Accept exact responded subnet, nontruncated AA NOERROR, exact owner/type.
    Scope zero is valid but not evidence of GeoDNS differentiation."""
    expected = dns.rdatatype.from_text(rrtype)
    if (not q.is_response(reply) or not reply.flags & dns.flags.AA
            or reply.flags & dns.flags.TC or reply.rcode() != dns.rcode.NOERROR or len(reply.answer) != 1):
        return None
    options = [o for o in reply.options if o.otype == dns.edns.OptionType.ECS]
    if len(options) != 1 or not isinstance(options[0], dns.edns.ECSOption):
        return None
    o = options[0]
    n = ipaddress.ip_network(hint)
    if (o.family != (1 if n.version == 4 else 2) or o.srclen != n.prefixlen
            or not 0 <= o.scopelen <= n.max_prefixlen
            or ipaddress.ip_address(o.address) != n.network_address):
        return None
    rr = reply.answer[0]
    if str(rr.name).lower() != SOURCE or rr.rdtype != expected or rr.rdclass != dns.rdataclass.IN:
        return None
    try:
        values = sorted({ip(r.address, FAMILIES[rrtype]) for r in rr})
    except (ValueError, AttributeError):
        return None
    return {"records": values, "scope": o.scopelen, "ttl": rr.ttl} if values else None


def observe_pair(rrtype, hint, address, *, query=dns.query.udp):
    """Use UDP once with a bounded deadline; truncation/uncertainty stays unknown."""
    start = monotonic()
    try:
        q = request(rrtype, hint)
        reply = query(q, ip(address, 4), timeout=0.8)
        if (q.is_response(reply) and reply.flags & dns.flags.AA and not reply.flags & dns.flags.TC
                and (reply.rcode() == dns.rcode.NXDOMAIN or
                     (reply.rcode() == dns.rcode.NOERROR and not reply.answer))):
            # A valid negative is a hold. Never search for a positive elsewhere.
            return {"reply": None, "negative": True, "ms": round((monotonic()-start)*1000,3)}
        result = validate_reply(q, reply, rrtype, hint)
    except (dns.exception.DNSException, OSError, ValueError, TypeError):
        result = None
    return {"reply": result, "ms": round((monotonic()-start)*1000, 3)}


def authority_addresses(resolver=None, *, backup=False):
    """Verify exact delegation on each independent shadow experiment. Do not
    count different NS hostnames on the same address as independent."""
    r = resolver or dns.resolver.Resolver()
    names = {str(item.target).lower() for item in r.resolve(ZONE, "NS", lifetime=1.5)}
    if names != set(DELEGATION):
        raise ValueError("Bunny delegation changed")
    def lookup(name):
        values = sorted({ip(item.address, 4) for item in r.resolve(name, "A", lifetime=1.5)})
        if not values:
            raise ValueError("missing authority address")
        return tuple(values)
    selected = (*PRIMARY,BACKUP) if backup else PRIMARY
    with ThreadPoolExecutor(max_workers=5) as pool:
        names = (*selected, *DASHBOARD_ALIAS.values())
        resolved = dict(zip(names, pool.map(lookup, names)))
    if any(set(resolved[a]) & set(resolved[b]) for i,a in enumerate(selected) for b in selected[i+1:]):
        raise ValueError("shared authority address")
    if any(resolved[ns] != resolved[alias] for ns,alias in DASHBOARD_ALIAS.items()):
        raise ValueError("dashboard alias no longer matches delegated CDN authority")
    # Check NS1 independently only when a primary answer is missing.
    # Retain canonical delegated keys for comparison with current Manila code.
    return {ns: resolved[DASHBOARD_ALIAS.get(ns,ns)][0] for ns in selected}


def compare(ecs_by_authority, manila_by_authority):
    """Observational only. No fallback, union, or eligibility decision."""
    valid = {k: set(v["records"]) for k, v in ecs_by_authority.items() if v is not None}
    actual = {k: set(v) for k, v in manila_by_authority.items() if v is not None}
    pairs = sorted(valid.keys() & actual.keys())
    direct = set().union(*valid.values()) if valid else set()
    manila = set().union(*actual.values()) if actual else set()
    return {"matched_authorities": sum(valid[k] == actual[k] for k in pairs),
            "overlap_authorities": sum(bool(valid[k] & actual[k]) for k in pairs),
            "comparisons": len(pairs), "ecs_only": sorted(direct-manila),
            "manila_only": sorted(manila-direct), "shared": sorted(direct&manila),
            "complete": set(valid) == set(actual) == set(AUTHORITIES)}


def survey(manila, *, profile="baseline", resolver=None, query=dns.query.udp):
    """Fresh bounded out-of-band comparison; never invoke inline with START.
    Caller supplies already validated Manila replies by family/authority."""
    if profile not in PROFILE_HINTS:
        raise ValueError("unapproved observation profile")
    hints = PROFILE_HINTS[profile]
    addresses = authority_addresses(resolver)
    with ThreadPoolExecutor(max_workers=6) as pool:
        jobs = {(rr, hint, ns): pool.submit(observe_pair, rr, hint, address, query=query)
                for rr in FAMILIES for hint in hints for ns, address in addresses.items()}
        raw = {k: j.result() for k, j in jobs.items()}
        fallback = {}
        for rr in FAMILIES:
            for hint in hints:
                rows = {ns:raw[rr,hint,ns] for ns in PRIMARY}
                missing = [ns for ns,row in rows.items() if row["reply"] is None]
                if len(missing)==1 and not rows[missing[0]].get("negative"):
                    fallback[rr,hint] = missing[0]
        if fallback:
            verified = authority_addresses(resolver,backup=True)
            if any(verified[ns]!=addresses[ns] for ns in PRIMARY):
                raise ValueError("Bunny endpoints changed during fallback")
            jobs = {(rr,hint):pool.submit(observe_pair,rr,hint,verified[BACKUP],query=query)
                    for rr,hint in fallback}
            for key,job in jobs.items():
                raw[(*key,BACKUP)] = {**job.result(),"fallback_for":fallback[key]}

    def result(rr,hint):
        names = (*PRIMARY,BACKUP) if (rr,hint) in fallback else PRIMARY
        rows = {ns:{"source_name":DASHBOARD_ALIAS.get(ns,ns),**raw[rr,hint,ns]} for ns in names}
        observations = {ns:row["reply"] for ns,row in rows.items()}
        return {"observations":rows,"comparison":compare(observations,manila.get(rr,{}))}
    return {rr:{hint:result(rr,hint) for hint in hints} for rr in FAMILIES}
