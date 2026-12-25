"""Read-only Bunny qualification for the isolated warm probe.

No publisher, provider credentials or persistent results. Measure the full
pool separately from START. A successful result is not a writer permit.
"""
from concurrent.futures import ThreadPoolExecutor
from time import monotonic, sleep
import dns.exception
from urllib.error import HTTPError
from urllib.request import Request, build_opener
import json
import re

import bunny_ecs_shadow as ecs
import bunny_edge_shadow as edge
import bunny_regional_shadow as regional

API = "https://api.globalping.io/v1/"
# Leave the existing 30-test manual reserve plus the next Manila A/AAAA pair.
RESERVE = 32
WORKERS = 8
MAX_AGE = 30


def request(path, payload=None):
    body = None if payload is None else json.dumps(payload).encode()
    req = Request(API + path, data=body, headers={"Content-Type":"application/json"})
    with build_opener(edge.NoRedirect()).open(req, timeout=4) as res:
        if res.status not in (200, 202) or res.geturl() != req.full_url:
            raise ValueError("Invalid measurement transport")
        # The public inventory grows with every probe. Keep individual
        # measurement and quota responses under the original bounded cap.
        cap = 8 * 1024**2 if path == "probes" and payload is None else 2**21
        data = res.read(cap + 1)
        if len(data) > cap:
            raise ValueError("Oversized measurement")
        return json.loads(data)


def limits():
    quota = request("limits")["rateLimit"]["measurements"]["create"]
    if quota["type"] != "ip" or type(quota["remaining"]) is not int or not 0 <= quota["remaining"] <= quota["limit"]:
        raise ValueError("Missing free measurement budget")
    return min(250, quota["remaining"])


def available():
    # GET /probes lists online probes. Inventory nests ASN under location.
    return {loc["asn"] for p in request("probes") if isinstance(p,dict)
            and isinstance(loc := p.get("location"),dict) and loc.get("country") == "PH"
            and type(loc.get("asn")) is int}


def measure(ip, protocol, asn, deadline, *, diagnostic=None):
    """One POST per protocol/location set. No retries, no fallback region."""
    locations = [{"country":"PH", "asn":asn}] if asn else [{"magic":"Asia"}, {"magic":"Europe"}]
    if asn == "PH":
        locations = [{"country":"PH"}]
    opts = {"protocol":protocol, "request":{"host":edge.APEX, "method":"HEAD"}}
    spec = {"type":"http", "target":ip, "locations":locations,
            "limit":len(locations), "measurementOptions":opts}
    if monotonic() >= deadline:
        return []
    try:
        ident = request("measurements", spec)["id"]
        if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9]{1,64}", ident):
            return []
        for delay in (.75, 1.25, 2.2, 3.5):
            if monotonic() + delay >= deadline:
                break
            sleep(delay)
            result = request("measurements/" + ident)
            if result.get("status") == "in-progress":
                continue
            if (result.get("status") != "finished" or result.get("id") != ident
                    or result.get("target") != ip or result.get("type") != "http"):
                return []
            return result["results"]
    except HTTPError as exc:
        if diagnostic is not None:
            diagnostic("http-" + str(exc.code))
        exc.close()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        if diagnostic is not None:
            diagnostic(type(exc).__name__)
    return []


def collect(diagnostics=None):
    """Run narrow ECS, both feeds, probe inventory and free quota in parallel."""
    with ThreadPoolExecutor(max_workers=5) as pool:
        dns = pool.submit(ecs.survey, {}, profile="narrow")
        feeds = {k:pool.submit(edge.fetch_feed, v) for k,v in ecs.FAMILIES.items()}
        probes, budget = pool.submit(available), pool.submit(limits)
        tasks = {"ecs":dns, "ph":probes, "quota":budget, **feeds}
        if diagnostics is not None:
            for name,task in tasks.items():
                error = task.exception()
                if error is None:
                    diagnostics[name] = task.result() if name=="quota" else len(task.result())
                else:
                    # Report only fixed local labels. No upstream payloads.
                    message = str(error)
                    diagnostics[name] = message if message in {
                        "Bunny delegation changed","shared authority address",
                        "Bunny authority address changed","missing authority address",
                        "Missing free measurement budget","Oversized measurement",
                        "invalid feed","invalid feed list","non-public or wrong-family address",
                        "Invalid measurement transport","non-string address"
                    } else type(error).__name__
        return dns.result(), {k:v.result() for k,v in feeds.items()}, probes.result(), budget.result()


def candidates(matrix, feeds, asns):
    # Only current direct replies and official edge members can be probed.
    # Plan coverage first, then include every additional eligible IP once.
    pairs, missing = set(), {}
    for kind, version in ecs.FAMILIES.items():
        plan = regional.plan_measurements(kind, matrix[kind], feeds[kind], asns, remaining_tests=250)
        if not plan["complete_plan"]:
            missing[kind] = plan["uncovered"]
            continue
        pairs.update(plan["pairs"])
        possible = {}
        for hint in ecs.NARROW_HINTS:
            matches = regional.HINT_ASNS[hint] & asns
            for row in matrix[kind][hint]["observations"].values():
                if row["reply"] and matches:
                    for raw in row["reply"]["records"]:
                        ip = edge.literal(raw, version)
                        if ip in feeds[kind]:
                            possible.setdefault(ip,set()).update(matches)
        covered = {ip for ip,_ in pairs}
        pairs.update((ip,min(networks)) for ip,networks in possible.items() if ip not in covered)
    return pairs, missing


def country_pool(matrix,feeds):
    """Comparison only. Never imply a matching access ISP from a country result."""
    selected = {}
    for k,version in ecs.FAMILIES.items():
        if set(matrix[k])!=set(ecs.NARROW_HINTS):
            raise ValueError("missing PH hint")
        pool = set()
        for data in matrix[k].values():
            replies = data["observations"]
            regional.validate_sources(replies)
            covered = 0
            for row in replies.values():
                if row.get("negative"):
                    raise ValueError("negative authority")
                if row["reply"] is None:
                    continue
                ips = {edge.literal(ip,version) for ip in row["reply"]["records"]} & feeds[k]
                if ips:
                    covered += 1
                    pool.update(ips)
            if covered != 2:
                raise ValueError("missing authority")
        selected[k] = sorted(pool)
    return selected


def country_pair(ip,deadline):
    # Let a PH probe with actual family support perform the first hop.
    # Bind the second to its actual ASN. Never infer support from /probes.
    first = measure(ip,"HTTP","PH",deadline)
    if not isinstance(first,list) or len(first)!=1:
        return None
    probe = first[0]["probe"]
    asn = probe["asn"]
    if (type(asn) is not int or asn<=0 or probe["country"]!="PH"
            or edge.pinned_result(first[0]["result"],ip,"HTTP")!="pass"):
        return None
    second = measure(ip,"HTTPS",asn,deadline)
    if not isinstance(second,list) or len(second)!=1:
        return None
    proof = regional.qualified_asns(ip,[{"protocol":"HTTP","row":first[0]},
                                       {"protocol":"HTTPS","row":second[0]}])
    return asn if proof=={asn} else None


def qualify(reserve, *, compare_country=False):
    try:
        return _qualify(reserve,compare_country)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, dns.exception.DNSException):
        return {"status":"hold", "reason":"invalid-evidence", "selected":{}}


def _qualify(reserve,compare_country):
    """Called only through the parent-debited, credential-free probe task."""
    start = monotonic()
    def held(reason, **details):
        return {"status":"hold", "reason":reason, "selected":{}, **details}
    try:
        matrix, feeds, asns, remaining = collect()
        if compare_country:
            pool = country_pool(matrix,feeds)
            if len(asns)<2 or any(len(group)<2 for group in pool.values()):
                return held("insufficient-diversity")
            pairs = {(ip,"PH") for group in pool.values() for ip in group}
            missing = {}
        else:
            pairs, missing = candidates(matrix, feeds, asns)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, dns.exception.DNSException):
        return held("discovery")
    if missing or not pairs:
        return held("coverage", uncovered=missing)
    ips = sorted({ip for ip,_ in pairs})
    # All-or-hold. Never trim the pool to fit a budget. Parent persists
    # charges before any POST and cannot refund an uncertain dispatch.
    cost = 4*len(ips) + 2*len(pairs)
    if cost + RESERVE > remaining:
        return held("quota", required=cost)
    for charge in [4]*len(ips) + [1]*(2*len(pairs)):
        if monotonic()-start >= MAX_AGE or reserve(charge) is not True:
            return held("reservation")
    jobs = [(ip,p,asn) for ip,asn in [(i,None) for i in ips]+sorted(pairs)
            for p in ("HTTP","HTTPS")]
    with ThreadPoolExecutor(max_workers=WORKERS) as executor:
        if compare_country:
            jobs = [j for j in jobs if j[2] is None]
            ph = {ip:executor.submit(country_pair,ip,start+MAX_AGE) for ip in ips}
        futures = {job:executor.submit(measure,*job,start+MAX_AGE) for job in jobs}
        results = {job:f.result() for job,f in futures.items()}
        if compare_country:
            witnesses = {ip:f.result() for ip,f in ph.items()}
    if not 0 <= monotonic()-start < MAX_AGE:
        return held("expired")
    checked = {}
    for ip in ips:
        evidence = []
        for protocol in ("HTTP","HTTPS"):
            rows = results[ip,protocol,None]
            if (not isinstance(rows,list) or len(rows)!=2 or
                    {r.get("probe",{}).get("continent") for r in rows} != {"AS","EU"} or
                    any(edge.pinned_result(r.get("result"),ip,protocol)!="pass" for r in rows)):
                return held("endpoint", address=ip)
            if compare_country:
                continue
            for peer,asn in pairs:
                if peer != ip:
                    continue
                local = results[ip,protocol,asn]
                if (not isinstance(local,list) or len(local)!=1 or
                        local[0].get("probe",{}).get("asn") != asn):
                    return held("regional-unavailable", address=ip)
                evidence.append({"protocol":protocol,"row":local[0]})
        if compare_country:
            if witnesses[ip] not in asns:
                return held("country-evidence")
            continue
        checked[ip] = regional.qualified_asns(ip,evidence)
        if checked[ip] != {asn for peer,asn in pairs if peer==ip}:
            return held("regional-evidence", address=ip)
    if compare_country:
        diversity = {k:len({witnesses[ip] for ip in group}) for k,group in pool.items()}
        if min(diversity.values())<2:
            return held("insufficient-diversity")
        # No address selection or authorizing output. Keep this distinct
        # from the existing per-ISP and actual Manila acceptance paths.
        return {"status":"country-comparison","selected":{},"networks":diversity,
                "counts":{k:len(group) for k,group in pool.items()},"measurements":cost,
                "elapsed_ms":round(1000*(monotonic()-start),2)}
    selected = {}
    for kind in ecs.FAMILIES:
        proof = regional.shortlist(kind,matrix[kind],feeds[kind],checked)
        if not proof["complete"]:
            return held("coverage")
        selected[kind] = proof["selected"]
    if sorted(selected["A"] + selected["AAAA"]) != ips:
        return held("incomplete")
    return {"status":"qualified-sample", "selected":selected, "measurements":cost,
            "elapsed_ms":round(1000*(monotonic()-start),2)}
