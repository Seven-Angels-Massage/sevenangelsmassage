"""Bunny-only independent, read-only recursive comparisons.

Run out of band, never import into a production writer or START/STOP gate.
Recursive cache/egress answers are observations, not regional eligibility,
publication approval, or a substitute for pinned HTTPS / Manila evidence.
"""
from concurrent.futures import ThreadPoolExecutor
import json
from time import monotonic

import httpx

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype

import bunny_ecs_shadow as ecs
from bunny_ecs_qualification import manila

RESOLVERS = {
    "Google": "https://dns.google/dns-query",
    "Quad9": "https://dns.quad9.net/dns-query",
    "Cloudflare": "https://cloudflare-dns.com/dns-query",
}
CONTENT_TYPE = "application/dns-message"
MAX_BYTES = 65535


def request(rrtype):
    if rrtype not in ecs.FAMILIES:
        raise ValueError("unexpected query family")
    # Ordinary recursive view, not an ECS simulation. No client subnet sent.
    q = dns.message.make_query(ecs.SOURCE, rrtype, use_edns=0, payload=1232)
    q.id = 0
    return q


def validate_reply(q, reply, rrtype):
    if (not q.is_response(reply) or not reply.flags & dns.flags.RA
            or reply.flags & dns.flags.TC or reply.rcode() != dns.rcode.NOERROR
            or len(reply.answer) != 1):
        return None
    rr = reply.answer[0]
    if (str(rr.name).lower() != ecs.SOURCE
            or rr.rdtype != dns.rdatatype.from_text(rrtype)
            or rr.rdclass != dns.rdataclass.IN):
        return None
    try:
        values = sorted({ecs.ip(item.address, ecs.FAMILIES[rrtype]) for item in rr})
    except (ValueError, AttributeError):
        return None
    return {"records": values, "ttl": rr.ttl, "ad": bool(reply.flags & dns.flags.AD)} if values else None


def _read(client, endpoint, q, rrtype):
    with client.stream("POST", endpoint, content=q.to_wire(),
                       headers={"Accept": CONTENT_TYPE, "Content-Type": CONTENT_TYPE}) as response:
        if (response.status_code != 200 or str(response.url) != endpoint
                or response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != CONTENT_TYPE):
            raise ValueError("unexpected DoH response")
        raw = bytearray()
        for chunk in response.iter_bytes(chunk_size=4096):
            raw.extend(chunk)
            if len(raw) > MAX_BYTES:
                raise ValueError("invalid DoH size")
        if not raw:
            raise ValueError("empty DoH response")
        return validate_reply(q, dns.message.from_wire(bytes(raw)), rrtype), response.http_version


def observe(name, rrtype, *, client=None):
    if name not in RESOLVERS:
        raise ValueError("unknown Bunny observer")
    q = request(rrtype)
    endpoint = RESOLVERS[name]
    start = monotonic()
    result = version = None
    try:
        if client is not None:
            result, version = _read(client, endpoint, q, rrtype)
        else:
            # Quad9 returned HTTP 505 for the previous HTTP/1.1-only test.
            # Use the repo's existing pinned TLS HTTP/2-capable transport.
            with httpx.Client(http2=True, verify=True, follow_redirects=False,
                              trust_env=False, timeout=httpx.Timeout(4, connect=3)) as transport:
                result, version = _read(transport, endpoint, q, rrtype)
    except (dns.exception.DNSException, httpx.HTTPError, OSError, ValueError, TypeError):
        pass
    return {"reply": result, "http": version, "ms": round((monotonic()-start)*1000, 3)}


def survey(*, observation=observe):
    """Exactly six independent requests. No mutations, no retry or wait for quorum."""
    with ThreadPoolExecutor(max_workers=6) as pool:
        jobs = {(rr, name): pool.submit(observation, name, rr)
                for rr in ecs.FAMILIES for name in RESOLVERS}
        return {rr: {name: jobs[rr, name].result() for name in RESOLVERS}
                for rr in ecs.FAMILIES}


def compare(recursive, direct, regional):
    """Pure observational set differences. Unknown is not an empty RRset."""
    if recursive is None:
        return None
    records = set(recursive["records"])
    def diff(other):
        if other is None:
            return None
        other = set(other)
        return {"shared": sorted(records & other), "recursive_only": sorted(records - other),
                "other_only": sorted(other - records)}
    return {"ecs": diff(direct), "Manila": diff(regional)}


def _timed(fn, *args, **kwargs):
    start = monotonic()
    return fn(*args, **kwargs), round((monotonic()-start)*1000, 3)


def main():
    # Standalone comparison with shadow direct ECS and existing real Manila DNS.
    # No periodic scheduling, credentials, HTTP(S) eligibility, or publication.
    start = monotonic()
    with ThreadPoolExecutor(max_workers=8) as pool:
        direct = pool.submit(_timed, ecs.survey, {}, profile="narrow")
        recursive = pool.submit(_timed, survey)
        regional = {(rr, ns): pool.submit(manila, ns.rstrip("."), rr)
                    for rr in ecs.FAMILIES for ns in ecs.AUTHORITIES}
        rec, rec_ms = recursive.result()
        print("RECURSIVE_MATRIX_MS", rec_ms, flush=True)
        try:
            direct_rows, direct_ms = direct.result()
        except (dns.exception.DNSException, OSError, ValueError):
            direct_rows, direct_ms = None, None
        print("DIRECT_MATRIX_MS", direct_ms, flush=True)
        regional_rows = {key: job.result() for key, job in regional.items()}
    for rr, family in ecs.FAMILIES.items():
        valid = [ob["reply"] for row in (direct_rows or {}).get(rr, {}).values()
                 for ob in row["observations"].values() if ob["reply"] is not None]
        direct_values = {ip for reply in valid for ip in reply["records"]} if valid else None
        geo = []
        for ns in ecs.AUTHORITIES:
            row = regional_rows[rr, ns]
            good = [x for x in row.get("rows", []) if x.get("city") == "Manila"
                    and x.get("country") in ("PH", "Philippines") and x.get("status") == "finished"
                    and x.get("rcode") == 0 and x.get("aa")]
            if len(good) == 1:
                try:
                    values = {ecs.ip(ip, family) for ip in good[0]["answers"]}
                except (ValueError, TypeError):
                    continue
                if values:
                    geo.append(values)
        manila_values = set().union(*geo) if geo else None
        print("COMPARISON_INPUT", rr, "ECS", len(valid), "unique",
              len(direct_values or ()), "MANILA", len(geo), "unique", len(manila_values or ()), flush=True)
        for name, row in rec[rr].items():
            diff = compare(row["reply"], direct_values, manila_values)
            compact = None if diff is None else {
                label: None if value is None else {"shared": value["shared"],
                    "recursive_only": value["recursive_only"], "other_only_count": len(value["other_only"])}
                for label, value in diff.items()}
            print("RECURSIVE", rr, name, json.dumps(row, sort_keys=True),
                  "COMPARE", json.dumps(compact, sort_keys=True), flush=True)
    print("STANDALONE_WALL_MS", round((monotonic()-start)*1000, 3), flush=True)
    print("BUNNY_RECURSIVE_SHADOW_COMPLETE", flush=True)


if __name__ == "__main__":
    main()
