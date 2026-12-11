"""One-shot runner diagnostic: read-only DNS API inventories and public observations.

The credential phase uses the standard library exclusively and fixed GET-only
endpoints. No token, headers, response body, provider identifiers, or exception
text is logged. Public DNS/TLS checks run later without credentials.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import (HTTPRedirectHandler, HTTPSHandler, ProxyHandler,
                            Request, build_opener)

DOMAIN = "sevenangelsmassage.com"
DES = f"https://desec.io/api/v1/domains/{DOMAIN}/"
CF = "https://api.cloudflare.com/client/v4/zones/71c82fe983658e4aea213fc38acfe425/dns_records"
KINDS = ("A", "AAAA")
PROTECTED = "75.2.60.5"
TTL = 900
LIMIT = 4 * 1024 * 1024


class Held(ValueError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get_json(url, token, scheme, *, absent=False):
    # Only fixed provider API resources are permitted and redirects are blocked.
    if scheme == "Token":
        valid = url in {DES, *(DES + f"rrsets/@/{kind}/" for kind in KINDS)}
    elif scheme == "Bearer":
        valid = url.startswith(CF + "?") and url[len(CF) + 1:].startswith("name=" + DOMAIN + "&")
    else:
        valid = False
    if not valid or not token or any(ch.isspace() for ch in token):
        raise Held("Invalid scoped read configuration")
    opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
    req = Request(url, method="GET", headers={"Authorization": f"{scheme} {token}",
                                             "Accept": "application/json"})
    try:
        with opener.open(req, timeout=10) as response:
            if response.status != 200:
                raise Held("Unexpected API status")
            data = response.read(LIMIT + 1)
            if len(data) > LIMIT:
                raise Held("API response exceeded diagnostic bound")
            return json.loads(data)
    except HTTPError as exc:
        if absent and exc.code == 404:
            return None
        raise Held(f"GET returned HTTP {exc.code}") from None
    except (URLError, OSError, ValueError):
        raise Held("GET transport or response not verified") from None


def normalize(values, kind):
    if not isinstance(values, (list, tuple)):
        raise Held("Invalid address list")
    result = []
    for value in values:
        if not isinstance(value, str):
            raise Held("Invalid address")
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            raise Held("Invalid address") from None
        if (ip.version != (4 if kind == "A" else 6) or not ip.is_global or ip.is_multicast
                or getattr(ip, "scope_id", None) is not None or getattr(ip, "ipv4_mapped", None) is not None):
            raise Held("Nonpublic or wrong-family address")
        result.append(str(ip))
    if len(result) != len(set(result)):
        raise Held("Duplicate address")
    return tuple(sorted(result))


def desec_inventory(token):
    base = get_json(DES, token, "Token")
    if (not isinstance(base, dict) or base.get("name") != DOMAIN
            or type(base.get("minimum_ttl")) is not int):
        raise Held("deSEC domain readback rejected")
    result = {"minimum_ttl": base["minimum_ttl"], "families": {}}
    for kind in KINDS:
        rr = get_json(DES + f"rrsets/@/{kind}/", token, "Token", absent=True)
        if rr is None:
            result["families"][kind] = {"records": [], "ttl": None, "read_status": 404}
            continue
        if (not isinstance(rr, dict) or rr.get("subname") != "" or rr.get("type") != kind
                or rr.get("domain", DOMAIN) != DOMAIN or type(rr.get("ttl")) is not int):
            raise Held("deSEC RRset readback rejected")
        result["families"][kind] = {"records": normalize(rr.get("records"), kind),
                                     "ttl": rr["ttl"], "read_status": 200}
    return result


def cloudflare_inventory(token):
    page, total = 1, None
    rows, seen = [], set()
    while True:
        query = urlencode({"name": DOMAIN, "per_page": 100, "page": page})
        data = get_json(CF + "?" + query, token, "Bearer")
        if not isinstance(data, dict) or data.get("success") is not True:
            raise Held("Cloudflare API readback rejected")
        info, part = data.get("result_info"), data.get("result")
        if (not isinstance(info, dict) or not isinstance(part, list)
                or type(info.get("total_count")) is not int or type(info.get("total_pages")) is not int
                or info.get("page") != page or info.get("count") != len(part)):
            raise Held("Cloudflare pagination rejected")
        shape = (info["total_count"], info["total_pages"])
        if total is None:
            total = shape
        if total != shape or shape[0] < 0 or not 0 <= shape[1] <= 1000:
            raise Held("Cloudflare inventory changed or pagination rejected")
        for item in part:
            if (not isinstance(item, dict) or item.get("name") != DOMAIN
                    or not isinstance(item.get("id"), str) or item["id"] in seen):
                raise Held("Cloudflare inventory identity rejected")
            seen.add(item["id"])
            rows.append(item)
        if page >= shape[1]:
            break
        page += 1
    if len(rows) != total[0]:
        raise Held("Cloudflare inventory incomplete")
    result = {"families": {}}
    for kind in KINDS:
        selected = [r for r in rows if r.get("type") == kind]
        result["families"][kind] = {
            "records": normalize([r.get("content") for r in selected], kind),
            "ttl": TTL if selected and all(r.get("ttl") == TTL for r in selected) else None,
            "dns_only": all(r.get("proxied") is False for r in selected),
            "read_status": 200,
        }
    return result


def read_inventory(provider, output):
    start = time.monotonic()
    token = os.environ.get("DIAGNOSTIC_API_TOKEN", "")
    try:
        result = (desec_inventory if provider == "desec" else cloudflare_inventory)(token)
        result["elapsed_seconds"] = round(time.monotonic() - start, 3)
        result["provider"] = provider
        # Only validated public addresses and public TTLs reach logs/files.
        Path(output).write_text(json.dumps(result), encoding="utf-8")
        print(json.dumps({"api_read": result}), flush=True)
        return 0
    except Held as exc:
        print(json.dumps({"provider": provider, "api_read": "UNVERIFIED", "reason": str(exc)}))
        return 1
    except Exception as exc:
        print(json.dumps({"provider": provider, "api_read": "UNVERIFIED", "reason": type(exc).__name__}))
        return 1


def public_checks(directory):
    import apex_publication as pub
    import candidate_https
    import controller as control
    from functools import partial

    start = time.monotonic()
    inventories = {}
    for provider in ("cloudflare", "desec"):
        try:
            content = json.loads((Path(directory) / f"{provider}.json").read_text(encoding="utf-8"))
            if content["provider"] != provider:
                raise Held("Wrong provider")
            inventories[provider] = content
        except (OSError, ValueError, KeyError, Held):
            pass
    targets = {provider: {kind: normalize(data["families"][kind]["records"], kind)
                          for kind in KINDS} for provider, data in inventories.items()}
    validator = {k: partial(normalize, kind=k) for k in KINDS}
    api_equal = len(targets) == 2 and targets["cloudflare"] == targets["desec"]
    api_ttl_valid = len(inventories) == 2 and inventories["desec"]["minimum_ttl"] <= TTL and all(
        (not data["families"][kind]["records"] or data["families"][kind]["ttl"] == TTL)
        and data["families"][kind].get("dns_only", True)
        for data in inventories.values() for kind in KINDS)
    protected = len(targets) == 2 and all(PROTECTED in t["A"] for t in targets.values())
    print(json.dumps({"api_equal": api_equal, "api_ttl_valid": api_ttl_valid, "protected_netlify": protected}))
    discovery = {}
    trust_details = {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        future = pool.submit(control.discover, discovery)
        try:
            parent_ds = pub.trusted_ds(trust_details)
        except pub.QUERY_ERRORS:
            parent_ds = None
        endpoints, trusted_cf = future.result()
    # The candidate verifies signatures against the authenticated parent DS.
    print(json.dumps({"parent_ds_quorum": parent_ds is not None,
                      "parent_ds_key_tags": sorted({ds.key_tag for ds in parent_ds or ()}),
                      "parent_ds_resolver_details": trust_details,
                      "nameserver_discovery": discovery}), flush=True)
    jobs = [(host, address) for host, ips in endpoints.items() for address in ips]
    def probe(job):
        host, address = job
        provider = "cloudflare" if host in control.CF_NS else "desec"
        target = targets.get(provider, {kind: () for kind in KINDS})
        begin = time.monotonic()
        rows = pub.at_endpoint(address, parent_ds, target, validator, TTL)
        for row in rows:
            row.update(nameserver=host, endpoint=address, api_target_available=provider in targets,
                       verified=row["verified"] and provider in targets)
        return rows, round(time.monotonic() - begin, 3)
    observations = []
    if parent_ds and jobs:
        with ThreadPoolExecutor(max_workers=min(16, len(jobs))) as pool:
            for (host, address), (rows, elapsed) in zip(jobs, pool.map(probe, jobs)):
                observations.extend(rows)
                print(json.dumps({"authority": host, "endpoint": address, "elapsed_seconds": elapsed,
                                  "answers": rows}), flush=True)
    verified = {host: bool(endpoints.get(host)) and bool(discovery.get(host, {}).get("agreed")) and
                all(any(r["nameserver"] == host and r["endpoint"] == ip and r["type"] == family and r["verified"]
                        for r in observations) for ip in endpoints.get(host, ()) for family in KINDS)
                for host in (*control.CF_NS, *control.DESEC_NS)}
    operational = bool(parent_ds and trusted_cf and all(verified.get(host) for host in (*control.CF_NS, control.DESEC_NS[0])))
    full = operational and bool(verified.get(control.DESEC_NS[1]))
    if targets:
        pub.report_recursive(targets, validator)
    # Direct IPv4 and IPv6 HTTPS to the currently configured public apex values.
    addresses = sorted({ip for t in targets.values() for kind in KINDS for ip in t[kind]})
    def https(ip):
        row = {"address": ip, "family": ipaddress.ip_address(ip).version,
               "tcp_443": False, "https_301_hsts": False}
        try:
            with socket.create_connection((ip, 443), timeout=3):
                row["tcp_443"] = True
        except OSError as exc:
            row["tcp_error"] = type(exc).__name__
            row["errno"] = exc.errno
        if row["tcp_443"]:
            row["https_301_hsts"] = candidate_https.https_ok(ip)
        return row
    connectivity = []
    if addresses:
        with ThreadPoolExecutor(max_workers=min(8, len(addresses))) as pool:
            connectivity = list(pool.map(https, addresses))
    print(json.dumps({"direct_https": connectivity}), flush=True)
    print(json.dumps({"diagnostic_summary": {"api_equal": api_equal, "api_ttl_valid": api_ttl_valid,
          "protected_netlify": protected, "parent_ds_quorum": parent_ds is not None,
          "nameserver_verified": verified, "operational_publication_snapshot": operational,
          "full_convergence_snapshot": full, "elapsed_seconds": round(time.monotonic() - start, 3),
          "writes_attempted": 0, "performance_test": False}}), flush=True)
    return 0 if api_equal and api_ttl_valid and protected and operational and full else 1


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("desec", "cloudflare", "public"))
    p.add_argument("path")
    args = p.parse_args()
    if args.mode == "public":
        return public_checks(args.path)
    return read_inventory(args.mode, args.path)


if __name__ == "__main__":
    raise SystemExit(main())
