"""Read-only Bunny edge feed observations and pinned HTTP/HTTPS comparison.
The draft warm reader checks fresh feeds. A feed match alone is not proof
of client reachability or Manila GeoDNS suitability.
"""
import ipaddress
import json
import re
from urllib.request import Request, HTTPRedirectHandler, build_opener
from bunny_tls import certificate_ok

APEX = "sevenangelsmassage.com"
DESTINATION = "https://www." + APEX + "/"
FEEDS = {4: "https://api.bunny.net/system/edgeserverlist",
         6: "https://api.bunny.net/system/edgeserverlist/ipv6"}
MAX_BYTES = 1024 * 1024

def literal(value, family):
    if not isinstance(value, str):
        raise ValueError("non-string address")
    addr = ipaddress.ip_address(value)
    if (addr.version != family or not addr.is_global or addr.is_multicast
            or getattr(addr, "ipv4_mapped", None) or getattr(addr, "scope_id", None)):
        raise ValueError("non-public or wrong-family address")
    return str(addr)

def parse_feed(raw, family):
    if family not in FEEDS or not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("invalid feed")
    values = json.loads(raw)
    if not isinstance(values, list) or not 1 <= len(values) <= 20000:
        raise ValueError("invalid feed list")
    return frozenset(literal(v, family) for v in values)

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def fetch_feed(family, *, opener=None):
    # Explicit official endpoint only, normal certificate validation, no
    # redirected requests, no credentials. Separate fresh feed per family.
    r = Request(FEEDS[family], headers={"Accept": "application/json"})
    with (opener or build_opener(NoRedirect())).open(r, timeout=5) as response:
        if response.status != 200 or response.geturl() != FEEDS[family]:
            raise ValueError("unexpected feed response")
        return parse_feed(response.read(MAX_BYTES + 1), family)

def membership(candidates, feed, family):
    expected = {literal(x, family) for x in candidates}
    if feed is None:
        return {"listed": [], "unlisted": [], "unknown": sorted(expected)}
    return {"listed": sorted(expected & feed), "unlisted": sorted(expected - feed), "unknown": []}

def pinned_result(result, address, protocol):
    """Validate only an exact pinned result; no inferred certificate
    validity, no follow-redirect, no HTTP HSTS assumption.
    """
    try:
        family = ipaddress.ip_address(address).version
        if result.get("status") != "finished" or literal(result.get("resolvedAddress"), family) != literal(address, family):
            return "unknown"
        raw = result.get("headers")
        if not isinstance(raw, dict):
            return "unknown"
        headers = {k.lower():v for k,v in raw.items()}
        if len(headers) != len(raw) or not isinstance(headers.get("location"), str):
            return "fail"
        code = result.get("statusCode")
        if protocol == "HTTP":
            return "pass" if code == 301 and headers["location"] == "https://" + APEX + "/" else "fail"
        if protocol != "HTTPS":
            return "unknown"
        tls = result.get("tls")
        sts = headers.get("strict-transport-security")
        if not isinstance(tls, dict) or not isinstance(sts, str):
            return "fail"
        terms = [x.strip().lower() for x in sts.split(";") if x.strip()]
        ages = [m[1] for x in terms if (m := re.fullmatch(r"max-age\s*=\s*(\d{1,12})", x))]
        valid = (len(ages) == 1 and sum(part.startswith("max-age") for part in terms) == 1
                 and int(ages[0]) >= 31536000 and terms.count("includesubdomains") == 1 and terms.count("preload") == 1)
        return "pass" if (code == 301 and headers["location"] == DESTINATION and certificate_ok(tls, APEX) and valid) else "fail"
    except (ValueError, TypeError, AttributeError):
        return "unknown"


def require_membership(desired):
    """One fresh read per changing family. A missing feed never prunes a set."""
    from concurrent.futures import ThreadPoolExecutor
    families = {"A":4, "AAAA":6}
    if not desired or not set(desired) <= families.keys():
        raise ValueError("Unknown or empty edge plan")
    with ThreadPoolExecutor(max_workers=2) as pool:
        feeds = {k:pool.submit(fetch_feed,families[k]) for k in desired}
        for k,values in desired.items():
            if not values or membership(values,feeds[k].result(),families[k])["unlisted"]:
                raise ValueError("Bunny edge membership held")
    return desired
