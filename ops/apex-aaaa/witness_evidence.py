"""Advisory exact-candidate comparison for already authenticated witness JSON.

No networking, token handling, persistence, DNS mutations or controller imports.
A match corroborates a local candidate set; it is never write authorization.
Callers must establish authentication, request freshness and local discovery.
"""
import ipaddress
import math
import re

SOURCES = {
    "cloudflare": "www.sevenangelsmassage.com",
    "bunny": "sam-apex-redirect.b-cdn.net",
}
REDIRECT = "https://www.sevenangelsmassage.com/"


def _ip(value):
    if not isinstance(value, str):
        raise ValueError("not an IPv6 string")
    address = ipaddress.IPv6Address(value)
    if (not address.is_global or address.is_multicast or
            address.ipv4_mapped is not None or address.scope_id is not None):
        raise ValueError("not publicly routable IPv6")
    return address


def _set(values):
    if not isinstance(values, (tuple, list, set, frozenset)) or not values:
        raise ValueError("empty or invalid IPv6 inventory")
    addresses = [_ip(v) for v in values]
    if len(set(addresses)) != len(addresses):
        raise ValueError("duplicate IPv6 entry")
    return set(addresses)


def _hsts(value):
    if not isinstance(value, str):
        return False
    parts = [p.strip().lower() for p in value.split(";")]
    ages = [m[1] for p in parts if (m := re.fullmatch(r"max-age\s*=\s*(\d{1,12})", p))]
    return (len(ages) == 1 and sum(p.startswith("max-age") for p in parts) == 1
            and int(ages[0]) >= 31536000 and parts.count("includesubdomains") == 1
            and parts.count("preload") == 1)


def _forced_http(r):
    clear = r["forced_http"]
    return (clear["label"] == r["label"] and _ip(clear["ip"]) == _ip(r["ip"])
            and _ip(clear["remote"]) == _ip(r["ip"]) and clear["peer"] is True
            and clear["passed"] is True and clear["tls"] is None
            and type(clear["curl_exit"]) is int and clear["curl_exit"] == 0
            and type(clear["http"]) is int and clear["http"] in (301, 308)
            and clear["location"] in (REDIRECT, "https://sevenangelsmassage.com/")
            and type(clear["curl_ms"]) in (int, float) and math.isfinite(clear["curl_ms"])
            and clear["curl_ms"] >= 0)


def corroborates(group, expected, response):
    """Return True only for exact matching, successful managed curl evidence.

    A failed, delayed or divergent witness response must not invalidate the
    independent direct curl path or override any actual local TLS failure.
    No fallback or production integration is implemented here.
    """
    try:
        if group not in SOURCES or type(response) is not dict:
            return False
        expected_set = _set(expected)
        # Source sets are independently discovered, so never infer coverage
        # from the service's global passed flag alone.
        discovery = response["discovery"]
        results = response["results"]
        if not isinstance(discovery, list) or not isinstance(results, list):
            return False
        rows = [r for r in discovery if r["label"] == group]
        if (len(rows) != 1 or rows[0]["host"] != SOURCES[group]
                or "error" in rows[0] or _set(rows[0]["values"]) != expected_set):
            return False
        probes = [r for r in results if r["label"] == group]
        if _set([r["ip"] for r in probes]) != expected_set:
            return False
        return all(
            r["passed"] is True and r["tls"] is True and r["peer"] is True
            and type(r["curl_exit"]) is int and r["curl_exit"] == 0
            and type(r["http"]) is int and r["http"] == 301
            and _ip(r["ip"]) == _ip(r["remote"]) and r["location"] == REDIRECT
            and _hsts(r["hsts"]) and _forced_http(r)
            and type(r["curl_ms"]) in (int, float) and math.isfinite(r["curl_ms"])
            and r["curl_ms"] >= 0 for r in probes
        )
    except (KeyError, TypeError, ValueError, OverflowError):
        return False
