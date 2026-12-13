"""Draft only: country+ASN pinned HTTP(S) qualification and ECS shortlist.

Inputs must be from one fresh, authenticated HTTPS observation batch. This
does not schedule Globalping, bind a controller or approve any DNS mutation.
A valid direct ECS hint is not proof of actual regional connectivity.
"""
import ipaddress

from bunny_ecs_shadow import AUTHORITIES, NARROW_HINTS, FAMILIES
from bunny_edge_shadow import pinned_result, literal

# Keep both Converge IPv6 hints; Globe has distinct broadband/mobile ASNs.
NETWORKS = (frozenset({9299}), frozenset({4775,132199}), frozenset({17639}),
            frozenset({139831}), frozenset({9299}), frozenset({4775,132199}),
            frozenset({17639}), frozenset({17639}), frozenset({139831}))
HINT_ASNS = dict(zip(NARROW_HINTS, NETWORKS))


def qualified_asns(address, measurements):
    """Both protocols must pass from the same actual Philippine ASN.
    A no-probe/error result is not a pass and a different ASN cannot fill
    another ISP's requirement. Multiple contradictory replies fail closed."""
    good, bad = {}, set()
    for item in measurements:
        try:
            protocol, row = item["protocol"], item["row"]
            probe, result = row["probe"], row["result"]
            asn = probe["asn"]
            if protocol not in ("HTTP", "HTTPS") or probe["country"] != "PH" or type(asn) is not int:
                continue
            verdict = pinned_result(result, address, protocol)
            if verdict == "pass":
                good.setdefault(asn,set()).add(protocol)
            else:
                bad.add(asn)
        except (KeyError, TypeError, ValueError):
            continue
    return frozenset(asn for asn, protocols in good.items()
                     if asn not in bad and protocols == {"HTTP", "HTTPS"})


def shortlist(rrtype, observations, edge_feed, regional_asns):
    """Greedy covering set, then remove redundant members; never truncate.

    Each published candidate must be feed-member and region-eligible. Each
    of nine hints must retain coverage of two different delegated authority
    replies using candidates proven via its actual ISP ASN. Rotating sets may
    be represented by different IPs; don't force intersection. An incomplete
    cover yields no candidate plan. This is a conservative *shadow policy*
    for comparison, not yet a replacement for production Globalping.
    """
    family = FAMILIES[rrtype]
    if edge_feed is None or set(observations) != set(NARROW_HINTS):
        return {"selected": [], "uncovered": list(NARROW_HINTS), "complete": False}
    coverage = {}
    for hint in NARROW_HINTS:
        replies = observations[hint]["observations"]
        if set(replies) != set(AUTHORITIES):
            raise ValueError("unexpected authority set")
        for ns, row in replies.items():
            reply = row["reply"]
            if not reply:
                continue
            for address in reply["records"]:
                ip = literal(address, family)
                if ip in edge_feed and set(regional_asns.get(ip, ())) & HINT_ASNS[hint]:
                    coverage.setdefault(ip,set()).add((hint, ns))

    def uncovered(pairs):
        return [hint for hint in NARROW_HINTS if sum(h == hint for h, _ in pairs) < 2]

    def score(pairs):
        return sum(min(2,sum(h == hint for h, _ in pairs)) for hint in NARROW_HINTS)

    chosen, covered = [], set()
    while uncovered(covered):
        remaining = [ip for ip in coverage if ip not in chosen]
        if not remaining:
            return {"selected": [], "uncovered": uncovered(covered), "complete": False}
        best = min(remaining, key=lambda ip: (-score(covered | coverage[ip]), int(ipaddress.ip_address(ip))))
        if score(covered | coverage[best]) <= score(covered):
            return {"selected": [], "uncovered": uncovered(covered), "complete": False}
        chosen.append(best)
        covered |= coverage[best]
    # Remove only demonstrably redundant addresses, not a fixed numeric cap.
    for ip in chosen[:]:
        without = set().union(*(coverage[x] for x in chosen if x != ip))
        if not uncovered(without):
            chosen.remove(ip)
    return {"selected": sorted(chosen), "uncovered": [], "complete": True}
