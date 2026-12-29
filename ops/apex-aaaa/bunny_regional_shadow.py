"""Draft only: country+ASN pinned HTTP(S) qualification and coverage.

Inputs must be from one fresh, authenticated HTTPS observation batch. This
does not schedule Globalping, bind a controller or approve any DNS mutation.
A valid direct ECS hint is not proof of actual regional connectivity.
"""
import ipaddress

from bunny_ecs_shadow import AUTHORITIES, BACKUP, NARROW_HINTS, FAMILIES
from bunny_edge_shadow import pinned_result, literal

# Keep both Converge IPv6 hints; Globe has distinct broadband/mobile ASNs.
NETWORKS = (frozenset({9299}), frozenset({4775,132199}), frozenset({17639}),
            frozenset({139831}), frozenset({9299}), frozenset({4775,132199}),
            frozenset({17639}), frozenset({17639}), frozenset({139831}))
HINT_ASNS = dict(zip(NARROW_HINTS, NETWORKS))


def validate_sources(replies):
    if set(replies) == set(AUTHORITIES):
        return
    if set(replies) != {*AUTHORITIES,BACKUP}:
        raise ValueError("unexpected authority set")
    missing = [ns for ns in AUTHORITIES if replies[ns]["reply"] is None]
    if (len(missing)!=1 or replies[missing[0]].get("negative")
            or replies[BACKUP].get("fallback_for")!=missing[0]):
        raise ValueError("unexpected fallback")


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



def plan_measurements(rrtype, observations, edge_feed, available_asns, *,
                      remaining_tests, reserve_tests=32, verified_asns=None,
                      attempted=()):
    """Read-only planning, not qualification and never a publication decision.

    A pair (edge, Philippine ASN) costs two measurements: HTTP and HTTPS.
    Plan across *all* nine ECS hints for either record family, in order of
    marginal two-authority coverage; no fixed candidate count per ISP.
    Only the caller's freshly verified provider quota may set the budget.
    Probe inventory is merely availability, not proof of IPv6 capability.
    The caller must charge before dispatch, keep failed/unknown attempts
    charged, and recompute from actual same-ASN proof before publication.
    """
    if (type(remaining_tests) is not int or not 0 <= remaining_tests <= 250
            or type(reserve_tests) is not int or not 0 <= reserve_tests <= 250):
        raise ValueError("invalid measurement budget")
    available_asns = frozenset(available_asns)
    if any(type(asn) is not int or asn <= 0 for asn in available_asns):
        raise ValueError("invalid ASN inventory")
    family = FAMILIES[rrtype]
    if edge_feed is None or set(observations) != set(NARROW_HINTS):
        return {"pairs": [], "planned_tests": 0, "uncovered": list(NARROW_HINTS),
                "no_probe": [], "possible": False, "complete_plan": False}
    verified_asns = verified_asns or {}
    attempted = set(attempted)
    offered, covered = {}, set()
    for hint in NARROW_HINTS:
        replies = observations[hint]["observations"]
        validate_sources(replies)
        for ns, row in replies.items():
            reply = row["reply"]
            if reply is None:
                continue
            for address in reply["records"]:
                ip = literal(address, family)
                if ip not in edge_feed:
                    continue
                if set(verified_asns.get(ip, ())) & HINT_ASNS[hint]:
                    covered.add((hint,ns))
                for asn in available_asns & HINT_ASNS[hint]:
                    pair = (ip,asn)
                    if pair not in attempted and asn not in verified_asns.get(ip, ()):
                        offered.setdefault(pair,set()).add((hint,ns))

    def uncovered(pairs):
        return [h for h in NARROW_HINTS if sum(a == h for a,_ in pairs) < 2]
    def score(pairs):
        return sum(min(2,sum(a == h for a,_ in pairs)) for h in NARROW_HINTS)

    # Determine whether current inventory can even theoretically cover all
    # hints independently of the measurement budget. Never infer success.
    possible = not uncovered(covered | set().union(*offered.values()))
    no_probe = [h for h in uncovered(covered) if not HINT_ASNS[h] & available_asns]
    chosen = []
    initial = covered.copy()
    capacity = max(0, remaining_tests-reserve_tests)//2
    while uncovered(covered) and len(chosen) < capacity:
        remaining = [p for p in offered if p not in chosen]
        if not remaining:
            break
        best = min(remaining,key=lambda p:(-score(covered | offered[p]), int(ipaddress.ip_address(p[0])), p[1]))
        if score(covered | offered[best]) == score(covered):
            break
        chosen.append(best)
        covered |= offered[best]
    # Remove a redundant planned pair only if the already achievable
    # capped coverage score is preserved. Never remove recorded proof.
    target = score(covered)
    for pair in chosen[:]:
        without = initial | set().union(*(offered[x] for x in chosen if x != pair))
        if score(without) == target:
            chosen.remove(pair)
            covered = without
    return {"pairs": chosen, "planned_tests": 2*len(chosen),
            "uncovered": uncovered(covered), "no_probe": no_probe,
            "possible": possible, "complete_plan": not uncovered(covered)}


def shortlist(rrtype, observations, edge_feed, regional_asns):
    """Keep every qualified IP. Two distinct authorities per hint are required.
    Different passing IPs may cover rotating replies. Never emit a partial plan.
    """
    family = FAMILIES[rrtype]
    if edge_feed is None or set(observations) != set(NARROW_HINTS):
        return {"selected": [], "uncovered": list(NARROW_HINTS), "complete": False}
    coverage = {}
    for hint in NARROW_HINTS:
        replies = observations[hint]["observations"]
        validate_sources(replies)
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

    missing = uncovered(set().union(*coverage.values()))
    return {"selected": [] if missing else sorted(coverage),
            "uncovered": missing, "complete": not missing}
