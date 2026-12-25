"""One bounded Philippine coverage diagnostic, outside all approval paths.

No Manila or global rerun. Never splice these results into earlier evidence.
130 prior reservations + 88 maximum here + 32 protected = 250.
"""
import json
from concurrent.futures import ThreadPoolExecutor
from time import monotonic

import bunny_ecs_gate as gate
from bunny_regional_shadow import qualified_asns


def exact(ip, network, deadline):
    rows = []
    for proto in ("HTTP", "HTTPS"):
        reply = gate.measure(ip,proto,network,deadline)
        if not isinstance(reply,list) or len(reply) != 1:
            return "unavailable"
        rows.append(dict(protocol=proto,row=reply[0]))
    return "pass" if qualified_asns(ip,rows) == {network} else "incomplete"


def diagnose():
    end = monotonic()+gate.MAX_AGE
    report = {"admission":False,"writes":0,"reserved":0,"coverage":"held"}
    matrix,feeds,asns,left = gate.collect()
    pool = gate.country_pool(matrix,feeds)
    # Use only authoritative feed members. Do not pick an easier subset.
    if len(asns)<2 or min(map(len,pool.values()))<2:
        return report
    total = 2*sum(map(len,pool.values())) + 4*len(asns)
    if total>88 or total+gate.RESERVE>min(left,gate.limits()) or monotonic()>=end:
        report["reason"]="budget-or-expiry"
        return report
    report.update(reserved=total,networks=len(asns))
    with ThreadPoolExecutor(max_workers=gate.WORKERS) as executor:
        # Ask each network to check the same representative in each family.
        # Missing support is a coverage gap, never a failed candidate or a vote.
        tasks = {(k,n):executor.submit(exact,ips[0],n,end)
                 for k,ips in pool.items() for n in sorted(asns)}
        checks = {ip:executor.submit(gate.country_pair,ip,end)
                  for ips in pool.values() for ip in ips}
    complete = True
    for k,ips in pool.items():
        by_asn = {n:tasks[k,n].result() for n in asns}
        passing = {n for n,v in by_asn.items() if v=="pass"}
        actual = [checks[ip].result() for ip in ips]
        passed = sum(n in asns for n in actual)
        networks = len(passing | (set(actual) & asns))
        incomplete = list(by_asn.values()).count("incomplete")
        report[k] = dict(checked=len(ips),passed=passed,paired_networks=networks,
                         targeted_passes=len(passing),incomplete=incomplete,
                         unavailable=list(by_asn.values()).count("unavailable"))
        complete &= networks>=2 and passed==len(ips) and not incomplete
    report["expired"] = monotonic()>=end
    if complete and not report["expired"]:
        report["coverage"] = "diagnostic-only"
    return report


if __name__ == "__main__":
    print("PH_NETWORK_CHECK",json.dumps(diagnose(),sort_keys=True))
