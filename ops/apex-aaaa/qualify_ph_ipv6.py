"""Bounded, standalone preflight for the two-network PH comparison.

A probe without a matching family is unavailable. Do not interpret an empty
response as endpoint failure. Never merge probe results across windows.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from time import monotonic
import json
import bunny_ecs_gate as gate
from bunny_regional_shadow import qualified_asns
from qualify_bunny_country import compare

def pair(ip, asn, deadline):
    evidence = []
    for protocol in ('HTTP', 'HTTPS'):
        codes = []
        rows = gate.measure(ip, protocol, asn, deadline, diagnostic=codes.append)
        if not isinstance(rows, list) or len(rows) != 1:
            return codes[-1] if codes else 'missing'
        evidence.append(dict(protocol=protocol, row=rows[0]))
    return 'pass' if qualified_asns(ip,evidence) == {asn} else 'incomplete'

def check():
    deadline = monotonic() + gate.MAX_AGE
    report = dict(reserved=0, coverage='held', writes=0, admission=False)
    matrix, feeds, asns, left = gate.collect()
    ips = gate.country_pool(matrix, feeds)['AAAA']
    cost = 2 * len(asns)
    if (len(ips) < 2 or len(asns) < 2 or cost > 32 or
            cost + gate.RESERVE > min(left, gate.limits()) or monotonic() >= deadline):
        return report
    report.update(reserved=cost, networks=len(asns))
    with ThreadPoolExecutor(max_workers=gate.WORKERS) as pool:
        counts = Counter(pool.map(lambda n:pair(ips[0], n, deadline), sorted(asns)))
    report['targeted'] = dict(counts)
    if counts['pass'] >= 2 and monotonic() < deadline:
        # Start a wholly fresh comparison. Charge preflight against both limits.
        report['comparison'] = compare(precharged=cost)
        if report['comparison']['result'] == 'comparison-only':
            report['coverage'] = 'comparison-only'
    return report

if __name__ == '__main__':
    print('PH_V6_PREFLIGHT',json.dumps(check(),sort_keys=True))
