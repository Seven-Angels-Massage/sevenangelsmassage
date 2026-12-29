"""One explicit credential-free comparison. No publisher or controller interface."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from time import monotonic
import json

import bunny_ecs_gate as gate
import bunny_watch as watch
from bunny_ecs_shadow import NARROW_HINTS, FAMILIES, BACKUP
from bunny_regional_shadow import HINT_ASNS
from bunny_edge_shadow import pinned_result

def compare(*, precharged=0):
    start = monotonic()
    report = {"result":"hold", "writes":0, "discovery":{}}
    lock = Lock()
    if type(precharged) is not int or not 0 <= precharged <= 32:
        raise ValueError("invalid preflight budget")
    charges = precharged
    def done(reason):
        report.update(reason=reason, reserved=charges, elapsed=round(monotonic()-start,3))
        return report
    try:
        matrix, feeds, asns, left = gate.collect(report["discovery"])
        report["free_before"] = left
        report["ph_networks"] = len(asns)
        report["unrepresented_hints"] = sum(not bool(HINT_ASNS[h] & asns) for h in NARROW_HINTS)
        report["ecs_fallback"] = sum(BACKUP in r["observations"] for rows in matrix.values() for r in rows.values())
        for k in FAMILIES:
            observations = [r for h in matrix[k].values() for r in h["observations"].values()]
            report["direct_"+k] = dict(usable=sum(bool(r["reply"]) for r in observations),
                negative=sum(bool(r.get("negative")) for r in observations),
                required=len(NARROW_HINTS)*2)
        pool = gate.country_pool(matrix,feeds)
        report["ecs_unique"] = {k:len(ips) for k,ips in pool.items()}
        if left - charges < gate.RESERVE + 6:
            return done("quota")
        def query(k,ns):
            nonlocal charges
            with lock:
                charges += 1
            try:
                return watch.discover(watch.chat.Http(timeout=8), k, ("Manila",), ns,
                    evidence=True, poll_interval=watch.START_POLL_SECONDS)
            except (OSError,ValueError,watch.chat.NotificationError):
                return None
        with ThreadPoolExecutor(max_workers=4) as worker:
            jobs = {k:[worker.submit(query,k,n) for n in watch.BUNNY_AUTHORITIES] for k in FAMILIES}
            manila = {}
            for k,pair in jobs.items():
                replies = [p.result() for p in pair]
                if replies.count(None)==1 and any(replies):
                    replies.append(query(k,watch.BUNNY_BACKUP))
                addresses,rotating,reason = watch.start_dns_candidates(replies)
                report["manila_"+k] = dict(answers=[len(r) if r is not None else None for r in replies],
                    candidates=len(addresses),rotating=rotating,overlap=len(set(addresses)&set(pool[k])))
                manila[k] = set(addresses) if not reason else set()
        if any(not m for m in manila.values()):
            return done("manila-quorum")
        if any(m-feeds[k] for k,m in manila.items()):
            return done("unlisted-manila")
        all_ips = {k:sorted(set(pool[k])|manila[k]) for k in FAMILIES}
        ips = [ip for group in all_ips.values() for ip in group]
        cost = len(ips)*6
        if cost+gate.RESERVE>min(left-charges,gate.limits()):
            return done("quota")
        if min(map(len,all_ips.values()))<2 or len(asns)<2:
            return done("diversity")
        charges += cost
        deadline = start + gate.MAX_AGE
        if monotonic()>=deadline:
            return done("expired")
        def remote(ip,proto):
            rows = gate.measure(ip,proto,None,deadline)
            if len(rows)!=2 or {r["probe"]["continent"] for r in rows}!={"EU","AS"}:
                return "missing"
            return "pass" if all(pinned_result(r["result"],ip,proto)=="pass" for r in rows) else "incomplete"
        with ThreadPoolExecutor(max_workers=gate.WORKERS) as worker:
            tests = {ip:(worker.submit(gate.country_pair,ip,deadline),
                        worker.submit(remote,ip,"HTTP"),worker.submit(remote,ip,"HTTPS")) for ip in ips}
        complete = True
        for k,group in all_ips.items():
            results = {ip:tuple(f.result() for f in tests[ip]) for ip in group}
            valid = {ip for ip,(asn,h,t) in results.items() if asn in asns and h==t=="pass"}
            networks = {results[ip][0] for ip in valid}
            report[k] = dict(tested=len(group), passed=len(valid), ph_pairs=sum(a in asns for a,_,_ in results.values()),
                http=dict(Counter(h for _,h,_ in results.values())),https=dict(Counter(t for _,_,t in results.values())),
                ph_networks=len(networks),manila_passed=len(valid&manila[k]))
            complete &= len(networks)>=2 and valid==set(group)
        if monotonic()>=deadline:
            return done("expired")
        if complete:
            report["result"]="comparison-only"
        return done("complete" if complete else "incomplete-evidence")
    except (OSError,ValueError,KeyError,TypeError,AttributeError,gate.dns.exception.DNSException) as e:
        return done("unavailable-"+type(e).__name__)


if __name__=="__main__":
    print("BUNNY_PH_COMPARISON",json.dumps(compare(),sort_keys=True))
