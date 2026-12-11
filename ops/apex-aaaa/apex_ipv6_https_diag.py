"""No credentials or DNS writes: exact-IP HTTPS samples from prior read-only run."""
from concurrent.futures import ThreadPoolExecutor
import json
import time
import bunny_watch
import candidate_https as c
import chat_notify as chat

# Public apex answers observed in run 48881886716; diagnostic samples,
# not a claim of current DNS membership or authorization to publish.
SAMPLES = ("2606:4700:3034::6815:4157", "2606:4700:3035::ac43:bdb3",
           "2400:52e0:1500::1095:1")


def check(ip):
    started = time.monotonic()
    evidence = []
    def measure(http, kind, target, options, regions):
        results = bunny_watch.measure(http, kind, target, options, regions)
        for item in results:
            tls = item.get("tls") or {}
            evidence.append({"resolved_address": item.get("resolvedAddress"),
                             "status": item.get("status"),
                             "http": item.get("statusCode"),
                             "tls_authorized": tls.get("authorized"),
                             "tls_protocol": tls.get("protocol"),
                             "strict_result": c.remote_result(item, ip)})
        return results
    status = c.remote_probe(chat.Http(timeout=5), ip, measure)
    return {"ip": ip, "result": status, "elapsed_seconds": round(time.monotonic() - started, 3),
            "observations": evidence}


if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(check, SAMPLES))
    print(json.dumps({"public_https_ipv6_diagnostic": results}), flush=True)
    if not all(item["result"] == "pass" for item in results):
        raise SystemExit("One or more readonly observations did not meet the exact acceptance gate")
