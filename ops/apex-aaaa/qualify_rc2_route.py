"""Read-only route diagnosis for the dedicated source. Cannot grant admission."""
from ipaddress import IPv6Address
import json

import candidate_https
import ipv6_witness
import parallel_witness as rc2


def diagnose():
    addresses = rc2.normalize(rc2.cloudflare_pair())["AAAA"]
    rc2.require(0 < len(addresses) <= 16)
    rows = []
    for value in addresses:
        if ipv6_witness.no_local_ipv6_route(value):
            rows.append("native-route-absent")
            continue
        ip = IPv6Address(value)
        http = candidate_https._probe(ip,False)
        https = candidate_https._probe(ip,True)
        rows.append("pass" if http and https else
                    "both-held" if not http and not https else
                    "http-held" if not http else "https-held")
    return {"native6":rows,"admission":False,"writes":0}


if __name__ == "__main__":
    print("RC2_NATIVE_ROUTE",json.dumps(diagnose(),sort_keys=True))
