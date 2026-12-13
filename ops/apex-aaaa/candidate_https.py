"""Pinned forced HTTPS and TLS/HSTS compatibility for either public family."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import re
import subprocess

import controller as dns

DESTINATION = f"https://www.{dns.DOMAIN}/"
SECURE_LOCATIONS = (f"https://{dns.DOMAIN}/", DESTINATION)


def hsts_ok(value):
    if not isinstance(value, str):
        return False
    directives = [part.strip().lower() for part in value.split(";")]
    ages = [m[1] for part in directives if (m := re.fullmatch(r"max-age\s*=\s*(\d{1,12})", part))]
    return (len(ages) == 1 and sum(part.startswith("max-age") for part in directives) == 1
            and int(ages[0]) >= 31536000 and directives.count("includesubdomains") == 1
            and directives.count("preload") == 1)


def _probe(ip, secure):
    scheme, port = ("https", 443) if secure else ("http", 80)
    target = f"[{ip.compressed}]" if ip.version == 6 else str(ip)
    try:
        response = subprocess.run(
            ["curl", "--disable", "--noproxy", "*", "--proto", "=" + scheme,
             *(["--tlsv1.2"] if secure else []),
             "--silent", "--show-error", "--head", "--max-time", "5", "--connect-timeout", "3",
             "--resolve", f"{dns.DOMAIN}:{port}:{target}", "--dump-header", "-", "--output", "/dev/null",
             "--write-out", "\nSAM_METRICS:%{http_code}|%{ssl_verify_result}|%{remote_ip}\n",
             f"{scheme}://{dns.DOMAIN}/"], capture_output=True, text=True, timeout=6)
        if response.returncode:
            return False
        raw, metrics = response.stdout.split("\nSAM_METRICS:")
        code, tls, remote = metrics.strip().split("|")
        if ipaddress.ip_address(remote) != ip or (secure and tls != "0"):
            return False
        blocks = [block.splitlines() for block in re.split(r"\r?\n\r?\n", raw.strip()) if block]
        if len(blocks) != 1:
            return False
        status = re.fullmatch(r"HTTP/\S+\s+(\d{3})(?:\s.*)?", blocks[0][0])
        if not status or status[1] != code:
            return False
        fields = {}
        for line in blocks[0][1:]:
            if ":" not in line or line[0].isspace():
                return False
            key, data = line.split(":", 1)
            fields.setdefault(key.lower(), []).append(data.strip())
        location = fields.get("location", [])
        if not secure:
            return code in ("301", "308") and len(location) == 1 and location[0] in SECURE_LOCATIONS
        sts = fields.get("strict-transport-security", [])
        return code == "301" and location == [DESTINATION] and len(sts) == 1 and hsts_ok(sts[0])
    except (OSError, subprocess.SubprocessError, TypeError, ValueError, IndexError):
        return False


def https_ok(value):
    """A valid pinned HTTP permanent upgrade AND pinned HTTPS/TLS/HSTS.

    Parallel independent requests: no redirect following, no trust bypass,
    no reliance on the browser HSTS cache. Used only for managed eligibility.
    """
    try:
        ip = ipaddress.ip_address(value)
        if (not isinstance(value, str) or not ip.is_global or ip.is_multicast or
                getattr(ip, "ipv4_mapped", None) is not None or getattr(ip, "scope_id", None) is not None):
            return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            return all(list(pool.map(lambda secure: _probe(ip, secure), (False, True))))
    except (TypeError, ValueError):
        return False
