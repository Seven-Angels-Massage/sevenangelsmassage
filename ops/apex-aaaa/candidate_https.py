"""Pinned, certificate-validated HTTPS compatibility for either public family."""
from datetime import datetime, timezone
import errno
import ipaddress
import os
import re
import socket
import subprocess

import controller as dns


REMOTE_MODE = "APEX_IPV6_PROBE_MODE"
REGIONS = ("Asia", "Europe")


def public_address(value):
    try:
        ip = ipaddress.ip_address(value)
        if (isinstance(value, str) and ip.is_global and not ip.is_multicast
                and getattr(ip, "ipv4_mapped", None) is None
                and getattr(ip, "scope_id", None) is None):
            return ip
    except (ValueError, TypeError):
        pass
    return None


def headers_ok(lines):
    """Require exactly one redirect and one HSTS header, not a merged duplicate."""
    fields = {}
    for line in lines:
        if ":" not in line or line[0].isspace():
            return False
        key, value = line.split(":", 1)
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", key):
            return False
        fields.setdefault(key.lower(), []).append(value.strip())
    if fields.get("location") != [f"https://www.{dns.DOMAIN}/"]:
        return False
    sts = fields.get("strict-transport-security", [])
    if len(sts) != 1:
        return False
    directives = [part.strip().lower() for part in sts[0].split(";")]
    ages = [m[1] for part in directives if (m := re.fullmatch(r"max-age\s*=\s*(\d{1,12})", part))]
    return (len(ages) == 1 and sum(part.startswith("max-age") for part in directives) == 1
            and int(ages[0]) >= 31536000 and {"includesubdomains", "preload"} <= set(directives))


def remote_result(result, value, now=None):
    """Strict acceptance of a Globalping exact-IP HTTPS observation.

    The reviewed probe sets request.host as the TLS servername and returns
    socket.authorized, peer SAN, certificate dates, and unmerged raw headers.
    These are remote observations, not locally validated certificates.
    """
    ip = public_address(value)
    if (ip is None or not isinstance(result, dict) or
            public_address(result.get("resolvedAddress")) != ip):
        return "unknown"
    if result.get("status") == "failed":
        return "fail"
    if result.get("status") != "finished" or result.get("truncated") is not False:
        return "unknown"
    tls = result.get("tls")
    if not isinstance(tls, dict):
        return "unknown"
    if (tls.get("authorized") is not True or tls.get("error") or
            tls.get("protocol") not in {"TLSv1.2", "TLSv1.3"}):
        return "fail"
    subject = tls.get("subject")
    san = subject.get("alt") if isinstance(subject, dict) else None
    if not isinstance(san, str) or any(char in san for char in (chr(34), chr(92))):
        return "unknown"
    # A wildcard for *.sevenangelsmassage.com does not cover the apex.
    # Accept only the explicit DNS SAN; do not fall back to the common name.
    if "dns:" + dns.DOMAIN not in {part.strip().lower() for part in san.split(",")}:
        return "fail"
    try:
        created = datetime.fromisoformat(tls["createdAt"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(tls["expiresAt"].replace("Z", "+00:00"))
        if not created <= (now or datetime.now(timezone.utc)) < expires:
            return "fail"
    except (KeyError, ValueError, TypeError, AttributeError):
        return "unknown"
    raw = result.get("rawHeaders")
    if not isinstance(raw, str) or not raw.strip():
        return "unknown"
    if result.get("statusCode") != 301 or not headers_ok(raw.strip().splitlines()):
        return "fail"
    return "pass"


def remote_probe(http, value, measure):
    """Reuse Bunny's bounded measurement transport and require both observations."""
    ip = public_address(value)
    if ip is None:
        return "unknown"
    rows = measure(http, "http", str(ip), {"protocol": "HTTPS", "ipVersion": ip.version,
                   "request": {"host": dns.DOMAIN, "method": "HEAD", "path": "/"}}, REGIONS)
    if not isinstance(rows, list) or len(rows) != len(REGIONS):
        return "unknown"
    results = [remote_result(row, str(ip)) for row in rows]
    if "fail" in results:
        return "fail"
    return "pass" if all(status == "pass" for status in results) else "unknown"


def no_ipv6_route(ip):
    """Check local routing only; a UDP connect sends no traffic."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.connect((str(ip), 443, 0, 0))
    except OSError as exc:
        return exc.errno in (errno.ENETUNREACH, errno.EAFNOSUPPORT)
    return False


def https_ok(value):
    ip = public_address(value)
    if ip is None:
        return False
    try:
        target = f"[{ip.compressed}]" if ip.version == 6 else str(ip)
        response = subprocess.run(
            ["curl", "--disable", "--noproxy", "*", "--proto", "=https", "--tlsv1.2",
             "--silent", "--show-error", "--head", "--max-time", "5", "--connect-timeout", "3",
             "--resolve", f"{dns.DOMAIN}:443:{target}", "--dump-header", "-", "--output", "/dev/null",
             f"https://{dns.DOMAIN}/"], capture_output=True, text=True, timeout=6)
        if response.returncode:
            # Opt-in candidate only. Never substitute a remote pass for a
            # certificate/redirect failure or a reachable endpoint's failure.
            if (ip.version == 6 and response.returncode == 7 and
                    os.getenv(REMOTE_MODE) == "globalping" and no_ipv6_route(ip)):
                # Lazy import avoids the Bunny/dual-controller import cycle.
                # No credential is sent to the public measurement service.
                import bunny_watch
                import chat_notify as chat
                return remote_probe(chat.Http(timeout=5), str(ip), bunny_watch.measure) == "pass"
            return False
        blocks = [block.splitlines() for block in re.split(r"\r?\n\r?\n", response.stdout.strip()) if block]
        return (len(blocks) == 1 and
                re.fullmatch(r"HTTP/\S+\s+301(?:\s.*)?", blocks[0][0]) is not None
                and headers_ok(blocks[0][1:]))
    except (OSError, subprocess.SubprocessError, TypeError, ValueError):
        return False
