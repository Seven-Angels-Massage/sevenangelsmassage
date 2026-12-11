"""Pinned, certificate-validated HTTPS compatibility for either public family."""
import ipaddress
import re
import subprocess

import controller as dns


def https_ok(value):
    try:
        ip = ipaddress.ip_address(value)
        if (not isinstance(value, str) or not ip.is_global or ip.is_multicast or
                getattr(ip, "ipv4_mapped", None) is not None or getattr(ip, "scope_id", None) is not None):
            return False
        target = f"[{ip.compressed}]" if ip.version == 6 else str(ip)
        response = subprocess.run(
            ["curl", "--disable", "--noproxy", "*", "--proto", "=https", "--tlsv1.2",
             "--silent", "--show-error", "--head", "--max-time", "5", "--connect-timeout", "3",
             "--resolve", f"{dns.DOMAIN}:443:{target}", "--dump-header", "-", "--output", "/dev/null",
             f"https://{dns.DOMAIN}/"], capture_output=True, text=True, timeout=6)
        if response.returncode:
            return False
        # A single final header block, with no duplicate security or redirect fields.
        blocks = [block.splitlines() for block in re.split(r"\r?\n\r?\n", response.stdout.strip()) if block]
        if len(blocks) != 1 or not re.fullmatch(r"HTTP/\S+\s+301(?:\s.*)?", blocks[0][0]):
            return False
        fields = {}
        for line in blocks[0][1:]:
            if ":" not in line or line[0].isspace():
                return False
            key, data = line.split(":", 1)
            fields.setdefault(key.lower(), []).append(data.strip())
        if fields.get("location") != [f"https://www.{dns.DOMAIN}/"]:
            return False
        sts = fields.get("strict-transport-security", [])
        if len(sts) != 1:
            return False
        directives = [part.strip().lower() for part in sts[0].split(";")]
        ages = [m[1] for part in directives if (m := re.fullmatch(r"max-age\s*=\s*(\d{1,12})", part))]
        return (len(ages) == 1 and sum(part.startswith("max-age") for part in directives) == 1
                and int(ages[0]) >= 31536000 and {"includesubdomains", "preload"} <= set(directives))
    except (OSError, subprocess.SubprocessError, TypeError, ValueError):
        return False
