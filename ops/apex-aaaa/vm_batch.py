"""One-shot RC2 VM witness candidate. No listener, scheduler, credentials or writer.

Call only inside an isolated, unprivileged worker. All admission callbacks are
trusted local operations. The caller must authenticate both challenges, check
their exact sets independently and supply a single shared one-use reservation.
"""
import asyncio
from ipaddress import ip_address
import math
import os
from pathlib import Path
import re
import socket
import ssl
from threading import Lock
from time import monotonic

import candidate_https as policy
import parallel_witness as w
from parallel_witness import require
from rc2_readers import message

TRUST = Path("/etc/ssl/certs/ca-certificates.crt")
HOST = policy.dns.DOMAIN
HEAD = f"HEAD / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode("ascii")


def _headers(raw, secure):
    lines = raw.decode("iso-8859-1").split("\r\n")
    require(lines[-2:] == ["", ""] and
            re.fullmatch(r"HTTP/1\.[01] 301(?: [^\r\n]*)?", lines[0]))
    fields = {}
    for line in lines[1:-2]:
        name, sep, value = line.partition(":")
        require(sep and re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                and not re.search(r"[\x00-\x08\x0a-\x1f\x7f]", value))
        fields.setdefault(name.lower(), []).append(value.strip(" \t"))
    expected = policy.DESTINATION if secure else policy.HTTPS_APEX
    require(fields.get("location") == [expected])
    if secure:
        hsts = fields.get("strict-transport-security", [])
        require(len(hsts) == 1 and policy.hsts_ok(hsts[0]))


async def _head(ip, tls, guard):
    secure = tls is not None
    port = 443 if secure else 80
    options = dict(ssl=tls, server_hostname=HOST) if secure else {}
    guard()
    async with asyncio.timeout(5):
        async with asyncio.timeout(3):
            reader, writer = await asyncio.open_connection(
                str(ip), port, family=socket.AF_INET6 if ip.version == 6 else socket.AF_INET,
                flags=socket.AI_NUMERICHOST, limit=16384, **options)
        try:
            peer = writer.get_extra_info("peername")
            require(peer and ip_address(peer[0]) == ip and peer[1] == port)
            if secure:
                require(writer.get_extra_info("ssl_object").version() in ("TLSv1.2", "TLSv1.3"))
            guard()
            writer.write(HEAD)
            await writer.drain()
            _headers(await reader.readuntil(b"\r\n\r\n"), secure)
        finally:
            writer.close()
    guard()


async def _family(batch, tls, guard):
    rows = []
    for value in batch.addresses:
        guard()
        ip = ip_address(value)
        if w.no_route(value):
            rows.append((value, "absent"))
            continue
        async with asyncio.TaskGroup() as group:
            group.create_task(_head(ip, None, guard))
            group.create_task(_head(ip, tls, guard))
        rows.append((value, "pass"))
    guard()
    return tuple(rows)


async def _paired(batches, tls, guard, deadline):
    async with asyncio.timeout(deadline - monotonic()):
        async with asyncio.TaskGroup() as group:
            tasks = [group.create_task(_family(b, tls, guard)) for b in batches]
            # A local readiness signal only. Never poll a provider or the WWW controller.
            while any(not t.done() for t in tasks):
                guard()
                await asyncio.wait(tasks, timeout=0.1, return_when=asyncio.FIRST_EXCEPTION)
    return [t.result() for t in tasks]


class PreparedVM:
    """Prepare TLS once without network traffic. Discard after one attempt, even a hold."""

    def __init__(self, *, cloudflare_endpoints=None):
        self._endpoints = cloudflare_endpoints
        require(os.geteuid() != 0)
        self._spent = Lock()
        self._trust = TRUST.stat()
        self._tls = ssl.create_default_context(cafile=str(TRUST))
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self._tls.hostname_checks_common_name = False
        require(TRUST.stat() == self._trust)

    def measure(self, v4, v6, seconds, *, deployment, authorize, www_ready, reserve, sign):
        """reserve(v4,v6,deadline) atomically claims both routes under the
        existing free allocation and exclusive VM slot. No double charging.
        authorize checks ownership, freshness, candidate origin and revocation.
        Neither callback has a permissive default. Any exception means hold.
        """
        require(self._spent.acquire(blocking=False))
        require(os.geteuid() != 0)
        require(type(seconds) in (float, int) and math.isfinite(seconds) and 0 < seconds <= 30)
        deadline = monotonic() + seconds
        require(type(deployment) is str and deployment and type(v4) is type(v6) is w.Batch)
        g = v4.grant
        require(type(g) is w.Grant and g == v6.grant and g.owner in ("actions", "northflank")
                and type(g.epoch) is int and g.epoch > 0 and type(g.issue) is int and g.issue in (4, 25)
                and g.emergency is False and all(type(x) is str and x for x in (g.grant_id, g.revision))
                and v4.request == v6.request and re.fullmatch("[a-f0-9]{48}", v4.request)
                and (v4.route, v4.family, v6.route, v6.family) == ("vm4", "A", "vm6", "AAAA"))
        pair = w.normalize({"A": v4.addresses, "AAAA": v6.addresses})
        for b in (v4, v6):
            require(b.addresses == pair[b.family])
            for value in b.addresses:
                ip = ip_address(value)
                require(not ip.is_multicast and not getattr(ip, "ipv4_mapped", None)
                        and getattr(ip, "scope_id", None) is None)

        def guard():
            require(monotonic() < deadline and www_ready() is True and
                    authorize(v4, v6) is True and monotonic() < deadline)

        guard()
        completed = None
        with reserve(v4, v6, deadline) as granted:
            require(granted is True and TRUST.stat() == self._trust)
            guard()
            # Claim before network I/O. Recheck the local WWW and authorization
            # signals throughout discovery and before starting either family.
            if g.issue == 4 and self._endpoints is not None:
                from vm_discovery import confirm
                confirm(v4, v6, guard, deadline, self._endpoints)
                guard()
            results = asyncio.run(_paired((v4, v6), self._tls, guard, deadline))
            require(TRUST.stat() == self._trust)
            signed = {}
            for batch, values in zip((v4, v6), results, strict=True):
                guard()
                signature = sign(message(batch, deployment, values))
                require(type(signature) is bytes and len(signature) == 64)
                signed[batch.route] = values, signature
            guard()
            completed = signed
        require(completed is not None)
        guard()
        return completed
