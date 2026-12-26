"""Optional in-process #4 verification for an already authenticated VM pair.

Independent cross-check, never an authority for new addresses. DNSSEC signature
metadata is checked here. This is not a validating recursive resolver.
"""
from ipaddress import IPv4Address
from time import monotonic, sleep, time

import dns.flags
import dns.message
import dns.query
import dns.rdatatype as rr

import controller as policy
import dual_controller as cf
from parallel_witness import require


def lookup(ip, kind, guard, deadline):
    owner = policy.OWNER if kind == rr.SOA else cf.SOURCE_OWNER
    query = dns.message.make_query(owner, kind, want_dnssec=True)
    query.flags &= ~dns.flags.RD
    guard()
    remaining = deadline - monotonic()
    require(remaining > 0)
    answer = dns.query.tcp(query, ip, timeout=min(1.65, remaining))
    guard()
    policy.checked_response(query, answer)
    require(not answer.flags & dns.flags.TC and len(answer.answer) == 2)
    data = [s for s in answer.answer if s.name == owner and s.rdtype == kind]
    signatures = [s for s in answer.answer if s.name == owner and s.rdtype == rr.RRSIG]
    require(len(data) == len(signatures) == 1 and data[0] and signatures[0])
    now = time()
    require(all(r.type_covered == kind and r.signer == policy.OWNER
                and r.inception <= now < r.expiration and r.signature
                for r in signatures[0]))
    if kind == rr.SOA:
        require(len(data[0]) == 1 and
                str(data[0][0].mname).lower().endswith('.ns.cloudflare.com.'))
        return
    validate = cf.cf_ipv4_records if kind == rr.A else policy.ipv6_records
    return tuple(validate([r.address for r in data[0]]))


def confirm(v4, v6, guard, deadline, endpoints):
    """Trusted local endpoint snapshot only. Never take NS IPs from a challenge."""
    require(v4.grant.issue == 4 and v4.grant == v6.grant and v4.request == v6.request)
    guard()
    hosts, trusted = endpoints()
    require(trusted is True)
    ips = tuple(str(IPv4Address(hosts[name][0])) for name in policy.CF_NS)
    require(len(set(ips)) == 2 and all(any(IPv4Address(ip) in n for n in policy.CF_V4)
                                       for ip in ips))
    for index in range(policy.ROUNDS):
        if index:
            until = monotonic() + cf.HEALTHY_START_INTERVAL
            require(until < deadline)
            while True:
                guard()
                left = until - monotonic()
                if left <= 0:
                    break
                sleep(min(.1, left))
        for ip in ips:
            require(lookup(ip, rr.A, guard, deadline) == v4.addresses)
            require(lookup(ip, rr.AAAA, guard, deadline) == v6.addresses)
            lookup(ip, rr.SOA, guard, deadline)
    guard()
    require(monotonic() < deadline)


class Headroom:
    """Local-only gate for one worker. Never substitute PSI for WWW readiness.

    Poll during preflight. Four consecutive quiet seconds precede admission.
    After admission a hard limit, request for WWW priority or missing signal
    cancels the worker. A held worker cannot resume an interrupted operation.
    """
    def __init__(self, priority_clear, sample, *, clock=monotonic):
        self.priority_clear, self.sample, self.clock = priority_clear, sample, clock
        self.admitted = self.cancelled = False
        self.previous = self.start = None

    def __call__(self):
        return self._observe(admit=True)

    def standby(self):
        """Feed local signals without claiming a batch or spending a probe.

        A parked worker must remain quiet until dispatch. A stale observation
        cannot satisfy admission. Never recycle an admitted or cancelled gate.
        """
        if self.admitted or self.cancelled:
            return False
        return self._observe(admit=False)

    def _observe(self, *, admit):
        if self.cancelled:
            return False
        try:
            from math import isfinite
            now = self.clock()
            cpu, mem, io, available = self.sample()
            require(self.priority_clear() is True and isfinite(now)
                    and (self.previous is None or now >= self.previous)
                    and all(type(x) in (float,int) and 0 <= x <= 100 for x in (cpu,mem,io))
                    and type(available) is int and available > 0)
            if self.admitted:
                require(now-self.previous <= 2.5 and cpu < 45 and mem < 15
                        and io < 35 and available >= 190000)
                self.previous = now
                return True
            quiet = cpu < 25 and mem < 6 and io < 14 and available >= 220000
            if not quiet:
                self.start = None
            elif self.start is None or now-self.previous > 2.5:
                self.start = now
            self.previous = now
            ready = self.start is not None and now-self.start >= 4
            self.admitted = admit and ready
            return ready
        except Exception:
            self.cancelled = True
            return False


def local_pressure():
    from pathlib import Path
    def psi(name):
        fields = Path("/proc/pressure",name).read_text().splitlines()[0].split()
        require(fields[0] == "some" and fields[1].startswith("avg10="))
        return float(fields[1][6:])
    row, = [line for line in Path("/proc/meminfo").read_text().splitlines()
            if line.startswith("MemAvailable:")]
    require(row.split()[2] == "kB")
    return psi("cpu"), psi("memory"), psi("io"), int(row.split()[1])
