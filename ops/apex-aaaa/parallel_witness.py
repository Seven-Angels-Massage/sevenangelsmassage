"""SAM Apex Control Map RC2. Read-only, no listener, keys, DNS writer or default grant.

Only trusted composition supplies current ownership, the shared free-capacity
reservation and authenticated remote readers. A Receipt is their *verified*
output, never a deserialization API. No route is enabled by an environment flag.
"""
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
from contextlib import contextmanager
import errno
import socket
from dataclasses import dataclass
from copy import deepcopy
from ipaddress import ip_address
from secrets import token_hex
from threading import Event, Lock
from time import monotonic

import apex_switch
import bunny_ecs_shadow as ecs
import bunny_edge_shadow as edge
import candidate_https
import controller as dns
import dual_controller as cf


def require(ok):
    if not ok:
        raise dns.ControllerError("RC2 managed evidence held")


@dataclass(frozen=True)
class Grant:
    owner: str
    epoch: int
    revision: str
    issue: int
    grant_id: str
    emergency: bool = False


@dataclass(frozen=True)
class Batch:
    grant: Grant
    request: str
    route: str
    family: str
    addresses: tuple[str, ...]


@dataclass(frozen=True)
class Receipt:
    batch: Batch
    # Canonical IP / outcome pairs. "absent" requires positive pre-connect
    # routing evidence. A timeout, failed curl or missing receipt is never absent.
    results: tuple[tuple[str, str], ...]


def normalize(pair):
    require(type(pair) is dict and set(pair) == {"A", "AAAA"})
    clean = {}
    for family, validator in apex_switch.VALIDATE.items():
        values = pair[family]
        require(type(values) in (list, tuple) and values)
        clean[family] = tuple(validator(values))
        require(set(values) == set(clean[family]) and len(values) == len(clean[family]))
        require(all(ip_address(ip).is_global for ip in values))
    return clean


def cloudflare_pair():
    """Four trusted rounds at Hazel and Nick. Endpoint checks run separately."""
    endpoints, trusted = dns.discover({}, include_desec=False)
    require(trusted and all(endpoints.get(ns) for ns in dns.CF_NS))

    def family(kind):
        def sample(_=None):
            return cf.sample(endpoints, rrtype=kind)
        rounds = cf.confirmation_rounds(sample(), sample, interval_for=cf.healthy_start_interval)
        action, addresses, _ = cf.decide(rounds, True)
        require(action == "sync")
        return addresses

    with ThreadPoolExecutor(max_workers=2) as pool:
        return dict(zip(("A", "AAAA"), pool.map(family, ("A", "AAAA"))))


def bunny_pair():
    """No Globalping. Only the existing narrow survey may obtain a replacement NS."""
    data = ecs.survey({}, profile="narrow")
    pair = {}
    for family in ecs.FAMILIES:
        ips = set()
        require(set(data[family]) == set(ecs.NARROW_HINTS))
        for hint in ecs.NARROW_HINTS:
            rows = data[family][hint]["observations"]
            missing = [ns for ns in ecs.PRIMARY if rows[ns]["reply"] is None]
            if missing:
                require(len(missing) == 1 and not rows[missing[0]].get("negative")
                        and rows[ecs.BACKUP]["fallback_for"] == missing[0])
            for ns in ecs.PRIMARY:
                reply = rows[ecs.BACKUP if ns in missing else ns]["reply"]
                require(reply and reply["records"])
                ips.update(reply["records"])
        pair[family] = tuple(sorted(ips))
    return pair


def no_route(ip):
    """Kernel route lookup only. Never infer a missing route from a failed HEAD."""
    address = ip_address(ip)
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect((ip, 443))
    except OSError as exc:
        if exc.errno in {errno.ENETUNREACH, errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.ENODEV}:
            return True
        raise
    return False


def native(batch, guard, deadline, *, missing=no_route, probe=candidate_https.https_ok):
    """For the local IPv4, private VM and private Cloud Run workers.

    Sequential IPs per family bound VM load. HTTP/HTTPS run together for one
    IP. The VM host must also enforce a single Apex batch and WWW headroom.
    """
    require((batch.route, batch.family) in {("local4", "A"), ("vm4", "A"), ("vm6", "AAAA"), ("cloud-run6", "AAAA")})
    require(batch.addresses and tuple(apex_switch.VALIDATE[batch.family](batch.addresses)) == batch.addresses)
    rows = []
    for ip in batch.addresses:
        guard()
        absent = missing(ip)
        require(type(absent) is bool)
        result = "absent" if absent else "pass" if probe(ip) is True else "fail"
        rows.append((ip, result))
    guard()
    return Receipt(batch, tuple(rows))


class Capacity:
    """One in-process slot for a paired VM batch. No queue or speculative retry.

    Inject a trusted nonblocking WWW headroom check and an atomic shared
    budget reservation, including any PH work. Neither defaults to approval.
    The VM service must enforce the same constraint across callers.
    """
    def __init__(self, www_ready, reserve_free):
        self.slot = Lock()
        self.www_ready, self.reserve_free = www_ready, reserve_free

    @contextmanager
    def __call__(self, grant, nonce, v4, v6, deadline):
        require(self.slot.acquire(blocking=False))
        try:
            require(self.www_ready() is True)
            yield self.reserve_free(grant, nonce, v4, v6, deadline) is True
        finally:
            self.slot.release()


class ParallelWitness:
    """One controller-owned dispatch. Never race to accept the fastest reply.

    current(issue) returns a verified live Grant or None. The exclusive
    reservation is a context manager shared with the WWW resource budget.
    All readers enforce the supplied deadline and guard at their own boundary.
    """
    def __init__(self, *, actor, current, reserve, source_ready, local4, vm4, vm6,
                 cloud_run6, philippines, clock=monotonic, timeout=10):
        require(actor in ("actions", "northflank") and 0 < timeout <= 30)
        self.actor, self.current, self.reserve = actor, current, reserve
        self.source_ready, self.philippines = source_ready, philippines
        self.readers = {"local4": local4, "vm4": vm4, "vm6": vm6, "cloud-run6": cloud_run6}
        self.clock, self.timeout = clock, timeout
        self.lock = Lock()

    def check(self, grant):
        require(type(grant) is Grant and grant.owner == self.actor and
                type(grant.issue) is int and grant.issue in (4, 25) and
                type(grant.epoch) is int and grant.epoch > 0 and
                all(type(v) is str and v for v in (grant.grant_id, grant.revision)) and
                type(grant.emergency) is bool and (not grant.emergency or self.actor == "northflank")
                and self.current(grant.issue) == grant)

    def qualify(self, grant, *, expected=None, retained=(), followup=None):
        require(self.lock.acquire(blocking=False))
        try:
            self.check(grant)
            started = self.clock()
            deadline = started + self.timeout
            cancelled = Event()

            def guard():
                self.check(grant)
                require(not cancelled.is_set() and started <= self.clock() < deadline)

            if followup is not None:
                require(grant.issue==25 and not grant.emergency and expected is not None)
            if grant.issue == 4:
                require(self.source_ready() is True)
                guard()
                pair = normalize(cloudflare_pair())
            else:
                pair = normalize(bunny_pair())
                guard()
                if followup is not None:
                    combined=normalize(followup)
                    # The original ECS set must already be live, and must
                    # still match. A new ECS result supersedes background work.
                    for k,ips in pair.items():
                        require(set(ips)==set(combined[k]).intersection(retained))
                    pair=combined
                edge.require_membership(pair)
            if expected is not None:
                final = normalize(expected)
                for family in pair:
                    # Preserve previously published overlap while a new set
                    # settles. No unobserved addition or premature retirement.
                    found, wanted = set(pair[family]), set(final[family])
                    require(found <= wanted and wanted - found <= set(retained))
            guard()
            nonce = token_hex(24)
            jobs = [Batch(grant, nonce, route, family, pair[family])
                    for family, routes in (("A", ("local4", "vm4")), ("AAAA", ("vm6", "cloud-run6")))
                    for route in routes]

            def run(batch):
                guard()
                reply = self.readers[batch.route](batch, guard, deadline)
                guard()
                require(type(reply) is Receipt and reply.batch == batch and
                        type(reply.results) is tuple and len(reply.results) == len(batch.addresses))
                for ip, row in zip(batch.addresses, reply.results):
                    require(type(row) is tuple and len(row) == 2 and row[0] == ip
                            and row[1] in ("pass", "absent"))
                return dict(reply.results)

            def regional():
                guard()
                # This separate capability must verify fresh PH evidence bound
                # to both exact sets. Neither US egress nor ECS alone suffices.
                require(self.philippines(grant, nonce, pair["A"], pair["AAAA"], deadline) is True)
                guard()

            # One reservation before any endpoint work. No speculative retry
            # or quota refund. Drain running work before releasing this slot.
            with self.reserve(grant, nonce, len(pair["A"]), len(pair["AAAA"]), deadline) as admitted:
                require(admitted is True)
                guard()
                with ThreadPoolExecutor(max_workers=5) as pool:
                    tasks = [pool.submit(run, job) for job in jobs]
                    if grant.issue == 25:
                        tasks.append(pool.submit(regional))
                    try:
                        pending = set(tasks)
                        while pending:
                            guard()
                            done, pending = wait(pending, timeout=min(.1, max(0, deadline-self.clock())),
                                                 return_when=FIRST_EXCEPTION)
                            for future in done:
                                future.result()
                        for offset, family in ((0, "A"), (2, "AAAA")):
                            left, right = (f.result() for f in tasks[offset:offset+2])
                            require(all("pass" in (left[ip], right[ip]) for ip in pair[family]))
                    finally:
                        cancelled.set()
                        for task in tasks:
                            task.cancel()
            if grant.issue == 4:
                require(self.source_ready() is True)
            self.check(grant)
            require(started <= self.clock() < deadline)
            return pair
        except Exception:
            raise dns.ControllerError("RC2 managed evidence held") from None
        finally:
            self.lock.release()


class Automatic:
    """Additional host-side guard for already planned routine changes only.

    The installed planner retains responsibility for overlap, quarantine,
    durable checkpoints and publication. A restart loses progress safely.
    """
    def __init__(self, clock=monotonic):
        self.clock = clock
        self.reset()

    def reset(self):
        self.progress = {}

    def ready(self, issue, identity):
        now = self.clock()
        old = self.progress.get(issue)
        if not old or old[0] != identity or not 0 <= now - old[2] <= 95:
            self.progress[issue] = (deepcopy(identity), now, now, 1)
            return False
        _, first, last, count = old
        if now - last < 40:
            return False
        self.progress[issue] = (identity, first, now, count + 1)
        return count + 1 >= 6 and now - first >= 300


def changes(proposal):
    """Include deSEC-only repairs. Never infer retirement from a missing family."""
    plan = proposal.plan
    prior = {ip: row for ip, (_, row) in proposal.before.items()}
    target = plan.cloudflare_target
    delta = set(prior) ^ set(target)
    for family, final in plan.desec_targets.items():
        old = proposal.initial[family]
        delta.update(set(old.records if old else ()) ^ set(final))
    groups = set()
    for ip in delta:
        row = target[ip] if ip in target else prior[ip]
        match = [n for n, labels in apex_switch.MANAGED.items()
                 if labels[row["type"]] == row.get("comment")]
        require(len(match) == 1)
        groups.add(match[0])
    require(groups)
    for issue in sorted(groups):
        labels = apex_switch.MANAGED[issue]
        pair = {kind: tuple(sorted(ip for ip, row in target.items()
                                   if row["type"] == kind and row.get("comment") == labels[kind]))
                for kind in ("A", "AAAA")}
        yield issue, normalize(pair)
