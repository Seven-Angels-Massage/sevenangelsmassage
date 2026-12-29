"""Authenticated RC2 reader boundary. No listener, credential lookup or DNS writer.

A preconfigured private transport per service receives typed challenges, never
caller-supplied endpoints. A remote service independently authorizes each job
and its addresses before probing. Clock limits passed as durations are local
to a single machine. Monotonic timestamps never cross a machine boundary.
"""
from dataclasses import asdict, dataclass
import json
import math
from time import monotonic

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from parallel_witness import Batch, ParallelWitness, Receipt, native, require


@dataclass(frozen=True)
class Binding:
    deployment: str
    public_key: bytes
    exchange: object


def message(batch, deployment, rows):
    return b"sam-apex-rc2-witness-v1\n" + json.dumps(
        {"batch":asdict(batch), "deployment":deployment, "results":rows},
        sort_keys=True, separators=(",",":"), allow_nan=False).encode()


def validate(batch, rows):
    require(type(rows) is tuple and len(rows)==len(batch.addresses))
    for ip, row in zip(batch.addresses, rows):
        require(type(row) is tuple and len(row)==2 and row[0]==ip and
                row[1] in (("ph-pass",) if batch.route=="ph" else ("pass","fail","absent")))


def remote(binding, route, clock):
    """Verify exact response under a role-pinned key. Never trust an echoed job."""
    key = Ed25519PublicKey.from_public_bytes(binding.public_key)
    def read(batch, guard, deadline):
        guard()
        remaining = deadline - clock()
        require(0 < remaining <= 30 and batch.route==route)
        rows, signature = binding.exchange(batch, remaining)
        guard()
        require(clock() < deadline and type(signature) is bytes and len(signature)==64)
        validate(batch, rows)
        key.verify(signature, message(batch, binding.deployment, rows))
        return Receipt(batch, rows)
    return read


def compose(*, actor, current, reserve, source_ready, vm, cloud_run, regional,
            local=native, clock=monotonic, timeout=10):
    roles = (vm, cloud_run, regional)
    require(all(type(r) is Binding and type(r.deployment) is str and r.deployment and
                type(r.public_key) is bytes and callable(r.exchange) for r in roles))
    require(len({r.public_key for r in roles})==3 and len({r.deployment for r in roles})==3)
    ph = remote(regional, "ph", clock)
    def philippines(grant, nonce, a, aaaa, deadline):
        require(grant.issue==25)
        def guard():
            require(current(25)==grant and clock()<deadline)
        batch = Batch(grant, nonce, "ph", "A+AAAA", a+aaaa)
        ph(batch, guard, deadline)
        return True
    return ParallelWitness(actor=actor, current=current, reserve=reserve, source_ready=source_ready,
        local4=local, vm4=remote(vm,"vm4",clock), vm6=remote(vm,"vm6",clock),
        cloud_run6=remote(cloud_run,"cloud-run6",clock), philippines=philippines,
        clock=clock, timeout=timeout)


def serve(batch, seconds, *, role, deployment, authorize, claim, sign, check_ph=None,
          check_native=native, clock=monotonic):
    """Private adapter after caller authentication. No raw public request parser.

    authorize must recheck owner, exact independently approved candidate set,
    host capacity and live grant. claim must consume a single per-route slot
    under the shared budget reservation, across processes and restarts.
    """
    routes={"vm":{"vm4":"A","vm6":"AAAA"}, "run":{"cloud-run6":"AAAA"}, "regional":{"ph":"A+AAAA"}}
    require(type(batch) is Batch and role in routes and batch.route in routes[role]
            and routes[role][batch.route]==batch.family and batch.grant.issue in (4,25)
            and (role!="regional" or batch.grant.issue==25) and batch.addresses
            and type(seconds) in (int,float) and math.isfinite(seconds) and 0<seconds<=30)
    expires=clock()+seconds
    def guard():
        require(clock()<expires and authorize(batch) is True and clock()<expires)
    guard()
    require(claim(batch) is True)
    guard()
    if role=="regional":
        rows=check_ph(batch,guard,expires)
    else:
        receipt=check_native(batch,guard,expires)
        require(type(receipt) is Receipt and receipt.batch==batch)
        rows=receipt.results
    validate(batch,rows)
    guard()
    return rows, sign(message(batch,deployment,rows))


class PrivateRound:
    """One private admission proof. Never accept this object from a writer RPC.

    Open at budget reservation with the authenticated owner, the single-use
    challenge and the independently verified source snapshot. For Bunny this
    includes ECS and edge membership. The trusted caller supplies the signed
    remote responses and the local IPv4 result from the authenticated owner.
    No second network measurement or transfer of signing keys to the broker.
    """
    def __init__(self, *, grant, request, control, pair, vm, cloud_run, regional,
                 current, consume, clock=monotonic, timeout=10):
        from copy import deepcopy
        from threading import Lock
        from parallel_witness import Grant, normalize
        import re
        require(type(grant) is Grant and grant.owner in ("actions", "northflank") and
                grant.issue in (4,25) and type(grant.epoch) is int and grant.epoch > 0 and
                grant.emergency is False and type(grant.grant_id) is str and grant.grant_id and
                control[str(grant.issue)] == {"mode":"START", "revision":grant.revision} and
                current(grant.issue) == grant and type(request) is str and
                re.fullmatch("[a-f0-9]{48}", request) and callable(consume) and 0 < timeout <= 30)
        self._grant, self._control, self._pair = grant, deepcopy(control), normalize(pair)
        self._request, self._current, self._consume = request, current, consume
        self._clock, self._start, self._timeout = clock, clock(), timeout
        self._lock, self._spent = Lock(), False
        bindings = (vm, cloud_run, regional)
        require(all(type(b) is Binding and type(b.public_key) is bytes and
                    type(b.deployment) is str and b.deployment for b in bindings))
        require(len({b.public_key for b in bindings}) == len({b.deployment for b in bindings}) == 3)
        self._pins = {name:(b.deployment, Ed25519PublicKey.from_public_bytes(b.public_key))
                      for name,b in (("vm4",vm), ("vm6",vm), ("cloud-run6",cloud_run), ("ph",regional))}

    def verify(self, state, issue, *, local, authenticated_actor, signed):
        """Rebuild signed messages from the broker's challenge and candidate pair.

        consume(grant, request) must atomically spend the private ticket across
        processes. The local lock alone cannot provide durable replay protection.
        """
        from parallel_witness import normalize
        with self._lock:
            require(not self._spent)
            self._spent = True
        g = self._grant
        def fresh():
            require(self._current(g.issue) == g and 0 <= self._clock() - self._start < self._timeout)
        fresh()
        require(issue == g.issue and authenticated_actor == state["owner"] == g.owner and
                state["active"] is None and state["epoch"] == g.epoch and state["observed"] == self._control)
        a, aaaa = self._pair["A"], self._pair["AAAA"]
        expected = {"vm4":("A", a), "vm6":("AAAA", aaaa), "cloud-run6":("AAAA", aaaa)}
        if issue == 25:
            expected["ph"] = ("A+AAAA", a+aaaa)
        require(type(signed) is dict and signed.keys() == expected.keys())
        local_batch = Batch(g, self._request, "local4", "A", a)
        require(type(local) is Receipt and local.batch == local_batch)
        validate(local_batch, local.results)
        results = {"local4":dict(local.results)}
        for route, (family, addresses) in expected.items():
            batch = Batch(g, self._request, route, family, addresses)
            rows, signature = signed[route]
            validate(batch, rows)
            require(type(signature) is bytes and len(signature)==64)
            deployment, key = self._pins[route]
            key.verify(signature, message(batch, deployment, rows))
            results[route] = dict(rows)
        for left, right, addresses in (("local4","vm4",a), ("vm6","cloud-run6",aaaa)):
            for ip in addresses:
                outcomes = results[left][ip], results[right][ip]
                require("pass" in outcomes and "fail" not in outcomes)
        fresh()
        require(self._consume(g, self._request) is True)
        fresh()
        return normalize(self._pair)


class BrokerTickets:
    """Private single-host SQLite adapter. Provision schema separately.

    Bind to a pre-existing local broker database, never per controller. Use
    one connection per call. Only the authenticated reservation owner issues
    tickets. An absent DB/schema cannot implicitly start a new history.
    """
    schema = """CREATE TABLE rc2_tickets (
        request TEXT PRIMARY KEY NOT NULL, reservation TEXT UNIQUE NOT NULL,
        authority TEXT NOT NULL,
        issued INTEGER NOT NULL, expires INTEGER NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending','spent','revoked'))
    )"""

    def __init__(self, path, *, now):
        self.uri = path.resolve(strict=True).as_uri() + "?mode=rw"
        self.now = now

    @staticmethod
    def authority(grant):
        from parallel_witness import Grant
        require(type(grant) is Grant and grant.owner in ("actions", "northflank")
                and grant.emergency is False and grant.issue in (4,25)
                and type(grant.epoch) is int and grant.epoch > 0
                and all(type(v) is str and v for v in (grant.revision,grant.grant_id)))
        return json.dumps(asdict(grant), sort_keys=True, allow_nan=False)

    def _transaction(self, grant, request, action, expires=None):
        from contextlib import closing
        import re
        import sqlite3
        require(type(request) is str and re.fullmatch("[a-f0-9]{48}",request))
        authority = self.authority(grant)
        with closing(sqlite3.connect(self.uri, uri=True, timeout=.25)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            now = self.now()
            require(type(now) is int and now > 0)
            if action == "issue":
                require(type(expires) is int and 0 < expires - now <= 30000)
                cursor = db.execute("INSERT INTO rc2_tickets VALUES(?,?,?,?,?,'pending') "
                                    "ON CONFLICT DO NOTHING",
                                    (request,grant.grant_id,authority,now,expires))
            else:
                require(action in ("revoked","spent"))
                cursor = db.execute("UPDATE rc2_tickets SET status=? "
                                    "WHERE request=? AND authority=? AND status='pending' "
                                    "AND issued<=? AND expires>?", (action,request,authority,now,now))
            return cursor.rowcount == 1

    def issue(self, grant, request, expires):
        return self._transaction(grant,request,"issue",expires)

    def revoke(self, grant, request):
        return self._transaction(grant,request,"revoked")

    def consume(self, grant, request):
        import sqlite3
        try:
            return self._transaction(grant,request,"spent")
        except (OSError, sqlite3.Error):
            return False
