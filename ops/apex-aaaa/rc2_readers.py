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
