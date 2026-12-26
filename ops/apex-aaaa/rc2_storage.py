"""Private per-host RC2 state, independent of GitHub and the normal switch.

A trusted installer must supply an existing verified baseline. No runtime
bootstrap, implicit reset or network defaults. Use a separate database on each
host. SQLite exercises the same transactions in an isolated scratch directory.
"""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime
import json
import re
import sqlite3
from time import time

from cryptography.exceptions import InvalidSignature

import controller as dns
import ordinary_state
import rc2_history
from warm_admission import validated_vector
from warm_provider_adapters import digest, require

SCHEMA = """CREATE TABLE apex_host (
    actor TEXT PRIMARY KEY, generation BIGINT NOT NULL CHECK(generation > 0),
    payload TEXT NOT NULL)"""


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)


def raw_inventory(blob):
    # No legacy migration or normalization at the release boundary.
    require(type(blob) is bytes, "Missing raw recovery")
    value = ordinary_state.validate_state(json.loads(blob))
    require(not value["retired"] and ordinary_state.encode(value) == blob,
            "Noncanonical or unsettled recovery")
    return value


def release_check(release, references, active, protected, minimum):
    required = {"actions", "northflank", "vm", "cloud_run", "regional", "ownership"}
    require(type(release) is str and re.fullmatch("[0-9a-f]{40}", release)
            and release != "0"*40 and set(references) == required
            and all(v == release for v in references.values()), "Release source mismatch")
    require(dns.target_ttl(minimum) == 60 and active == protected, "Recovery mismatch")
    return raw_inventory(active)


def states(vector):
    require(set(vector) == {"4","25","32"}, "Incomplete local controls")
    result = {}
    for issue, item in vector.items():
        stop = item["mode"] == "STOP"
        result[int(issue)] = dns.MaintenanceState("closed" if stop else "open",
            updated_at=item["revision"], closed_at=item["revision"] if stop else None)
    require(validated_vector(result) == vector, "Invalid local controls")
    return result


def seed(actor, release, vector, raw):
    """Return insert parameters only. Never create a missing row at startup."""
    states(vector)
    recovery = raw_inventory(raw)
    require(actor in ("actions","northflank") and re.fullmatch("[0-9a-f]{40}",release)
            and release != "0"*40 and
            (vector["32"]["mode"] == "START") == (recovery["phase"] == "active"),
            "Invalid seed")
    return (actor, 1, canonical(dict(actor=actor, release=release, controls=vector,
        recovery=recovery, recovery_generation=1, pending=None, incident=None,
        latest={}, last=None)))


def command_bytes(body):
    return b"sam-apex-rc2-control-v1\n" + canonical(body).encode()


class Local:
    def __init__(self, connect, actor, release):
        self.connect, self.actor, self.release = connect, actor, release

    @contextmanager
    def transaction(self):
        db = self.connect()
        try:
            with db:
                sqlite = isinstance(db, sqlite3.Connection)
                if sqlite:
                    db.execute("BEGIN IMMEDIATE")
                else:
                    require(db.autocommit is False, "Transactional storage required")
                    db.execute("SET LOCAL lock_timeout = '1s'")
                    db.execute("SET LOCAL statement_timeout = '2s'")
                    db.execute("SET LOCAL synchronous_commit = on")
                def execute(sql, args):
                    return db.execute(sql if sqlite else sql.replace("?", "%s"), args)
                row = execute("SELECT generation,payload FROM apex_host WHERE actor=?" +
                              ("" if sqlite else " FOR UPDATE"), (self.actor,)).fetchone()
                require(row is not None, "Missing host baseline")
                version, raw = row
                data = json.loads(raw)
                require(data["actor"] == self.actor and data["release"] == self.release
                        and self.actor in ("actions","northflank") and version > 0,
                        "Unreviewed host or release")
                states(data["controls"])
                ordinary_state.validate_state(data["recovery"])
                yield data
                value = canonical(data)
                if value != raw:
                    count = execute("UPDATE apex_host SET generation=generation+1,payload=? "
                                    "WHERE actor=? AND generation=?",
                                    (value,self.actor,version)).rowcount
                    require(count == 1, "Concurrent host update")
        finally:
            db.close()

    def snapshot(self):
        with self.transaction() as data:
            return deepcopy(data)

    def read_states(self):
        return states(self.snapshot()["controls"])

    def accept(self, body, signature, *, key, clock=time):
        """Only the locally pinned control key can change intent. No authority grant."""
        body = deepcopy(body)
        try:
            key.verify(signature, command_bytes(body))
        except InvalidSignature:
            raise dns.ControllerError("Control signature rejected") from None
        with self.transaction() as data:
            require(data["incident"] is None and set(body) == {"actor","release","issue","mode","revision","previous","issued"}
                    and body["actor"] == self.actor and body["release"] == self.release
                    and type(body["issued"]) is int and 0 <= clock()-body["issued"] <= 30
                    and body["previous"] == digest(data["controls"]), "Stale local command")
            group = body["issue"]
            require(group in data["controls"] and body["revision"] > data["controls"][group]["revision"],
                    "Control revision did not advance")
            data["controls"][group] = dict(mode=body["mode"], revision=body["revision"])
            states(data["controls"])
            require(datetime.fromisoformat(body["revision"].replace("Z","+00:00")).timestamp()
                    <= body["issued"], "Future control revision")

    def read(self):
        data = self.snapshot()
        return data["recovery"], data["recovery_generation"]

    def save(self, value, revision):
        # The existing direct provider adapter calls this only in a reserved stage.
        normalized = ordinary_state.validate_state(value)
        with self.transaction() as data:
            require(data["incident"] is None and data["pending"] is not None
                    and type(revision) is int and data["recovery_generation"] == revision
                    and data["pending"]["targets"].get("recovery") == digest(normalized),
                    "Unreserved or superseded recovery")
            data.update(recovery=normalized, recovery_generation=revision+1)
        require(self.read() == (normalized,revision+1), "Recovery readback mismatch")

    def publish(self, body, signature, *, key, grant, full, direct, rows, clock, wall=time):
        """Cache only authenticated publication history. Reverify on every use."""
        body = deepcopy(body)
        rc2_history.Published(read=lambda _: (body,signature), key=key,clock=clock,
                              wall=wall).verified(grant, full, direct, rows)
        issue = str(grant.issue)
        with self.transaction() as data:
            previous = data["latest"].get(issue)
            require(grant.owner == self.actor and data["controls"][issue] ==
                    {"mode":"START","revision":grant.revision} and data["incident"] is None and
                    (previous is None or body["at"] > previous["body"]["at"]), "Stale history")
            data["latest"][issue] = dict(body=body, signature=signature.hex())

    def history(self, issue):
        entry = self.snapshot()["latest"][str(issue)]
        return entry["body"], bytes.fromhex(entry["signature"])


HOT_ROLES = frozenset(("actions", "northflank", "vm", "cloud_run", "regional", "ownership"))


def readiness_bytes(report):
    return b"sam-apex-rc2-readiness-v1\n" + canonical(report).encode()


def review_standby(release, active, protected, minimum, *, epoch, controls, pins,
                   before, current, requested_at, now):
    """Read-only review of independently signed observations. Never grant ownership.

    Pinned observers must report the actual running instance, its ready-since
    time, verified host recovery and current capacity. Collect before a switch
    and again at decision time. No provisioning, DNS polling or key discovery.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    require(type(epoch) is int and epoch >= 0 and type(now) is int and
            type(requested_at) is int and 0 <= now-requested_at <= 15,
            "Invalid review interval")
    states(controls)
    require(set(pins) == HOT_ROLES == set(before) == set(current) and
            all(type(k) is bytes and len(k) == 32 for k in pins.values()) and
            len(set(pins.values())) == len(pins), "Missing or shared observer")
    refs = {}
    for role in sorted(HOT_ROLES):
        key = Ed25519PublicKey.from_public_bytes(pins[role])
        previous = None
        for batch in (before, current):
            row, signature = deepcopy(batch[role])
            try:
                key.verify(signature, readiness_bytes(row))
            except InvalidSignature as exc:
                raise dns.ControllerError("Invalid readiness evidence") from exc
            at, since, process = row["at"], row["since"], row["process"]
            require(type(at) is int and type(since) is int and
                    0 < since <= at and type(process) is str and bool(process.strip())
                    and row["role"] == role and row["release"] == release and
                    type(row["epoch"]) is int and row["epoch"] == epoch and
                    row["ready"] is True and row["resident"] is True and
                    row["capacity"] is True and row["pending"] is False,
                    "Unavailable or stale participant")
            if role in ("actions", "northflank"):
                require(row["controls"] == digest(controls) and
                        row["recovery"] == ordinary_state.blob_sha(active) and
                        row["independent"] is True, "Stale host state")
            if role == "vm":
                require(row["www_clear"] is True, "WWW has priority")
            if previous is None:
                require(0 < requested_at-at <= 15, "Missing pre-switch observation")
                previous = (process, since)
            else:
                require(requested_at <= at <= now and previous == (process, since),
                        "Late launch or replacement")
            refs[role] = row["release"]
    return release_check(release, refs, active, protected, minimum)
