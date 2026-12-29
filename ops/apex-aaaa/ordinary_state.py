"""Non-expiring, keyless ordinary apex inventory on a dedicated state branch.

Cloudflare manual records are authoritative while START is active. While STOP
is active, absence is expected and must never erase the saved inventory.
"""
import base64
import binascii
import hashlib
from dataclasses import dataclass
import json
import os
import re
from time import monotonic

import requests

import chat_notify as chat
import ordinary_apex as ordinary
from controller import ControllerError

BRANCH = "dns/ordinary-apex-state"
PATH = "ordinary-apex-state.json"
URL = f"https://api.github.com/repos/{chat.REPOSITORY}/contents/{PATH}"
FLAG = "APEX_ORDINARY_DURABLE_STATE"


def enabled():
    return os.getenv(FLAG) == "true"


def validate(records):
    if not isinstance(records, list):
        raise ControllerError("Invalid durable ordinary inventory")
    # Reuse the existing ownership, address and metadata validation.
    ordinary.validate_journal({"phase": "paused", "closed_at": "2000-01-01T00:00:00Z",
                               "records": records})
    return sorted(records, key=lambda row: row["content"])


def validate_state(payload):
    if (not isinstance(payload, dict) or set(payload) !=
            {"version", "phase", "closed_at", "records", "retired"}
            or type(payload["version"]) is not int or payload["version"] != 3
            or payload["phase"] not in {"active", "paused"}):
        raise ControllerError("Invalid durable ordinary state; initialize version 3")
    if payload["phase"] == "active":
        if payload["closed_at"] is not None:
            raise ControllerError("Active ordinary state has a STOP timestamp")
    else:
        chat.parsed_time(payload["closed_at"])
    records = validate(payload["records"])
    retired = validate(payload["retired"])
    if {r["content"] for r in records} & {r["content"] for r in retired}:
        raise ControllerError("Ordinary inventory overlaps pending removals")
    return {**payload, "records": records, "retired": retired}


def initial(records):
    """Bootstrap only from the separately verified active Cloudflare inventory."""
    return validate_state({"version": 3, "phase": "active", "closed_at": None,
                           "records": records, "retired": []})


def encode(payload):
    """Only normalized ordinary DNS rows and phase metadata; no secrets."""
    return json.dumps(validate_state(payload), sort_keys=True, separators=(",", ":")).encode()


def decode(data):
    # An encrypted v2 envelope is intentionally not interpreted as v3.
    try:
        payload = json.loads(data)
        # One exact pre-policy active inventory. Never accept a protected row
        # in a different blob, a paused journal or a new recovery submission.
        if blob_sha(data) == "0e092df648d2fdec6c88e9e121b97f6aeefbcf6b":
            payload["records"].remove({"name": "sevenangelsmassage.com", "type": "A",
                "content": "99.83.231.61", "ttl": 900, "proxied": False,
                "comment": "IPv4 apex redirect via Netlify"})
        # Only the exact enrolled inventory from before the TTL migration
        # is eligible for conversion. No STOP, retired or modified snapshot.
        if blob_sha(data) == "77d4dc80e6a329c554249e1855e3530ba6fcd7bc":
            rows = payload["records"]
            if (payload["phase"] != "active" or payload["retired"] or len(rows) != 11
                    or any(row.get("ttl") != 900 for row in rows)):
                raise ControllerError("Invalid legacy TTL inventory")
            payload["records"] = [dict(row, ttl=ordinary.TTL) for row in rows]
        return validate_state(payload)
    except (ValueError, TypeError, KeyError, UnicodeError):
        raise ControllerError("Invalid durable ordinary inventory JSON") from None


def blob_sha(data):
    # Git object identity catches mismatched API bytes, not authorized edits.
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()


class Store:
    branch = BRANCH
    path = PATH
    message = "Update ordinary apex inventory"
    url = URL
    encode = staticmethod(encode)
    decode = staticmethod(decode)
    validate_payload = staticmethod(validate_state)

    def __init__(self, session, token):
        if not token or any(c.isspace() for c in token):
            raise ControllerError("GitHub state credentials unavailable")
        self.session = session
        self.timings_ms = []
        self.headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                        "Cache-Control": "no-cache"}

    def request(self, method, **kwargs):
        started = monotonic()
        try:
            return self.session.request(method, self.url, headers=self.headers, timeout=(3, 8),
                                        allow_redirects=False, verify=True, **kwargs)
        except requests.RequestException:
            raise ControllerError("Ordinary state transport unconfirmed") from None
        finally:
            self.timings_ms.append({"method": method, "elapsed_ms": round((monotonic() - started) * 1000, 3)})

    def read(self):
        response = self.request("GET", params={"ref": self.branch})
        if response.status_code != 200:
            raise ControllerError("Durable ordinary inventory unavailable; initialize and verify before activation")
        try:
            obj = response.json()
            sha = obj["sha"]
            if obj["type"] != "file" or obj["encoding"] != "base64" or not re.fullmatch(r"[a-f0-9]{40}", sha):
                raise ValueError()
            data = base64.b64decode("".join(obj["content"].splitlines()), validate=True)
            if blob_sha(data) != sha:
                raise ValueError()
        except (ValueError, TypeError, KeyError, binascii.Error):
            raise ControllerError("Invalid GitHub state response") from None
        return self.decode(data), sha

    def save(self, payload, revision):
        # Compare-and-swap. Never create a missing file, overwrite an unknown
        # version, or retry an ambiguous write on the DNS critical path.
        data = self.encode(payload)
        response = self.request("PUT", json={"message": self.message,
                                "branch": self.branch, "sha": revision,
                                "content": base64.b64encode(data).decode()})
        if response.status_code != 200:
            raise ControllerError("Durable ordinary inventory update unconfirmed")
        after, new_revision = self.read()
        if after != self.validate_payload(payload) or new_revision != blob_sha(data):
            raise ControllerError("Durable ordinary inventory readback differs")
        return new_revision


def store(session):
    return Store(session, os.environ["GITHUB_TOKEN"])


def learn(saved, rows, *, exact=False):
    """Exact replacement while active; retain absence after a STOP fence.

    In paused state, incorporate new manual records and metadata while
    keeping the last intended inventory until verified START.
    """
    current = {ip: row for ip, (_, row) in ordinary.ordinary(rows).items()}
    candidate = {} if exact else {row["content"]: row for row in validate(saved)}
    candidate.update(current)
    if any(ip in rows and ip not in current for ip in candidate):
        raise ControllerError("Stored ordinary address now belongs to a protected/managed group")
    return validate(list(candidate.values()))


@dataclass(frozen=True)
class Prepared:
    payload: dict
    revision: str

    @property
    def retired(self):
        return {r["content"] for r in self.payload["retired"]}

    def journal(self, state):
        return {"phase": "paused", "closed_at": state.closed_at or "2000-01-01T00:00:00Z",
                "records": self.payload["records"]}


def check_control(state, read_control):
    current = read_control()
    if current != state or (state.state == "open" and current.updated_at != state.updated_at):
        raise ControllerError("Ordinary issue changed before saving manual input")


def persist(state_store, prepared, payload, state, read_control):
    payload = validate_state(payload)
    if payload == prepared.payload:
        return prepared
    check_control(state, read_control)
    return Prepared(payload, state_store.save(payload, prepared.revision))


def prepare(state_store, loaded, rows, state, read_control, *, explicit=False):
    """Persist source truth and a STOP fence before any provider withdrawal.

    Active means the prior START was verified at both APIs (or a verified
    bootstrap). Paused means withdrawal may have begun; missing records
    are no longer evidence of manual removal. Only a verified START can
    return the inventory to active.
    """
    payload, revision = loaded
    prior = Prepared(validate_state(payload), revision)
    if state.state not in {"open", "closed"} or (state.state == "closed" and not state.closed_at):
        raise ControllerError("Ordinary issue state not verified")
    active = prior.payload["phase"] == "active"
    if not explicit and ((state.state == "open") != active or
                         (not active and prior.payload["closed_at"] != state.closed_at)):
        raise ControllerError("Ordinary transition requires the explicit verified switch; routine held")
    records = learn(prior.payload["records"], rows, exact=active)
    live = {r["content"] for r in records}
    # Preserve evidence of removed ordinary addresses until deSEC confirms
    # absence. Never retain a tombstone for a currently live/protected address.
    retired = {r["content"]: r for r in prior.payload["retired"] + prior.payload["records"]
               if r["content"] not in live and r["content"] not in rows}
    next_payload = {**prior.payload, "records": records, "retired": list(retired.values())}
    if state.state == "closed":
        next_payload.update(phase="paused", closed_at=state.closed_at)
    return persist(state_store, prior, next_payload, state, read_control)


def finish_start(state_store, prepared, state, read_control):
    """Call only after both API targets have been verified."""
    if state.state != "open":
        raise ControllerError("Ordinary START completion requires an open issue")
    return persist(state_store, prepared, {**prepared.payload, "phase": "active",
                                           "closed_at": None, "retired": []},
                   state, read_control)


def prune_retired(state_store, prepared, desec_addresses, state, read_control):
    """Discard removal evidence only once a current verified read shows absence."""
    payload = {**prepared.payload, "retired": [r for r in prepared.payload["retired"]
                                                if r["content"] in desec_addresses]}
    return persist(state_store, prepared, payload, state, read_control)
