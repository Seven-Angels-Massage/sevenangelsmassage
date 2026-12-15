"""Draft writer-only authenticated coordinator client and immutable issue reader.

No deployment, operator privilege, provider credentials, retry or takeover.
The endpoint and scoped HMAC key must be enrolled separately before use.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import secrets
from threading import local
from time import time
from urllib.parse import urlsplit

import requests
import apex_priority
import controller as dns

PATH = "/v1/apex-writer"
MAX_BODY = 64 * 1024
MAX_RESPONSE = 160 * 1024


def read_states(token, *, read_issue=dns.read_maintenance_state):
    """Three independently authenticated pinned issue GETs; never webhook values."""
    if not isinstance(token, str) or not token or any(c in token for c in "\r\n"):
        raise dns.ControllerError("Dedicated issue read identity required")
    with ThreadPoolExecutor(max_workers=3) as pool:
        values = list(pool.map(lambda n: read_issue(token, issue_number=n,
                         issue_id=apex_priority.ISSUES[n]), apex_priority.ISSUES))
    states = dict(zip(apex_priority.ISSUES, values))
    validated_vector(states)
    return states


def validated_vector(states):
    if type(states) is not dict or set(states) != set(apex_priority.ISSUES):
        raise dns.ControllerError("Incomplete immutable issue vector")
    result = {}
    for number in apex_priority.ISSUES:
        value = states[number]
        if not isinstance(value, dns.MaintenanceState) or value.state not in ("open", "closed"):
            raise dns.ControllerError("Incomplete immutable issue vector")
        revision = value.updated_at
        def valid(stamp):
            try:
                return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", stamp)) and datetime.fromisoformat(stamp.replace("Z", "+00:00")).tzinfo == timezone.utc
            except (ValueError, TypeError):
                return False
        if not valid(revision) or (value.state == "closed" and
                (not valid(value.closed_at) or value.closed_at > revision)) or (
                value.state == "open" and value.closed_at is not None):
            raise dns.ControllerError("Invalid immutable issue revision")
        result[str(number)] = {"mode": "STOP" if value.state == "closed" else "START", "revision": revision}
    return result


def control_vector(token, *, read_issue=dns.read_maintenance_state):
    return validated_vector(read_states(token, read_issue=read_issue))


class WriterRPC:
    path = PATH

    def __init__(self, origin, *, actor, key, session_factory=requests.Session,
                 clock=time, nonce=lambda:secrets.token_hex(16)):
        # Exact HTTPS origin supplied by deployment enrollment, not a response,
        # webhook or command. Never send a signature to a redirected origin.
        url = urlsplit(origin)
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.password is not None or url.port not in (None,443)
                or url.path not in ("", "/") or url.query or url.fragment
                or actor not in ("actions", "northflank")
                or not isinstance(key,str) or not re.fullmatch(r"[a-f0-9]{64}",key)):
            raise dns.ControllerError("Invalid private writer enrollment")
        self._url = origin.rstrip("/") + self.path
        self._actor, self._key = actor, bytes.fromhex(key)
        self._clock, self._nonce = clock, nonce
        self._session_factory, self._sessions = session_factory, local()

    def __call__(self, command):
        # Thread-local HTTPS sessions allow independent parallel normal sinks
        # without sharing a requests.Session. No mutation retry of any kind.
        body = json.dumps(command, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()
        if len(body)>MAX_BODY:
            raise dns.ControllerError("Writer command exceeds bound")
        stamp, nonce = str(int(self._clock()*1000)), self._nonce()
        if not re.fullmatch(r"\d{13}",stamp) or not re.fullmatch(r"[a-f0-9]{32}",nonce):
            raise dns.ControllerError("Invalid writer request freshness")
        digest=hashlib.sha256(body).hexdigest()
        signed=f"sam-apex-writer-v1\nPOST\n{self.path}\n{self._actor}\n{stamp}\n{nonce}\n{digest}".encode()
        signature=hmac.new(self._key,signed,hashlib.sha256).hexdigest()
        headers={"Content-Type":"application/json","Accept":"application/json","Cache-Control":"no-store",
                 "X-SAM-Actor":self._actor,"X-SAM-Stamp":stamp,"X-SAM-Nonce":nonce,"X-SAM-Signature":signature}
        if not hasattr(self._sessions,"session"):
            self._sessions.session=self._session_factory()
            self._sessions.session.trust_env=False
        try:
            with self._sessions.session.post(self._url,data=body,headers=headers,allow_redirects=False,
                                             verify=True,timeout=(3,5),stream=True) as reply:
                if reply.status_code!=200 or reply.headers.get("content-type","").split(";",1)[0]!="application/json":
                    raise dns.ControllerError("Private coordinator request rejected")
                raw=bytearray()
                for chunk in reply.iter_content(8192):
                    raw.extend(chunk)
                    if len(raw)>MAX_RESPONSE: raise dns.ControllerError("Coordinator response exceeds bound")
                data=json.loads(raw)
                if type(data) is not dict or data.get("accepted") is not True or type(data.get("result")) is not dict:
                    raise dns.ControllerError("Private coordinator response unconfirmed")
                return data["result"]
        except (requests.RequestException, ValueError, TypeError):
            raise dns.ControllerError("Private coordinator response unconfirmed") from None


class PrivateBrokerRPC(WriterRPC):
    """Distinct signed audience. No fallback to shadow or direct writer."""
    path = "/v1/apex-private-broker"
