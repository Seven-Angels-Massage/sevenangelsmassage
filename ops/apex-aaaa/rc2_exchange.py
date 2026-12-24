"""Opt-in private RC2 transport. No production endpoints, secrets or auto-enrollment.

Each round creates new binding objects. The authenticated carrier and durable
host admission are mandatory external dependencies. A valid caller signature
alone never permits a probe. An HTTP 200 does not qualify any endpoint.
"""
from dataclasses import asdict, dataclass
import json
from math import isfinite
import re
from threading import Condition
from time import monotonic, time_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from parallel_witness import Batch, Grant, normalize, require
from rc2_readers import Binding, message, validate

PREFIX = b"sam-apex-rc2-request-v1\n"


def millis():
    return time_ns() // 1_000_000


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def layout(batches):
    require(type(batches) is tuple and len(batches) in (1, 2)
            and all(type(b) is Batch and type(b.grant) is Grant for b in batches))
    first = batches[0]
    g = first.grant
    require(g.owner in ("actions", "northflank") and g.emergency is False
            and type(g.issue) is int and g.issue in (4, 25)
            and type(g.epoch) is int and 0 < g.epoch < 2**53
            and all(type(s) is str and re.fullmatch(r"[!-~]{1,160}", s)
                    for s in (g.grant_id, g.revision))
            and re.fullmatch(r"[0-9a-f]{48}", first.request))
    expected = (("vm4", "A"), ("vm6", "AAAA")) if len(batches)==2 else (("cloud-run6", "AAAA"),)
    require(tuple((b.route,b.family) for b in batches)==expected)
    for b in batches:
        require(canonical(asdict(b.grant)) == canonical(asdict(g)) and b.request==first.request
                and type(b.addresses) is tuple and b.addresses)
    if len(batches)==2:
        pair = normalize({"A":first.addresses, "AAAA":batches[1].addresses})
        require(all(pair[b.family] == b.addresses for b in batches))


def payload(batches, deployment, issued, expires):
    layout(batches)
    require(type(deployment) is str and re.fullmatch(r"[a-zA-Z0-9._-]{1,160}",deployment)
            and type(issued) is type(expires) is int and 0 < expires-issued <= 30000)
    raw = canonical(dict(batches=[asdict(b) for b in batches], deployment=deployment,
                         issued=issued, expires=expires))
    require(len(raw)<=8192)
    return PREFIX + raw


@dataclass(frozen=True)
class Challenge:
    issued: int
    expires: int
    signature: bytes

    def verify(self, batches, deployment, caller, *, now=millis):
        """Reconstruct from independently accepted local jobs. Never trust echoed targets."""
        require(self.issued <= now() < self.expires and type(self.signature) is bytes)
        Ed25519PublicKey.from_public_bytes(caller).verify(
            self.signature, payload(batches, deployment, self.issued, self.expires))
        require(self.issued <= now() < self.expires)


def signed_exchange(batches, deployment, key, sign, send, end):
    issued = millis()
    expires = issued + int((end-monotonic())*1000)
    signature = sign(payload(batches,deployment,issued,expires))
    require(type(signature) is bytes and len(signature)==64 and monotonic()<end)
    job = Challenge(issued,expires,signature)
    result = send(batches, job, end-monotonic())
    require(type(result) is dict and result.keys()=={b.route for b in batches})
    verified = {}
    peer = Ed25519PublicKey.from_public_bytes(key)
    for b in batches:
        rows, sig = result[b.route]
        validate(b, rows)
        require(type(sig) is bytes and len(sig)==64)
        peer.verify(sig, message(b,deployment,rows))
        verified[b.route] = rows, sig
    require(monotonic()<end and issued<=millis()<expires)
    return verified


class PairedVM:
    """Join the two parallel reader calls for one request. No fallback or retries."""
    def __init__(self, deployment, key, sign, send):
        self.binding = Binding(deployment, key, self.exchange)
        self.sign, self.send = sign, send
        self.cv = Condition()
        self.pending = {}
        self.finished = False
        self.result = None

    def exchange(self, batch, seconds):
        require(type(seconds) in (int,float) and isfinite(seconds) and 0 < seconds <= 30)
        end = monotonic()+seconds
        with self.cv:
            require(not self.finished and batch.route in ("vm4","vm6")
                    and batch.route not in self.pending)
            self.pending[batch.route] = (batch,end)
            if len(self.pending)==1:
                if not self.cv.wait_for(lambda:self.finished, max(0,end-monotonic())):
                    self.finished = True
                require(self.result is not None and monotonic()<end)
                return self.result[batch.route]
            batches = tuple(self.pending[k][0] for k in ("vm4","vm6"))
            end = min(t for _,t in self.pending.values())
        try:
            result = signed_exchange(batches,self.binding.deployment,self.binding.public_key,
                                     self.sign,self.send,end)
            with self.cv:
                require(not self.finished and monotonic()<end)
                self.result = result
                return result[batch.route]
        finally:
            with self.cv:
                self.finished = True
                self.cv.notify_all()


def private_run(deployment, key, sign, send):
    def invoke(batch, seconds):
        require(type(seconds) in (int,float) and isfinite(seconds) and 0<seconds<=30)
        return signed_exchange((batch,),deployment,key,sign,send,monotonic()+seconds)["cloud-run6"]
    return Binding(deployment,key,invoke)


def accept_vm(prepared, batches, job, *, caller, deployment, authorize, reserve, www_ready, sign):
    """Only after transport auth. reserve atomically spends both routes once."""
    require(len(batches)==2 and type(job) is Challenge)
    job.verify(batches,deployment,caller)
    def allowed(a,b):
        return job.issued<=millis()<job.expires and authorize(a,b) is True
    return prepared.measure(*batches,(job.expires-millis())/1000, deployment=deployment,
                            authorize=allowed,www_ready=www_ready,reserve=reserve,sign=sign)


def run_wire(post):
    """post is bound to one IAM audience and one private revision, no redirects.
    The caller sets neither an endpoint nor a token. Fail closed on legacy replies.
    """
    def send(batches, job, seconds):
        require(len(batches)==1 and seconds>0)
        body = canonical(dict(batches=[asdict(batches[0])], deployment=post.deployment,
                              issued=job.issued,expires=job.expires))
        raw = b'{"body":'+body+b',"signature":"'+job.signature.hex().encode()+b'"}'
        response = post(raw, seconds)
        require(type(response) is bytes and len(response)<=16384)
        reply = json.loads(response)
        require(type(reply) is dict and reply.keys()=={"results","signature"} and
                canonical(reply)==response and re.fullmatch("[0-9a-f]{128}",reply["signature"]))
        rows = reply["results"]
        require(type(rows) is list and all(type(row) is list for row in rows))
        return {"cloud-run6":(tuple(map(tuple,rows)),bytes.fromhex(reply["signature"]))}
    return send


class TaggedRun:
    """Opt-in IAM client for the isolated tag. No fallback to production.

    The platform credential provider must issue only short-lived ID tokens for
    this service. No credentials or response bodies in exceptions.
    """
    audience = "https://sam-apex-ipv6-witness-796339105798.us-central1.run.app"
    url = "https://rc2check---sam-apex-ipv6-witness-796339105798.us-central1.run.app/v1/rc2"

    def __init__(self, deployment, issue_token):
        require(re.fullmatch(r"sam-apex-ipv6-witness-rc2check-[a-z0-9]{1,16}",deployment)
                and callable(issue_token))
        self.deployment = deployment
        self._issue = issue_token

    def __call__(self, raw, seconds):
        import httpx
        require(type(raw) is bytes and 0<len(raw)<=9000 and 0<seconds<=30)
        end = monotonic()+seconds
        try:
            token = self._issue(TaggedRun.audience, seconds)
            require(type(token) is str and re.fullmatch(r"[A-Za-z0-9._-]{32,16384}",token))
            headers={"Content-Type":"application/json","Authorization":"Bearer "+token,
                     "Accept-Encoding":"identity"}
            require(monotonic()<end)
            with httpx.stream("POST",TaggedRun.url,headers=headers,content=raw,trust_env=False,
                              follow_redirects=False,timeout=end-monotonic()) as reply:
                require(reply.status_code==200 and reply.headers.get("content-type")=="application/json"
                        and "content-encoding" not in reply.headers)
                buf = bytearray()
                for chunk in reply.iter_raw():
                    require(monotonic()<end and len(buf)+len(chunk)<=16384)
                    buf.extend(chunk)
                return bytes(buf)
        except Exception:
            pass
        raise RuntimeError("Private Cloud Run evidence held")
