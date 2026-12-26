"""Private process only. No HTTP listener, implicit environment or grant bootstrap.

Use with PrivatePlanner after independent admission. The host supplies an
authenticated enrollment reader and durable acknowledgment recorder. Never
serialize this object or use a writer-supplied capability or callback.
"""
from copy import deepcopy
import re

import requests

import broker_scope_shadow as scope
import controller as dns
import dual_controller as cf
import ordinary_state as recovery
from desec_bulk_transport import BulkTransport
from warm_provider_adapters import digest, live_view, pair, pair_target, require


STAGES = ("cloudflare", "desec", "recovery")


class _Fixed:
    """Independent sessions. No ambient proxy, netrc, redirects or HTTP retries."""
    def __init__(self, session, url, method):
        self.session = session
        self.session.trust_env = False
        self.url, self.method = url, method

    def request(self, method, url, **options):
        require(options.get("allow_redirects") is False and options.get("verify") is True and
                ((method == "GET" and url == self.url) or
                 (method == self.method and url == self.url + ("/batch" if method == "POST" else ""))),
                "Unapproved broker transport")
        return self.session.request(method, url, **options)


def bind(credentials, *, attest, enrolled, acknowledge, session_factory=requests.Session):
    """attest verifies role, scope and credential identity outside the controller.
    enrolled returns the entire currently authorized grant map, or None on hold.
    acknowledge binds a terminal response to the current durable claim before GET.
    """
    require(isinstance(credentials, dict) and set(credentials) == set(STAGES) and
            all(isinstance(v,str) and v and not any(c.isspace() for c in v)
                for v in credentials.values()) and len(set(credentials.values())) == 3,
            "Three dedicated broker credentials required")
    credentials = dict(credentials)
    grants = {s:attest(s,credentials[s]) for s in STAGES}
    require(all(isinstance(v,str) and re.fullmatch("[0-9a-f]{64}",v) for v in grants.values())
            and len(set(grants.values())) == 3 and enrolled() == grants, "Unverified private custody")
    def session(url,method):
        return _Fixed(session_factory(),url,method)
    cloud = cf.Cloudflare(credentials["cloudflare"],session=session(cf.CF_URL,"POST"),read_attempts=1)
    bulk = BulkTransport(credentials["desec"],session(scope.BULK_URL,"PATCH"),requests.RequestException)
    store = scope.BrokerInventory(session(scope.BrokerInventory.url,"PUT"),credentials["recovery"])

    class PrivateProviders:
        def __init__(self):
            self.bulk,self.store = bulk,store

        def source(self):
            return scope.ordinary.inventory(cloud)

        def _apply(self,stage,target,guard,send):
            claim = getattr(guard,"claim",None)
            require(isinstance(claim,dict) and claim.get("stage")==stage and
                    claim.get("target")==digest(target),"Wrong provider claim")
            require(enrolled() == grants,"Stale broker enrollment")
            guard()
            try:
                send()
            except Exception:
                raise dns.ControllerError("Provider write unconfirmed; do not resend") from None
            require(acknowledge(dict(claim),grants[stage]) is True,
                    "Durable acknowledgment unavailable; do not resend")

        def cloudflare(self,before,plan,guard):
            target=deepcopy(plan.cloudflare_target)
            op=scope.cloudflare(cloud.list_name(dns.DOMAIN),target,digest(target),source=digest(before))
            require((op[2] if op else {}) == {k:v for k,v in plan.cloudflare_batch.items() if v},
                    "Batch differs from broker plan")
            if op:
                self._apply("cloudflare",target,guard,lambda:cloud.request(op[0],payload=op[2]))
            else:
                guard()
            actual=live_view(self.source())
            require(actual==target,"Cloudflare readback mismatch")
            return actual

        def mirror(self,initial,targets,guard):
            current=bulk.snapshot_pair()
            require(current==initial,"deSEC revision changed")
            target=pair_target(targets)
            op=scope.desec(pair(current),target,digest(target),initial=pair(initial))
            if op:
                self._apply("desec",target,guard,lambda:bulk.request(*op))
                current=bulk.snapshot_pair()
            else:
                guard()
            require(pair(current)==target,"deSEC readback mismatch")
            return pair(current)

        def recovery(self,target,guard,*,expected=None,prior_digest=None):
            before,revision=store.read()
            if expected is None:
                require(before["phase"]=="active","Paused inventory")
                if before==target:
                    guard()
                    return before
            op=scope.recovery(before,revision,target,digest(target),
                previous_digest=digest(expected[0]) if expected else prior_digest,
                expected_revision=expected[1] if expected else None)
            if not op:
                guard()
                return before
            def send():
                response=store.request(op[0],json=op[2])
                require(response.status_code==200,"Inventory write unconfirmed")
            self._apply("recovery",target,guard,send)
            after,sha=store.read()
            require(after==target and sha==recovery.blob_sha(recovery.encode(target)),
                    "Inventory readback mismatch")
            return after
    return PrivateProviders()
