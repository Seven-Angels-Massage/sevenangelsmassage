"""Opt-in, per-managed-START Cloud Run curl evidence, never a DNS writer.

The qualified native IPv6 endpoint can cover a positively identified local
lack of IPv6 routing. It cannot override an attempted curl failure, local
source quorum, or Bunny's independent geographic discovery/probe policy.
"""
from concurrent.futures import ThreadPoolExecutor
import errno
import ipaddress
import json
import os
import socket
import threading
from time import monotonic
from urllib.parse import quote, urlencode, urlsplit
import urllib.request

from witness_evidence import corroborates

PROVIDER = ("projects/796339105798/locations/global/workloadIdentityPools/"
            "sam-apex-witness/providers/github-witness")
INVOKER = "sam-apex-witness-invoker@backup-proxy-483015.iam.gserviceaccount.com"
# Production and diagnostic subjects are intentionally in separate pools and
# impersonate separate invokers. These identifiers are public, not credentials.
PROD_PROVIDER = ("projects/796339105798/locations/global/workloadIdentityPools/"
                 "sam-apex-witness-main/providers/github-apex-main")
PROD_INVOKER = "sam-apex-main-witness-invoker@backup-proxy-483015.iam.gserviceaccount.com"
SERVICE = "https://sam-apex-ipv6-witness-796339105798.us-central1.run.app"
BUDGET = 8.0
FRESHNESS = 5.0
MAX_JSON = 65536
ENABLE = "APEX_IPV6_WITNESS_ENABLED"
OIDC_ENV = ("ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
CONTEXT_ENV = ("GITHUB_REPOSITORY_ID", "GITHUB_REPOSITORY_OWNER_ID", "GITHUB_REF",
               "GITHUB_WORKFLOW_REF", "GITHUB_EVENT_NAME", "RUNNER_ENVIRONMENT")
REPOSITORY = "Seven-Angels-Massage/sevenangelsmassage"
DIAG_REF = "refs/heads/diagnostics/apex-ipv6-wif-20261213"
PROD_REF = "refs/heads/main"
PROD_EVENTS = frozenset({"issues", "schedule", "workflow_dispatch"})


def identity_profile(env):
    """Select fixed trust, never an arbitrary audience or service account.

    The local context is a fail-fast check, not authentication. Google STS
    must independently validate the signed claims under its exact policy.
    """
    if (env.get("GITHUB_REPOSITORY_ID") != "1123555108"
            or env.get("GITHUB_REPOSITORY_OWNER_ID") != "235253333"
            or env.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        return None
    ref, workflow, event = (env.get(key) for key in CONTEXT_ENV[2:5])
    if (ref == PROD_REF and event in PROD_EVENTS
            and workflow == REPOSITORY + "/.github/workflows/apex-aaaa.yml@" + PROD_REF):
        return PROD_PROVIDER, PROD_INVOKER
    if (ref == DIAG_REF and event == "push"
            and workflow == REPOSITORY + "/.github/workflows/apex-ipv6-wif-diagnostic.yml@" + DIAG_REF):
        return PROVIDER, INVOKER
    return None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _oidc_url(value):
    parts = urlsplit(value)
    if (parts.scheme != "https" or not parts.hostname
            or not parts.hostname.endswith(".actions.githubusercontent.com")
            or parts.username is not None or parts.password is not None
            or parts.port not in (None, 443) or parts.fragment):
        raise ValueError("Unexpected GitHub OIDC endpoint")
    return value


def fetch(*, environ=None, clock=monotonic):
    """One short-lived OIDC -> STS -> service-audience ID token -> fresh GET."""
    env = os.environ if environ is None else environ
    profile = identity_profile(env)
    if profile is None:
        raise ValueError("Witness identity context not allowed")
    provider, invoker = profile
    deadline = clock() + BUDGET
    opener = urllib.request.build_opener(NoRedirect())

    def call(url, *, token=None, body=None):
        remaining = deadline - clock()
        if remaining <= 0:
            raise TimeoutError("Witness deadline expired")
        headers = {"Accept": "application/json", "Cache-Control": "no-store"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, headers=headers,
            data=json.dumps(body).encode() if body is not None else None,
            method="POST" if body is not None else "GET")
        with opener.open(req, timeout=min(remaining, 3.0)) as reply:
            if reply.status != 200:
                raise ValueError("Witness request rejected")
            raw = reply.read(MAX_JSON + 1)
        if clock() >= deadline or len(raw) > MAX_JSON:
            raise TimeoutError("Witness response outside limits")
        value = json.loads(raw)
        if type(value) is not dict:
            raise ValueError("Invalid witness response")
        return value

    url = _oidc_url(env[OIDC_ENV[0]])
    query = urlencode({"audience": "https://iam.googleapis.com/" + provider})
    oidc = call(url + ("&" if "?" in url else "?") + query,
                token=env[OIDC_ENV[1]])["value"]
    access = call("https://sts.googleapis.com/v1/token", body={
        "audience": "//iam.googleapis.com/" + provider,
        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
        "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
        "scope": "https://www.googleapis.com/auth/cloud-platform",
        "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
        "subjectToken": oidc})["access_token"]
    del oidc
    identity = call("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
                    + quote(invoker, safe="@.") + ":generateIdToken",
                    token=access, body={"audience": SERVICE, "includeEmail": True})["token"]
    del access
    return call(SERVICE + "/probe", token=identity)


_NO_ROUTE = {errno.EAFNOSUPPORT, errno.ENETUNREACH, errno.EADDRNOTAVAIL, errno.ENODEV}


def no_local_ipv6_route(value):
    """UDP connect asks the kernel for a route; no packet is transmitted.

    Unknown errors, refusals, timeouts and a reachable route never authorize
    using a witness to disregard a failed direct curl.
    """
    ip = ipaddress.IPv6Address(value)
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.connect((str(ip), 443, 0, 0))
    except OSError as exc:
        return exc.errno in _NO_ROUTE
    return False


class ParallelWitness:
    """A fresh per-event read-only attempt. No joining on the working path."""
    def __init__(self, *, request=fetch, clock=monotonic):
        self._clock = clock
        self._deadline = clock() + BUDGET
        self._ready = threading.Event()
        self._response = None
        self._received = None
        def worker():
            try:
                self._response = request()
                self._received = clock()
            except Exception:
                # Do not log HTTP exceptions or credential-bearing responses.
                pass
            finally:
                self._ready.set()
        threading.Thread(target=worker, daemon=True, name="managed-ipv6-witness").start()

    def matches(self, group, addresses, *, wait=False):
        remaining = self._deadline - self._clock()
        if wait and remaining > 0:
            self._ready.wait(remaining)
        now = self._clock()
        return (self._ready.is_set() and self._received is not None
                and self._received <= self._deadline
                and 0 <= now - self._received <= FRESHNESS
                and corroborates(group, addresses, self._response))

    def validate_cloudflare(self, addresses, direct, *, no_route=no_local_ipv6_route):
        """Existing direct curl verdict wins; only a positively absent route
        may use independently discovered exact-set native curl evidence."""
        def check(value):
            if no_route(value):
                return "no-route"
            return "pass" if direct(value) else "fail"
        if not addresses:
            return "AAAA_HTTPS_HOLD"
        with ThreadPoolExecutor(max_workers=min(8, len(addresses))) as pool:
            results = list(pool.map(check, addresses))
        if "fail" in results:
            return "AAAA_HTTPS_HOLD"
        if "no-route" not in results:
            return None
        if self.matches("cloudflare", addresses, wait=True):
            print("Cloudflare AAAA: exact-set native curl verified (local IPv6 route unavailable)", flush=True)
            return None
        return "AAAA_HTTPS_HOLD"


def enabled():
    return (os.getenv(ENABLE) == "true" and all(os.getenv(key) for key in OIDC_ENV)
            and identity_profile(os.environ) is not None)


def start_if_enabled():
    return ParallelWitness() if enabled() else None
