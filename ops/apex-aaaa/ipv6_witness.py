"""Opt-in, per-managed-START Cloud Run curl evidence, never a DNS writer.

The qualified native IPv6 endpoint can cover a positively identified local
lack of IPv6 routing. It cannot override an attempted curl failure, local
source quorum, or Bunny's independent geographic discovery/probe policy.
"""
from concurrent.futures import ThreadPoolExecutor
import base64
import errno
import ipaddress
import json
import os
import re
import socket
import stat
import threading
from time import monotonic, time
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
NF_PROVIDER = ("projects/796339105798/locations/global/workloadIdentityPools/"
               "sam-apex-northflank/providers/northflank-shadow")
NF_INVOKER = "sam-apex-nf-witness-invoker@backup-proxy-483015.iam.gserviceaccount.com"
NF_ISSUER = "https://api.northflank.com"
NF_SUBJECT = "oidc:oidc:6b1d54a6ce24b66ebfcde15c"
NF_AUDIENCE = "https://iam.googleapis.com/" + NF_PROVIDER
NF_LIFETIME = 600
MAX_JWT = 16384
RUNTIME = "APEX_IPV6_WITNESS_RUNTIME"
NF_RUNTIME = "northflank-shadow"
NF_TOKEN_FILE = "OIDC_TOKEN_FILE"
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


def selected_profile(env):
    """Explicit shadow opt-in; mixed or unknown profiles fail closed.

    The runtime marker/file path is not an authentication assertion. Only
    Google validates the signed subject against the dedicated trust policy.
    GitHub's existing default and identity checks remain unchanged.
    """
    if RUNTIME not in env:
        return identity_profile(env) if all(env.get(k) for k in OIDC_ENV) else None
    if (env.get(RUNTIME) == NF_RUNTIME and env.get(NF_TOKEN_FILE)
            and not any(k in env for k in (*OIDC_ENV, *CONTEXT_ENV[1:]))
            and env.get("GITHUB_ACTIONS") != "true"):
        return NF_PROVIDER, NF_INVOKER
    return None


def _northflank_assertion(path, *, wall_clock=time):
    """Read each rotated JWT anew, bounded and without logging credentials.

    Claims here are untrusted fail-fast checks, not signature verification.
    Projected token volumes may legitimately use symlinks during rotation.
    """
    if not os.path.isabs(path):
        raise ValueError("Witness token path invalid")
    with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NONBLOCK)) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Witness token file invalid")
        raw = stream.read(MAX_JWT + 1)
    if len(raw) > MAX_JWT:
        raise ValueError("Witness token exceeds limit")
    try:
        assertion = raw.decode("ascii").strip()
        parts = assertion.split(".")
        if len(parts) != 3 or any(not re.fullmatch(r"[A-Za-z0-9_-]+", p) for p in parts):
            raise ValueError
        header, claims = (json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
                          for p in parts[:2])
        now = wall_clock()
        iat, exp = claims.get("iat"), claims.get("exp")
        if (header.get("alg") != "RS256" or claims.get("iss") != NF_ISSUER
                or claims.get("aud") != NF_AUDIENCE or claims.get("sub") != NF_SUBJECT
                or type(iat) is not int or type(exp) is not int
                or not 0 < exp - iat <= NF_LIFETIME or iat > now + 30 or exp <= now
                or ("nbf" in claims and (type(claims["nbf"]) is not int or claims["nbf"] > now))):
            raise ValueError
    except (AttributeError, TypeError, UnicodeError, ValueError, OverflowError):
        raise ValueError("Witness token is malformed, expired or outside fixed trust") from None
    return assertion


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


def fetch(*, environ=None, clock=monotonic, wall_clock=time):
    """One short-lived OIDC -> STS -> service-audience ID token -> fresh GET."""
    return _federate(environ, clock, wall_clock, SERVICE, BUDGET, False)


def diagnostic_token(actor, audience, seconds, *, environ=None):
    """Keyless, short-lived private test invocations only. Never select main."""
    env = os.environ if environ is None else environ
    expected = {"actions": (PROVIDER, INVOKER), "northflank": (NF_PROVIDER, NF_INVOKER)}
    if (actor not in expected or selected_profile(env) != expected[actor]
            or not isinstance(audience, str) or not re.fullmatch(
                r"https://sam-apex-rc2-[a-f0-9]{12}-796339105798[.]us-central1[.]run[.]app", audience)
            or not 0 < seconds <= 30):
        raise ValueError("Isolated witness profile held")
    return _federate(env, monotonic, time, audience, min(seconds, BUDGET), True)


def _federate(environ, clock, wall_clock, audience, budget, token_only):
    env = os.environ if environ is None else environ
    profile = selected_profile(env)
    if profile is None:
        raise ValueError("Witness identity context not allowed")
    provider, invoker = profile
    deadline = clock() + budget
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

    if provider == NF_PROVIDER:
        oidc = _northflank_assertion(env[NF_TOKEN_FILE], wall_clock=wall_clock)
    else:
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
                    token=access, body={"audience": audience, "includeEmail": True})["token"]
    del access
    if token_only:
        return identity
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
    return os.getenv(ENABLE) == "true" and selected_profile(os.environ) is not None


def start_if_enabled():
    return ParallelWitness() if enabled() else None
