"""Audit, or manually restrict, the credential already stored in GitHub.

No DNS records, GitHub settings, or other tokens are changed. Preparation needs
the token's UUID from deSEC and the user's confirmation that it is the token
whose secret was saved. deSEC has no supported current-token metadata endpoint;
neither token names nor last-used timestamps establish that identity.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
import errno
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys
from typing import Any
import urllib.error
import urllib.request
import uuid


SECRET_NAME = "DESEC_APEX_AAAA_TOKEN"
DOMAIN = "sevenangelsmassage.com"
ORIGIN = "https://desec.io"
DOMAIN_PATH = f"/api/v1/domains/{DOMAIN}/"
TOKENS_PATH = "/api/v1/auth/tokens/"
TEMPORARY_NAME = "SAM AAAA temporary setup"
FINAL_NAME = "SAM apex AAAA controller"
TIMEOUT_SECONDS = 12
MAX_RESPONSE_BYTES = 262_144
SAFE_ERRORS = frozenset({
    "request_not_allowed", "invalid_response", "response_too_large", "request_failed",
    "tls_error", "dns_error", "timeout", "connection_error",
})
DEFAULT_DENY = {"domain": None, "subname": None, "type": None, "perm_write": False}
EXACT_ALLOW = {"domain": DOMAIN, "subname": "", "type": "AAAA", "perm_write": True}
FINAL_PATCH = {
    "name": FINAL_NAME,
    "auto_policy": True,
    "max_age": None,
    "max_unused_period": None,
    "perm_create_domain": False,
    "perm_delete_domain": False,
    "perm_manage_tokens": False,
}


def canonical_uuid(value: object) -> bool:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value
    ):
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def duration_seconds(value: object) -> Decimal | None:
    """Normalize common API duration strings, without floats or loose parsing."""
    if not isinstance(value, str) or len(value) > 100:
        return None
    # Django/DRF emits [days ]HH:MM:SS[.ffffff]. Accept equivalent ISO 8601
    # durations as well, including PT60M and PT3600S; years/months are ambiguous.
    standard = re.fullmatch(
        r"(?:(?P<days>\d+)(?: days?,? | ))?"
        r"(?:(?P<hours>\d+):)?(?P<minutes>\d+):"
        r"(?P<seconds>\d+(?:[.,]\d{1,6})?)", value
    )
    iso = re.fullmatch(
        r"P(?:(?P<days>\d+(?:\.\d+)?)D)?"
        r"(?:T(?:(?P<hours>\d+(?:\.\d+)?)H)?"
        r"(?:(?P<minutes>\d+(?:\.\d+)?)M)?"
        r"(?:(?P<seconds>\d+(?:\.\d+)?)S)?)?", value
    )
    match = standard or iso
    try:
        if match and any(part is not None for part in match.groupdict().values()):
            factors = {"days": 86400, "hours": 3600, "minutes": 60, "seconds": 1}
            return sum(
                (Decimal(part.replace(",", ".")) * factors[key]
                 for key, part in match.groupdict().items() if part is not None),
                Decimal(0),
            )
        if re.fullmatch(r"\d+(?:[.,]\d{1,6})?", value):
            return Decimal(value.replace(",", "."))
    except InvalidOperation:
        pass
    return None


@dataclass(frozen=True)
class Reply:
    status: int | None = None
    body: Any = field(default=None, repr=False)
    error: str | None = None


def transport_error(error: Exception) -> str:
    """Classify by known exception types/codes, never messages or class names."""
    if isinstance(error, urllib.error.URLError) and isinstance(error.reason, Exception):
        error = error.reason
    if isinstance(error, ssl.SSLError):
        return "tls_error"
    if isinstance(error, socket.gaierror):
        return "dns_error"
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, ConnectionError):
        return "connection_error"
    if isinstance(error, OSError) and type(error.errno) is int:
        if error.errno == errno.ETIMEDOUT:
            return "timeout"
        if error.errno in {
            errno.ECONNREFUSED, errno.ECONNRESET, errno.ECONNABORTED,
            errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EPIPE,
        }:
            return "connection_error"
    return "request_failed"


def diagnostics(reply: Reply) -> tuple[int | None, str]:
    status = reply.status if type(reply.status) is int and 100 <= reply.status <= 599 else None
    if reply.error is None:
        return status, "none"
    category = reply.error if isinstance(reply.error, str) and reply.error in SAFE_ERRORS else "request_failed"
    return status, category


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class DeSEC:
    """Small fixed-origin transport; error bodies and token lists are not read."""

    def __init__(self, token: str, token_id: str | None = None):
        if token_id is not None and not canonical_uuid(token_id):
            raise ValueError("invalid_token_id")
        self._token = token
        self.token_path = TOKENS_PATH + token_id + "/" if token_id else None
        self.policy_path = self.token_path + "policies/rrsets/" if token_id else None
        # No proxy/environment override and no redirect can forward credentials
        # to another origin. TLS certificate and hostname verification stay on.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            NoRedirects(),
        )

    def request(self, method: str, path: str, payload: dict | None = None) -> Reply:
        allowed = method == "GET" and path in {DOMAIN_PATH, TOKENS_PATH}
        if self.token_path is not None:
            allowed = allowed or (
                method == "GET" and path in {self.token_path, self.policy_path}
            ) or (
                method == "PATCH" and path == self.token_path
                and payload in ({"auto_policy": True}, FINAL_PATCH)
            ) or (
                method == "POST" and path == self.policy_path and payload == EXACT_ALLOW
            )
        if not allowed or (method == "GET" and payload is not None):
            return Reply(error="request_not_allowed")
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {
            "Authorization": "Token " + self._token,
            "Accept": "application/json",
            "Cache-Control": "no-store",
            "User-Agent": "SAM-apex-AAAA-credential-check/1",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        try:
            req = urllib.request.Request(ORIGIN + path, data=data, headers=headers, method=method)
            with self._opener.open(req, timeout=TIMEOUT_SECONDS) as response:
                status = response.status
                if type(status) is not int or not 100 <= status <= 599:
                    return Reply(error="invalid_response")
                # The list endpoint is used only as a capability check. Never
                # fetch other token names/IDs or include server error details.
                if path == TOKENS_PATH or method == "POST" or not 200 <= status < 300:
                    return Reply(status)
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    return Reply(status, error="response_too_large")
                try:
                    body = json.loads(raw)
                except (ValueError, UnicodeError):
                    return Reply(status, error="invalid_response")
                return Reply(status, body)
        except urllib.error.HTTPError as error:
            # Do not read, print, or propagate the body, URL, headers or reason.
            status = error.code if type(error.code) is int and 100 <= error.code <= 599 else None
            error.close()
            return Reply(status)
        except Exception as error:
            return Reply(error=transport_error(error))


def call(client: DeSEC, method: str, path: str, payload: dict | None = None) -> Reply:
    try:
        response = client.request(method, path, payload)
        return response if isinstance(response, Reply) else Reply(error="invalid_response")
    except Exception as error:
        # Includes unexpected transport exceptions, which can contain headers.
        return Reply(error=transport_error(error))


def response_state(reply: Reply) -> str:
    if reply.error is not None:
        return "unverified"
    return {
        401: "unauthorized", 403: "forbidden", 404: "not_found", 429: "rate_limited"
    }.get(reply.status, "unverified")


def domain_access(client: DeSEC, report: Report | None = None) -> str:
    reply = call(client, "GET", DOMAIN_PATH)
    if report is not None:
        report.domain_http_status, report.domain_error = diagnostics(reply)
    if reply.status == 200 and reply.error is None and isinstance(reply.body, dict):
        if reply.body.get("name") == DOMAIN:
            return "verified"
    return response_state(reply)


def management_access(client: DeSEC, report: Report | None = None) -> str:
    reply = call(client, "GET", TOKENS_PATH)
    if report is not None:
        report.management_http_status, report.management_error = diagnostics(reply)
    if reply.error is None and reply.status in (200, 403):
        return "enabled" if reply.status == 200 else "disabled"
    return response_state(reply)


def policy_matches(policy: object, expected: dict) -> bool:
    if not isinstance(policy, dict) or set(policy) != {"id", *expected}:
        return False
    return canonical_uuid(policy["id"]) and all(
        key in policy and type(policy[key]) is type(value) and policy[key] == value
        for key, value in expected.items()
    )


def policy_state(reply: Reply) -> str:
    if reply.error is not None or reply.status != 200 or not isinstance(reply.body, list):
        return "invalid"
    policies = reply.body
    if not policies:
        return "empty"
    deny = sum(policy_matches(policy, DEFAULT_DENY) for policy in policies)
    allow = sum(policy_matches(policy, EXACT_ALLOW) for policy in policies)
    if len(policies) == 1 and deny == 1:
        return "deny_only"
    if len(policies) == 2 and deny == 1 and allow == 1:
        return "exact" if policies[0]["id"] != policies[1]["id"] else "invalid"
    return "invalid"


def metadata_problem(reply: Reply, token_id: str, *, final: bool = False) -> str | None:
    if reply.error is not None or reply.status != 200 or not isinstance(reply.body, dict):
        return "target_metadata_unverified"
    metadata = reply.body
    required = {
        "id", "name", "mfa", "user_override", "max_age", "max_unused_period",
        "auto_policy", "perm_create_domain", "perm_delete_domain", "perm_manage_tokens",
        "is_valid",
    }
    if not required.issubset(metadata) or metadata["id"] != token_id:
        return "target_metadata_unverified"
    if metadata["mfa"] is not None or metadata["user_override"] is not None:
        return "unexpected_token_identity"
    if metadata["is_valid"] is not True or type(metadata["auto_policy"]) is not bool:
        return "unexpected_token_metadata"
    expected_name = FINAL_NAME if final else TEMPORARY_NAME
    if metadata["name"] != expected_name:
        return "final_metadata_unverified" if final else "temporary_name_mismatch"
    if (metadata["perm_create_domain"] is not False
            or metadata["perm_delete_domain"] is not False
            or metadata["perm_manage_tokens"] is not (False if final else True)):
        return "unexpected_token_permissions"
    if final:
        if (metadata["max_age"] is not None or metadata["max_unused_period"] is not None
                or metadata["auto_policy"] is not True):
            return "final_metadata_unverified"
    elif metadata["max_age"] is not None:
        lifetime = duration_seconds(metadata["max_age"])
        if lifetime is None or lifetime <= 0:
            return "temporary_expiry_invalid"
    return None


@dataclass
class Report:
    mode: str = "audit"
    secret_present: bool = False
    domain: str = "not_checked"
    management: str = "not_checked"
    domain_http_status: int | None = None
    domain_error: str = "not_checked"
    management_http_status: int | None = None
    management_error: str = "not_checked"
    starting_max_age: str = "not_checked"
    starting_max_age_seconds: Decimal | None = None
    policy_read: str = "not_checked"
    scope_verified: bool = False
    identity_verified: bool = False
    final_metadata_verified: bool = False
    mutation_attempted: bool = False
    final_mutation_attempted: bool = False
    outcome: str = "not_started"
    stage: str = "input_checks"
    exit_code: int = 1

    def finish(self, outcome: str, code: int = 1) -> Report:
        self.outcome = outcome
        self.exit_code = code
        return self

    def render(self) -> str:
        # Render fixed labels and validated numeric diagnostics only, never
        # response text, exception text, a user-supplied UUID or token secret.
        yesno = lambda value: "yes" if value else "no"
        lines = [
            "## Saved deSEC credential check", "",
            f"- Operation: `{self.mode}`.",
            f"- Expected secret `{SECRET_NAME}` available: **{yesno(self.secret_present)}**.",
            f"- Exact domain read: `{self.domain}`.",
            f"- Domain HTTP status: `{self.domain_http_status if self.domain_http_status is not None else 'none'}`; error category: `{self.domain_error}`.",
            f"- Token-management access: `{self.management}`.",
            f"- Management HTTP status: `{self.management_http_status if self.management_http_status is not None else 'none'}`; error category: `{self.management_error}`.",
            f"- Starting max_age: `{self.starting_max_age}`; duration in seconds: `{format(self.starting_max_age_seconds, 'f') if self.starting_max_age_seconds is not None else 'none'}`.",
            f"- Own policy read: `{self.policy_read}`.",
            f"- Exact apex AAAA write scope verified: **{yesno(self.scope_verified)}**.",
            f"- Current-secret ownership verified by postchecks: **{yesno(self.identity_verified)}**.",
            f"- Final permanent token metadata verified: **{yesno(self.final_metadata_verified)}**.",
            f"- Result: `{self.outcome}`.",
            f"- Stage: `{self.stage}`.", "",
            "This command does not write DNS records or change GitHub settings.",
        ]
        if self.mode == "audit":
            lines.append("A read-only audit does not establish the credential's write scope or expiry.")
        elif self.outcome == "prepared_and_verified":
            lines.append("The stored secret is unchanged. The selected token now has the verified controller permissions.")
        elif self.outcome == "already_restricted_metadata_unverified":
            lines.append("No mutation was attempted. Scope is confirmed, but expiry and other final metadata cannot be read after management permission is removed. Verify them in deSEC before activation.")
        elif self.final_mutation_attempted:
            lines.append("The final change was attempted. A partial or lost response is not proof of a permanent credential. Do not retry automatically; inspect this same token in deSEC before activation.")
        elif self.mutation_attempted:
            lines.append("Scope setup was attempted. This run did not request any lifetime change. Inspect the same token before a manual retry.")
        else:
            lines.append("No mutation was attempted.")
        if self.outcome == "temporary_name_mismatch":
            lines.append("The selected token's label differs from the expected temporary setup label. Follow the guide to rename that same token; preserve its ID and secret.")
        return "\n".join(lines) + "\n"


def audit(client: DeSEC, report: Report) -> Report:
    report.stage = "read_only_audit"
    report.domain = domain_access(client, report)
    report.management = management_access(client, report)
    complete = report.domain == "verified" and report.management in ("enabled", "disabled")
    return report.finish("audit_complete" if complete else "audit_incomplete", 0 if complete else 1)


def postchecks(client: DeSEC, report: Report, policy_path: str) -> None:
    policies = call(client, "GET", policy_path)
    report.scope_verified = policy_state(policies) == "exact"
    report.policy_read = "verified" if report.scope_verified else response_state(policies)
    report.management = management_access(client, report)
    report.domain = domain_access(client, report)
    # Once management is denied, deSEC permits reading policies only when the
    # path UUID is the actual authenticated token. Never infer from a name.
    report.identity_verified = report.scope_verified and report.management == "disabled"


def prepare(client: DeSEC, report: Report, token_id: str) -> Report:
    token_path = TOKENS_PATH + token_id + "/"
    policy_path = token_path + "policies/rrsets/"
    report.stage = "preparation_preflight"
    report.domain = domain_access(client, report)
    report.management = management_access(client, report)
    if report.domain != "verified":
        return report.finish("domain_access_unverified")
    if report.management == "disabled":
        report.stage = "restricted_credential_recheck"
        postchecks(client, report, policy_path)
        if report.identity_verified and report.domain == "verified":
            return report.finish("already_restricted_metadata_unverified", 2)
        return report.finish("restricted_credential_unverified", 2)
    if report.management != "enabled":
        return report.finish("management_access_unverified")

    report.stage = "temporary_token_guards"
    metadata = call(client, "GET", token_path)
    if (metadata.status == 200 and metadata.error is None and isinstance(metadata.body, dict)
            and metadata.body.get("id") == token_id and "max_age" in metadata.body):
        max_age = metadata.body["max_age"]
        lifetime = duration_seconds(max_age)
        if max_age is None:
            report.starting_max_age = "no_max_age_limit"
        elif lifetime is not None and lifetime > 0:
            report.starting_max_age = "finite_positive"
            report.starting_max_age_seconds = lifetime
        else:
            report.starting_max_age = "invalid"
    problem = metadata_problem(metadata, token_id)
    if problem:
        return report.finish(problem)
    policies = call(client, "GET", policy_path)
    state = policy_state(policies)
    if state == "invalid" or (state == "empty" and metadata.body["auto_policy"]):
        return report.finish("unexpected_policy_state")

    report.stage = "default_deny_setup"
    if not metadata.body["auto_policy"]:
        report.mutation_attempted = True
        changed = call(client, "PATCH", token_path, {"auto_policy": True})
        if metadata_problem(changed, token_id) or changed.body["auto_policy"] is not True:
            return report.finish("default_deny_change_unverified")
    policies = call(client, "GET", policy_path)
    state = policy_state(policies)
    if state not in ("deny_only", "exact"):
        return report.finish("default_deny_unverified")

    report.stage = "exact_allow_setup"
    if state == "deny_only":
        report.mutation_attempted = True
        created = call(client, "POST", policy_path, EXACT_ALLOW.copy())
        if created.status != 201 or created.error is not None:
            return report.finish("exact_allow_change_unverified")
        policies = call(client, "GET", policy_path)
    if policy_state(policies) != "exact":
        return report.finish("exact_scope_unverified")
    report.scope_verified = True
    report.policy_read = "verified"

    # Recheck setup identity, permissions and a valid lifetime immediately before
    # the one request that sets the final lifetime and removes all admin rights.
    report.stage = "final_metadata_guard"
    fresh = call(client, "GET", token_path)
    problem = metadata_problem(fresh, token_id)
    if problem or fresh.body["auto_policy"] is not True:
        return report.finish(problem or "default_deny_unverified")
    report.stage = "final_conversion"
    report.mutation_attempted = True
    report.final_mutation_attempted = True
    final = call(client, "PATCH", token_path, FINAL_PATCH.copy())
    report.final_metadata_verified = metadata_problem(final, token_id, final=True) is None

    # Read-only checks are useful even if the final response was lost. They do
    # not prove max_age/max_unused_period, so an ambiguous final result fails.
    report.stage = "post_conversion_checks"
    postchecks(client, report, policy_path)
    if not report.final_metadata_verified:
        return report.finish("final_conversion_unverified", 2)
    if not report.identity_verified or report.domain != "verified":
        return report.finish("post_conversion_checks_incomplete", 2)
    return report.finish("prepared_and_verified", 0)


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's normal errors quote argv; a mistakenly pasted secret must
        # not be repeated to Actions logs or the step summary.
        raise ValueError("invalid_arguments")


def parse_args(argv: list[str] | None):
    parser = SafeArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--prepare", action="store_true", help="Manually restrict the saved temporary token.")
    parser.add_argument("--token-id", help="The canonical UUID of that same token from the deSEC dashboard.")
    parser.add_argument(
        "--confirm-token-id-matches-secret", action="store_true",
        help="Confirm the UUID belongs to the temporary token saved as DESEC_APEX_AAAA_TOKEN.",
    )
    args = parser.parse_args(argv)
    if args.prepare:
        if not canonical_uuid(args.token_id):
            raise ValueError("invalid_token_id")
        if not args.confirm_token_id_matches_secret:
            raise ValueError("token_identity_confirmation_required")
    elif args.token_id is not None or args.confirm_token_id_matches_secret:
        raise ValueError("invalid_arguments")
    return args


def main(argv: list[str] | None = None, *, environ=None, output=None, client_factory=DeSEC) -> int:
    env = os.environ if environ is None else environ
    output = sys.stdout if output is None else output
    report = Report()
    secret = env.get(SECRET_NAME, "")
    report.secret_present = isinstance(secret, str) and bool(secret)
    try:
        args = parse_args(argv)
        report.mode = "prepare" if args.prepare else "audit"
        if not report.secret_present:
            report.finish("expected_secret_missing")
        elif (len(secret) > 512 or not secret.isascii()
              or any(ord(char) < 33 or ord(char) > 126 for char in secret)):
            report.finish("secret_format_invalid")
        else:
            client = client_factory(secret, args.token_id)
            report = prepare(client, report, args.token_id) if args.prepare else audit(client, report)
    except ValueError as error:
        # Only our own argument error codes may reach the report. Everything
        # else is a constant error; never stringify arbitrary exception data.
        code = error.args[0] if len(error.args) == 1 else None
        report.finish(code if isinstance(code, str) and code in {
            "invalid_arguments", "invalid_token_id", "token_identity_confirmation_required"
        } else "internal_error")
    except Exception:
        report.finish("internal_error")
    text = report.render()
    summary_path = env.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        try:
            with Path(summary_path).open("a", encoding="utf-8") as summary:
                summary.write(text)
        except Exception:
            # Do not print a filesystem exception (which can contain inputs).
            output.write(text + "Step summary could not be written.\n")
            return report.exit_code or 1
    output.write(text)
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
