"""Credential preparation contract tests; all HTTP is mocked and DNS is untouched."""

import copy
from decimal import Decimal
import errno
import io
import json
from pathlib import Path
import ssl
import socket
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

import saved_token as s


TOKEN_ID = "11111111-1111-4111-8111-111111111111"
OTHER_ID = "22222222-2222-4222-8222-222222222222"
DENY_ID = "33333333-3333-4333-8333-333333333333"
ALLOW_ID = "44444444-4444-4444-8444-444444444444"
TOKEN_PATH = s.TOKENS_PATH + TOKEN_ID + "/"
POLICY_PATH = TOKEN_PATH + "policies/rrsets/"
SECRET = "NeverPrintThisSecret_123456789"
PRIVATE_NAME = "Never print this unrelated token name"
CONFIRMED = ["--prepare", "--token-id", TOKEN_ID, "--confirm-token-id-matches-secret"]


def temporary(**changes):
    return {
        "id": TOKEN_ID, "name": s.TEMPORARY_NAME, "mfa": None, "user_override": None,
        "max_age": "01:00:00", "max_unused_period": None, "auto_policy": False,
        "perm_create_domain": False, "perm_delete_domain": False,
        "perm_manage_tokens": True, "is_valid": True, **changes,
    }


def deny(**changes):
    return {"id": DENY_ID, **s.DEFAULT_DENY, **changes}


def allow(**changes):
    return {"id": ALLOW_ID, **s.EXACT_ALLOW, **changes}


class Server:
    """Minimal API contract, including the distinction between own and admin reads."""

    def __init__(self, metadata=None, policies=None):
        self.metadata = temporary() if metadata is None else copy.deepcopy(metadata)
        self.policies = [] if policies is None else copy.deepcopy(policies)
        self.calls = []
        self.faults = {}
        self.counts = {}
        self.final_lost = False
        self.final_reply_changes = {}

    def request(self, method, path, payload=None):
        self.calls.append((method, path, copy.deepcopy(payload)))
        key = (method, path)
        self.counts[key] = self.counts.get(key, 0) + 1
        fault = self.faults.get((*key, self.counts[key]))
        if fault is not None:
            if isinstance(fault, Exception):
                raise fault
            return fault
        if method == "GET" and path == s.DOMAIN_PATH:
            return s.Reply(200, {"name": s.DOMAIN})
        if method == "GET" and path == s.TOKENS_PATH:
            # The implementation must not inspect this list to select a token.
            return s.Reply(200, [{"name": PRIVATE_NAME, "id": OTHER_ID, "token": SECRET}]) \
                if self.metadata["perm_manage_tokens"] else s.Reply(403)
        if method == "GET" and path == TOKEN_PATH:
            return s.Reply(200, copy.deepcopy(self.metadata)) \
                if self.metadata["perm_manage_tokens"] else s.Reply(403)
        if method == "GET" and path == POLICY_PATH:
            return s.Reply(200, copy.deepcopy(self.policies))
        if method == "PATCH" and path == TOKEN_PATH:
            if not self.metadata["perm_manage_tokens"]:
                return s.Reply(403)
            if payload == {"auto_policy": True}:
                self.metadata["auto_policy"] = True
                if not self.policies:
                    self.policies = [deny()]
            elif payload == s.FINAL_PATCH:
                self.metadata.update(payload)
                if self.final_lost:
                    raise OSError("lost response containing " + SECRET)
            else:
                raise AssertionError("unexpected patch")
            return s.Reply(200, {**self.metadata, **self.final_reply_changes})
        if method == "POST" and path == POLICY_PATH and payload == s.EXACT_ALLOW:
            self.policies.append(allow())
            return s.Reply(201)
        raise AssertionError("unexpected request")

    @property
    def mutations(self):
        return [call for call in self.calls if call[0] != "GET"]


class Response:
    def __init__(self, status=200, body=None, raw=None):
        self.status = status
        self.raw = json.dumps(body).encode() if raw is None else raw
        self.read_sizes = []
        self.closed = False

    def read(self, size):
        self.read_sizes.append(size)
        return self.raw[:size]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True


class Opener:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class PreparationTests(unittest.TestCase):
    def run_prepare(self, server):
        return s.prepare(server, s.Report(mode="prepare", secret_present=True), TOKEN_ID)

    def test_success_scope_precedes_atomic_final_expiry_and_admin_removal(self):
        server = Server()
        report = self.run_prepare(server)
        self.assertEqual((report.exit_code, report.outcome), (0, "prepared_and_verified"))
        self.assertTrue(report.final_metadata_verified and report.identity_verified)
        self.assertEqual(server.mutations, [
            ("PATCH", TOKEN_PATH, {"auto_policy": True}),
            ("POST", POLICY_PATH, s.EXACT_ALLOW),
            ("PATCH", TOKEN_PATH, s.FINAL_PATCH),
        ])
        final_index = next(i for i, call in enumerate(server.calls) if call[2] == s.FINAL_PATCH)
        self.assertEqual(server.calls[final_index - 2:final_index], [
            ("GET", POLICY_PATH, None), ("GET", TOKEN_PATH, None),
        ])
        self.assertEqual(server.calls[final_index + 1:], [
            ("GET", POLICY_PATH, None), ("GET", s.TOKENS_PATH, None),
            ("GET", s.DOMAIN_PATH, None),
        ])
        # There is no DNS write route or final-expiry change in earlier writes.
        for method, path, payload in server.mutations:
            self.assertTrue(path.startswith(TOKEN_PATH))
            self.assertNotIn("/domains/", path)
        self.assertNotIn("max_age", server.mutations[0][2])
        self.assertNotIn("max_age", server.mutations[1][2])

    def test_initial_metadata_guards_abort_before_mutation(self):
        cases = [
            ({"id": OTHER_ID}, "target_metadata_unverified"),
            ({"name": PRIVATE_NAME}, "temporary_name_mismatch"),
            ({"max_age": "00:00:00"}, "temporary_expiry_invalid"),
            ({"max_age": "-01:00:00"}, "temporary_expiry_invalid"),
            ({"max_age": SECRET}, "temporary_expiry_invalid"),
            ({"max_age": "NaN"}, "temporary_expiry_invalid"),
            ({"max_age": "Infinity"}, "temporary_expiry_invalid"),
            ({"max_age": 3600}, "temporary_expiry_invalid"),
            ({"max_age": True}, "temporary_expiry_invalid"),
            ({"mfa": False}, "unexpected_token_identity"),
            ({"user_override": "private-account"}, "unexpected_token_identity"),
            ({"perm_create_domain": True}, "unexpected_token_permissions"),
            ({"perm_delete_domain": True}, "unexpected_token_permissions"),
            ({"perm_create_domain": 0}, "unexpected_token_permissions"),
            ({"is_valid": False}, "unexpected_token_metadata"),
            ({"auto_policy": 1}, "unexpected_token_metadata"),
        ]
        for changes, outcome in cases:
            with self.subTest(field=next(iter(changes))):
                server = Server(temporary(**changes))
                report = self.run_prepare(server)
                self.assertEqual(report.outcome, outcome)
                self.assertFalse(server.mutations)
                self.assertNotIn(PRIVATE_NAME, report.render())
                self.assertNotIn(OTHER_ID, report.render())
                self.assertNotIn(SECRET, report.render())
        metadata = temporary()
        del metadata["mfa"]
        server = Server(metadata)
        self.assertEqual(self.run_prepare(server).outcome, "target_metadata_unverified")
        self.assertFalse(server.mutations)

    def test_null_and_positive_lifetimes_pass_without_early_lifetime_changes(self):
        for max_age, seconds in ((None, None), ("02:00:00", Decimal(7200)),
                                 ("P2D", Decimal(172800)), ("PT0.5S", Decimal("0.5"))):
            with self.subTest(max_age=max_age):
                server = Server(temporary(max_age=max_age))
                report = self.run_prepare(server)
                self.assertEqual(report.outcome, "prepared_and_verified")
                self.assertEqual(report.starting_max_age,
                                 "no_max_age_limit" if max_age is None else "finite_positive")
                self.assertEqual(report.starting_max_age_seconds, seconds)
                for _, _, payload in server.mutations[:-1]:
                    self.assertNotIn("max_age", payload)
                    self.assertNotIn("max_unused_period", payload)
                self.assertEqual(server.mutations[-1], ("PATCH", TOKEN_PATH, s.FINAL_PATCH))
                if max_age is not None:
                    self.assertNotIn(max_age, report.render())

    def test_unexpected_or_overbroad_policies_cannot_be_repaired_implicitly(self):
        cases = [
            [deny(perm_write=True)], [allow()], [deny(), allow(type="A")],
            [deny(), allow(domain=None)], [deny(), allow(subname=None)],
            [deny(), allow(), allow(id=OTHER_ID, type="TXT")], [deny(), deny()],
            [deny(), allow(id=DENY_ID)],
            [{"id": DENY_ID, "perm_write": False}],
            [deny(perm_write=0)], [deny(unexpected_permission=True)],
        ]
        for policies in cases:
            with self.subTest(policy_count=len(policies)):
                server = Server(policies=policies)
                self.assertEqual(self.run_prepare(server).outcome, "unexpected_policy_state")
                self.assertFalse(server.mutations)

    def test_resume_default_deny_or_exact_scope_without_duplicate_policy(self):
        for policies, expected_mutations in (([deny()], 2), ([deny(), allow()], 1)):
            with self.subTest(existing_policy_count=len(policies)):
                server = Server(temporary(auto_policy=True), policies)
                report = self.run_prepare(server)
                self.assertEqual(report.outcome, "prepared_and_verified")
                self.assertEqual(len(server.mutations), expected_mutations)
                self.assertEqual(server.mutations[-1], ("PATCH", TOKEN_PATH, s.FINAL_PATCH))
                self.assertNotIn(("PATCH", TOKEN_PATH, {"auto_policy": True}), server.calls)
                self.assertEqual(len(server.policies), 2)

    def test_bad_scope_after_auto_policy_stops_before_allow_and_expiry(self):
        server = Server()
        server.faults[("GET", POLICY_PATH, 2)] = s.Reply(200, [deny(perm_write=True)])
        report = self.run_prepare(server)
        self.assertEqual(report.outcome, "default_deny_unverified")
        self.assertEqual(server.mutations, [("PATCH", TOKEN_PATH, {"auto_policy": True})])
        self.assertEqual(server.metadata["max_age"], "01:00:00")

    def test_failed_allow_is_not_retried_or_followed_by_final_patch(self):
        server = Server()
        server.faults[("POST", POLICY_PATH, 1)] = OSError(SECRET)
        report = self.run_prepare(server)
        self.assertEqual(report.outcome, "exact_allow_change_unverified")
        self.assertEqual(server.counts[("POST", POLICY_PATH)], 1)
        self.assertFalse(report.final_mutation_attempted)
        self.assertEqual(server.metadata["max_age"], "01:00:00")
        self.assertNotIn(SECRET, report.render())

    def test_bad_final_guard_preserves_expiry(self):
        server = Server()
        server.faults[("GET", TOKEN_PATH, 2)] = s.Reply(200, temporary(auto_policy=True, max_age="00:00:00"))
        report = self.run_prepare(server)
        self.assertEqual(report.outcome, "temporary_expiry_invalid")
        self.assertFalse(report.final_mutation_attempted)
        self.assertEqual(len(server.mutations), 2)

    def test_lost_final_response_is_ambiguous_despite_successful_postchecks(self):
        server = Server()
        server.final_lost = True
        report = self.run_prepare(server)
        self.assertEqual((report.exit_code, report.outcome), (2, "final_conversion_unverified"))
        self.assertTrue(report.scope_verified and report.identity_verified)
        self.assertFalse(report.final_metadata_verified)
        self.assertEqual(server.counts[("PATCH", TOKEN_PATH)], 2)
        self.assertIn("Do not retry automatically", report.render())
        self.assertNotIn(SECRET, report.render())

    def test_final_response_cannot_claim_unlimited_lifetime_or_permissions(self):
        for changes in ({"max_age": "01:00:00"}, {"max_unused_period": "01:00:00"},
                        {"perm_create_domain": True}, {"id": OTHER_ID}):
            with self.subTest(field=next(iter(changes))):
                server = Server(temporary(auto_policy=True), [deny(), allow()])
                server.final_reply_changes = changes
                report = self.run_prepare(server)
                self.assertEqual(report.outcome, "final_conversion_unverified")
                self.assertFalse(report.final_metadata_verified)
                self.assertEqual(len(server.mutations), 1)

    def test_management_must_be_denied_after_final_patch(self):
        server = Server()
        server.faults[("GET", s.TOKENS_PATH, 2)] = s.Reply(200, [{"name": PRIVATE_NAME}])
        report = self.run_prepare(server)
        self.assertEqual(report.outcome, "post_conversion_checks_incomplete")
        self.assertFalse(report.identity_verified)

    def test_completed_rerun_never_claims_expiry_from_scope_alone(self):
        server = Server(temporary(**s.FINAL_PATCH), [deny(), allow()])
        report = self.run_prepare(server)
        self.assertEqual((report.exit_code, report.outcome), (2, "already_restricted_metadata_unverified"))
        self.assertTrue(report.scope_verified and report.identity_verified)
        self.assertFalse(report.final_metadata_verified)
        self.assertFalse(server.mutations)
        self.assertNotIn(("GET", TOKEN_PATH, None), server.calls)

    def test_restricted_rerun_policy_403_is_not_success(self):
        server = Server(temporary(**s.FINAL_PATCH), [deny(), allow()])
        server.faults[("GET", POLICY_PATH, 1)] = s.Reply(403)
        report = self.run_prepare(server)
        self.assertEqual(report.outcome, "restricted_credential_unverified")
        self.assertEqual(report.policy_read, "forbidden")
        self.assertFalse(report.final_metadata_verified or report.identity_verified)
        self.assertFalse(server.mutations)

    def test_wrong_domain_prevents_any_metadata_or_mutation(self):
        server = Server()
        server.faults[("GET", s.DOMAIN_PATH, 1)] = s.Reply(200, {"name": "another.example"})
        self.assertEqual(self.run_prepare(server).outcome, "domain_access_unverified")
        self.assertEqual(len(server.calls), 2)
        self.assertFalse(server.mutations)


class EntryPointTests(unittest.TestCase):
    def invoke(self, argv, server=None, env=None, factory=None):
        output = io.StringIO()
        server = Server() if server is None else server
        used_factory = factory if factory is not None else lambda *args: server
        code = s.main(argv, environ={s.SECRET_NAME: SECRET} if env is None else env,
                      output=output, client_factory=used_factory)
        return code, output.getvalue(), server

    def test_default_audit_is_read_only_and_does_not_select_listed_token(self):
        code, text, server = self.invoke([])
        self.assertEqual(code, 0)
        self.assertEqual(server.calls, [("GET", s.DOMAIN_PATH, None), ("GET", s.TOKENS_PATH, None)])
        self.assertIn("`enabled`", text)
        for hidden in (SECRET, PRIVATE_NAME, TOKEN_ID, OTHER_ID):
            self.assertNotIn(hidden, text)

    def test_argument_errors_never_echo_a_mistakenly_pasted_secret(self):
        cases = [
            ["--prepare"], ["--prepare", "--token-id", TOKEN_ID],
            ["--prepare", "--token-id", TOKEN_ID.upper(), "--confirm-token-id-matches-secret"],
            ["--prepare", "--token-id", SECRET, "--confirm-token-id-matches-secret"],
            ["--token-id", TOKEN_ID], ["--bad-option", SECRET],
            ["--prepare", "--token-id", TOKEN_ID + "/../"],
        ]
        # Use an ID with hexadecimal letters to exercise canonical lowercase.
        cases[2][2] = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"
        for argv in cases:
            with self.subTest(case=len(argv)):
                code, text, server = self.invoke(argv)
                self.assertNotEqual(code, 0)
                self.assertFalse(server.calls)
                self.assertNotIn(SECRET, text)
                self.assertNotIn(TOKEN_ID, text)

    def test_secret_missing_invalid_or_expired_is_not_accepted(self):
        for value in (None, "", SECRET + "\n", " " + SECRET):
            env = {} if value is None else {s.SECRET_NAME: value}
            code, text, server = self.invoke([], env=env)
            self.assertNotEqual(code, 0)
            self.assertFalse(server.calls)
            self.assertNotIn(SECRET, text)
        server = Server()
        server.faults[("GET", s.DOMAIN_PATH, 1)] = s.Reply(401)
        server.faults[("GET", s.TOKENS_PATH, 1)] = s.Reply(401)
        code, text, server = self.invoke(CONFIRMED, server)
        self.assertNotEqual(code, 0)
        self.assertIn("unauthorized", text)
        self.assertFalse(server.mutations)

    def test_summary_and_stdout_contain_no_response_or_exception_secrets(self):
        server = Server()
        server.faults[("GET", s.DOMAIN_PATH, 1)] = OSError("Authorization: Token " + SECRET)
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary.md"
            code, text, _ = self.invoke([], server, {
                s.SECRET_NAME: SECRET, "GITHUB_STEP_SUMMARY": str(summary),
            })
            self.assertEqual(summary.read_text(), text)
            self.assertNotEqual(code, 0)
            for hidden in (SECRET, PRIVATE_NAME, OTHER_ID, "Authorization"):
                self.assertNotIn(hidden, text)

    def test_audit_reports_http_status_and_safe_transport_category(self):
        server = Server()
        server.faults[("GET", s.DOMAIN_PATH, 1)] = urllib.error.URLError(socket.gaierror(-2, SECRET))
        server.faults[("GET", s.TOKENS_PATH, 1)] = s.Reply(503, {"error": SECRET})
        code, text, server = self.invoke([], server)
        self.assertNotEqual(code, 0)
        self.assertIn("Domain HTTP status: `none`; error category: `dns_error`", text)
        self.assertIn("Management HTTP status: `503`; error category: `none`", text)
        self.assertNotIn(SECRET, text)
        self.assertFalse(server.mutations)
        self.assertEqual(len(server.calls), 2)

    def test_diagnostic_fields_cannot_render_arbitrary_status_or_error_text(self):
        for status in (SECRET, 99, 600, True, None):
            with self.subTest(status_type=type(status).__name__):
                safe_status, category = s.diagnostics(s.Reply(status, error=SECRET))
                self.assertIsNone(safe_status)
                self.assertEqual(category, "request_failed")
        self.assertEqual(s.diagnostics(s.Reply(200)), (200, "none"))
        self.assertEqual(s.diagnostics(s.Reply(403)), (403, "none"))

    def test_unexpected_exception_with_nonstring_args_is_redacted(self):
        def bad_factory(*args):
            raise ValueError({"token": SECRET})
        code, text, _ = self.invoke([], factory=bad_factory)
        self.assertEqual(code, 1)
        self.assertIn("internal_error", text)
        self.assertNotIn(SECRET, text)

    def test_summary_write_failure_has_no_path_or_exception_leak(self):
        code, text, _ = self.invoke([], env={
            s.SECRET_NAME: SECRET, "GITHUB_STEP_SUMMARY": "/nonexistent/" + SECRET + "/summary",
        })
        self.assertNotEqual(code, 0)
        self.assertNotIn(SECRET, text)
        self.assertIn("Step summary could not be written", text)


class TransportTests(unittest.TestCase):
    def transport(self, result):
        opener = Opener(result)
        with patch.object(s.urllib.request, "build_opener", return_value=opener) as build:
            client = s.DeSEC(SECRET, TOKEN_ID)
        return client, opener, build.call_args.args

    def test_fixed_origin_verified_tls_no_proxy_no_redirect_bounded_request(self):
        response = Response(body={"name": s.DOMAIN})
        client, opener, handlers = self.transport(response)
        result = client.request("GET", s.DOMAIN_PATH)
        self.assertEqual(result.status, 200)
        request, timeout = opener.calls[0]
        self.assertEqual(request.full_url, "https://desec.io" + s.DOMAIN_PATH)
        self.assertEqual(request.get_header("Authorization"), "Token " + SECRET)
        self.assertEqual(timeout, s.TIMEOUT_SECONDS)
        self.assertEqual(response.read_sizes, [s.MAX_RESPONSE_BYTES + 1])
        self.assertTrue(response.closed)
        proxy, https, redirects = handlers
        self.assertEqual(proxy.proxies, {})
        self.assertEqual(https._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(https._context.check_hostname)
        self.assertIsNone(redirects.redirect_request(None, None, 302, "", {}, "https://attacker.invalid"))

    def test_token_list_and_error_bodies_are_not_read(self):
        for status, path in ((200, s.TOKENS_PATH), (403, s.DOMAIN_PATH), (302, s.DOMAIN_PATH)):
            with self.subTest(status=status):
                response = Response(status, raw=SECRET.encode())
                client, _, _ = self.transport(response)
                reply = client.request("GET", path)
                self.assertEqual(reply.status, status)
                self.assertIsNone(reply.body)
                self.assertEqual(response.read_sizes, [])

    def test_overlarge_invalid_and_exception_responses_are_sanitized(self):
        cases = [
            (Response(raw=b"x" * (s.MAX_RESPONSE_BYTES + 1)), "response_too_large"),
            (Response(raw=(SECRET + " not JSON").encode()), "invalid_response"),
            (OSError("Authorization: Token " + SECRET), "request_failed"),
        ]
        for response, error in cases:
            with self.subTest(error=error):
                client, _, _ = self.transport(response)
                reply = client.request("GET", s.DOMAIN_PATH)
                self.assertEqual(reply.error, error)
                self.assertNotIn(SECRET, repr(reply))

    def test_http_redirect_and_error_reasons_are_not_exposed(self):
        for status in (302, 401, 403, 500):
            error = urllib.error.HTTPError("https://desec.io/private", status, SECRET,
                                           {"Location": "https://attacker.invalid/" + SECRET}, None)
            client, _, _ = self.transport(error)
            reply = client.request("GET", s.DOMAIN_PATH)
            self.assertEqual(reply.status, status)
            self.assertNotIn(SECRET, repr(reply))

    def test_transport_failure_categories_use_types_and_codes_only(self):
        cases = [
            (ssl.SSLError(SECRET), "tls_error"),
            (socket.gaierror(-2, SECRET), "dns_error"),
            (TimeoutError(SECRET), "timeout"),
            (ConnectionResetError(SECRET), "connection_error"),
            (OSError(errno.ENETUNREACH, SECRET), "connection_error"),
            (OSError(errno.ETIMEDOUT, SECRET), "timeout"),
            (OSError(SECRET), "request_failed"),
            (OSError([SECRET], SECRET), "request_failed"),
        ]
        for error, category in cases:
            for wrapped in (error, urllib.error.URLError(error)):
                with self.subTest(category=category, wrapped=isinstance(wrapped, urllib.error.URLError)):
                    client, _, _ = self.transport(wrapped)
                    reply = client.request("GET", s.DOMAIN_PATH)
                    self.assertEqual(reply.error, category)
                    self.assertNotIn(SECRET, repr(reply))
        client, _, _ = self.transport(urllib.error.URLError(SECRET))
        self.assertEqual(client.request("GET", s.DOMAIN_PATH).error, "request_failed")

    def test_no_other_token_dns_write_or_external_url_is_allowed(self):
        client, opener, _ = self.transport(Response(body={}))
        cases = [
            ("DELETE", TOKEN_PATH, None), ("POST", s.TOKENS_PATH, {}),
            ("PATCH", s.DOMAIN_PATH, {}),
            ("POST", s.DOMAIN_PATH + "rrsets/", s.EXACT_ALLOW),
            ("GET", s.TOKENS_PATH + OTHER_ID + "/", None),
            ("GET", "https://attacker.invalid/", None),
            ("PATCH", TOKEN_PATH, {"max_age": None}),
            ("POST", POLICY_PATH, {**s.EXACT_ALLOW, "subname": None}),
        ]
        for method, path, payload in cases:
            self.assertEqual(client.request(method, path, payload).error, "request_not_allowed")
        self.assertFalse(opener.calls)


class DurationTests(unittest.TestCase):
    def test_equivalent_one_hour_durations(self):
        for value in ("01:00:00", "1:00:00", "0 01:00:00", "0 days, 1:00:00",
                      "3600", "3600.000000", "PT1H", "PT60M", "PT3600S", "P0DT1H"):
            with self.subTest(value=value):
                self.assertEqual(s.duration_seconds(value), Decimal(3600))

    def test_malformed_or_ambiguous_durations_are_not_one_hour(self):
        for value in (None, True, 3600, "", "P", "PT", "P1M", "forever", "-01:00:00",
                      "1:00:00 extra", "NaN", "Infinity", "02:00:00"):
            with self.subTest(value=value):
                self.assertNotEqual(s.duration_seconds(value), Decimal(3600))


if __name__ == "__main__":
    unittest.main()
