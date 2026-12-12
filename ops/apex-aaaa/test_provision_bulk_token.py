import contextlib
import io
import unittest
from copy import deepcopy
from unittest.mock import patch
from uuid import UUID

import provision_bulk_token as p
from bulk_scope_audit import valid_scope

ID = str(UUID(int=1))
OLD_ID = str(UUID(int=2))
FACTOR = str(UUID(int=3))
SESSION = "mocked-session"
NEW_SECRET = "mocked-secret"
PATH = p.TOKENS + ID + "/"
POLICY = PATH + "policies/rrsets/"


class FakeAPI:
    def __init__(self):
        self.calls = []
        self.metadata = None
        self.policies = []
        self.existing = [{"id": OLD_ID, "name": "Legacy token"}]
        self.bad_default = False
        self.extra_grant = False
        self.mfa_done = False
        self.require_mfa = False
        self.ambiguous_create = False

    def request(self, method, path, token=None, body=None, expected=(200,)):
        self.calls.append((method, path, token, deepcopy(body)))
        if path == "auth/login/" and method == "POST":
            return 200, {"token": SESSION}
        if path == "auth/totp/" and method == "GET":
            return 200, [{"id": FACTOR, "name": "deSEC"}]
        if path == "auth/totp/" + FACTOR + "/verify/" and method == "POST":
            self.mfa_done = True
            return 200, {}
        assert token in (SESSION, NEW_SECRET), "Unexpected credential"
        if path == p.TOKENS and method == "GET":
            if token == NEW_SECRET:
                assert self.metadata["allowed_subnets"] == p.SUBNETS
                assert self.metadata["perm_manage_tokens"] is False
                return 403, None
            if self.require_mfa and not self.mfa_done:
                return 403, None
            return 200, deepcopy(self.existing)
        if path == p.TOKENS and method == "POST":
            assert body == p.CREATE
            assert body["allowed_subnets"] == []
            assert all(body[k] is False for k in p.NO_ADMIN)
            self.metadata = {"id": ID, **deepcopy(body), "is_valid": True,
                             "mfa": None, "user_override": None}
            self.policies = [{"id": str(UUID(int=10)), **p.DENY}]
            if self.bad_default:
                self.policies[0]["perm_write"] = True
            if self.ambiguous_create:
                raise p.Halt("timeout")
            return 201, {**deepcopy(self.metadata), "token": NEW_SECRET}
        if path == POLICY and method == "GET":
            return 200, deepcopy(self.policies)
        if path == POLICY and method == "POST":
            assert self.metadata["allowed_subnets"] == []
            assert body in p.GRANTS
            self.policies.append({"id": str(UUID(int=10 + len(self.policies))), **body})
            if self.extra_grant and len(self.policies) == 3:
                self.policies.append({"id": str(UUID(int=20)), **body, "subname": None})
            return 201, {}
        if path == PATH and method == "PATCH":
            if "allowed_subnets" in body:
                assert self.metadata["auto_policy"] is False
                assert p.policies_ok(self.policies, [p.DENY, *p.GRANTS])
            self.metadata.update(body)
            return 200, deepcopy(self.metadata)
        if path == PATH and method == "GET":
            return 200, deepcopy(self.metadata)
        if path == PATH and method == "DELETE":
            self.metadata = None
            return 204, None
        if path == f"domains/{p.DOMAIN}/" and method == "GET":
            assert token == SESSION
            return 200, {"name": p.DOMAIN}
        if path.startswith("domains/") and method == "GET":
            assert token == NEW_SECRET
            return 200, {"subname": "", "type": path.split("/")[-2]}
        if path == "auth/logout/" and method == "POST":
            return 204, None
        raise AssertionError("Unexpected operation")


class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.stdout = io.StringIO()
        self.ctx = contextlib.redirect_stdout(self.stdout)
        self.ctx.__enter__()
        self.addCleanup(self.ctx.__exit__, None, None, None)

    def test_exact_scope_and_no_dns_write(self):
        api = FakeAPI()
        self.assertEqual(p.provision(api, SESSION), (ID, NEW_SECRET))
        self.assertTrue(p.token_metadata_ok(api.metadata, ID, auto=False, subnets=p.SUBNETS))
        self.assertTrue(p.policies_ok(api.policies, [p.DENY, *p.GRANTS]))
        self.assertTrue(valid_scope(api.metadata, api.policies, ID))
        self.assertTrue(all(m == "GET" for m, path, *_ in api.calls if path.startswith("domains/")))
        self.assertNotIn(NEW_SECRET, self.stdout.getvalue())

    def test_existing_name_aborts_before_post(self):
        api = FakeAPI()
        api.existing.append({"id": ID, "name": p.NAME})
        with self.assertRaises(p.Halt):
            p.provision(api, SESSION)
        self.assertTrue(all(m == "GET" for m, *_ in api.calls))

    def test_no_default_deny_revokes_only_new(self):
        api = FakeAPI()
        api.bad_default = True
        with self.assertRaises(p.Halt):
            p.provision(api, SESSION)
        self.assertIsNone(api.metadata)
        self.assertEqual([(m, path) for m, path, *_ in api.calls if m == "DELETE"], [("DELETE", PATH)])
        self.assertFalse(any(m == "PATCH" for m, *_ in api.calls))

    def test_extra_grant_never_enables_access(self):
        api = FakeAPI()
        api.extra_grant = True
        with self.assertRaises(p.Halt):
            p.provision(api, SESSION)
        self.assertIsNone(api.metadata)
        self.assertFalse(any(m == "PATCH" for m, *_ in api.calls))

    def test_ambiguous_create_not_repeated_or_guessed(self):
        api = FakeAPI()
        api.ambiguous_create = True
        with self.assertRaises(p.Halt):
            p.provision(api, SESSION)
        self.assertEqual(sum(m == "POST" for m, *_ in api.calls), 1)
        self.assertFalse(any(m == "DELETE" for m, *_ in api.calls))
        self.assertEqual(api.metadata["allowed_subnets"], [])
        self.assertTrue(p.policies_ok(api.policies, [p.DENY]))

    def test_scope_matching_rejects_broad_and_nonboolean(self):
        records = [{"id": str(UUID(int=i)), **rule}
                   for i, rule in enumerate([p.DENY, *p.GRANTS], 10)]
        for bad in [{"subname": None}, {"domain": None}, {"perm_write": 1}, {"type": None}]:
            with self.subTest(bad=bad):
                self.assertFalse(p.policies_ok([*records[:2], {**records[-1], **bad}], [p.DENY, *p.GRANTS]))

    def test_mfa_step_up(self):
        api = FakeAPI()
        api.require_mfa = True
        p.step_up(api, SESSION, hidden=lambda _: "123456")
        self.assertTrue(api.mfa_done)
        self.assertEqual(api.calls[-1][:2], ("GET", p.TOKENS))

    def test_no_mfa_needed(self):
        api = FakeAPI()
        p.step_up(api, SESSION, hidden=lambda _: self.fail("Unexpected MFA prompt"))
        self.assertEqual(len(api.calls), 1)

    @patch.object(p, "API")
    @patch.object(p, "github_secret_names", side_effect=[set(), set(), {p.SECRET}])
    @patch.object(p.shutil, "which", return_value="mocked-gh")
    @patch.object(p.subprocess, "run")
    @patch.object(p, "secret_input", return_value="mocked-password")
    @patch("builtins.input", return_value="mocked-email")
    def test_secure_github_stdin_and_logout(self, _input, _hidden, run, _which, _names, api_factory):
        api = FakeAPI()
        api_factory.return_value = api
        p.main()
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["mocked-gh", "secret", "set", p.SECRET, "--repo", p.REPO])
        self.assertEqual(kwargs["input"], NEW_SECRET.encode("ascii"))
        self.assertNotIn(NEW_SECRET, str(args))
        self.assertNotIn(NEW_SECRET, self.stdout.getvalue())
        self.assertEqual(api.calls[-1][:3], ("POST", "auth/logout/", SESSION))


if __name__ == "__main__":
    unittest.main()
