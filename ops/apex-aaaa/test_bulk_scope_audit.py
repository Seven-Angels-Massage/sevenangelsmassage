import unittest
from uuid import UUID

from bulk_scope_audit import valid_scope
from saved_token import DEFAULT_DENY, EXACT_ALLOW


class BulkScopeTests(unittest.TestCase):
    def test_only_default_deny_and_exact_apex_a_aaaa_grants_pass(self):
        token_id = str(UUID(int=1))
        metadata = {"id": token_id, "is_valid": True, "user_override": None, "mfa": None,
                    "perm_create_domain": False, "perm_delete_domain": False,
                    "perm_manage_tokens": False, "auto_policy": False}
        policies = [{"id": str(UUID(int=i)), **rule} for i, rule in enumerate(
            (DEFAULT_DENY, {**EXACT_ALLOW, "type": "A"}, EXACT_ALLOW), 2)]
        self.assertTrue(valid_scope(metadata, policies, token_id))
        self.assertFalse(valid_scope(metadata, policies, str(UUID(int=10))))
        for name in ("perm_create_domain", "perm_delete_domain", "perm_manage_tokens", "auto_policy"):
            with self.subTest(name=name):
                self.assertFalse(valid_scope({**metadata, name: True}, policies, token_id))
        self.assertFalse(valid_scope(metadata, policies + [policies[0]], token_id))
        self.assertFalse(valid_scope(metadata, policies[:-1], token_id))
        self.assertFalse(valid_scope(metadata, [*policies[:2], {**policies[-1], "subname": None}], token_id))
