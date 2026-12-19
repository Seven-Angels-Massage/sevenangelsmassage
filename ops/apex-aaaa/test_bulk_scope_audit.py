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

    def test_distinct_observer_and_writer_roles(self):
        from bulk_scope_audit import valid_role
        uid = str(UUID(int=1))
        meta = dict(id=uid, is_valid=True, user_override=None, mfa=None,
                    perm_create_domain=False, perm_delete_domain=False,
                    perm_manage_tokens=False, auto_policy=False)
        deny, a, aaaa = [dict(rule, id=str(UUID(int=i))) for i, rule in enumerate(
            [DEFAULT_DENY, dict(EXACT_ALLOW,type="A"), EXACT_ALLOW], 2)]
        cases = {"observer":[deny], "A":[deny,a], "AAAA":[deny,aaaa], "bulk":[deny,a,aaaa]}
        for role in cases:
            self.assertEqual(valid_role(dict(meta,auto_policy=True),cases[role],uid,role),
                             role in ("A","AAAA"))
            for flag in ("perm_create_domain","perm_delete_domain","perm_manage_tokens"):
                self.assertFalse(valid_role(dict(meta,auto_policy=True,**{flag: True}),cases[role],uid,role))
            for other, policies in cases.items():
                self.assertEqual(valid_role(meta, policies, uid, role), role == other)
            for bad in ([], [dict(deny,perm_write=True)], [deny,dict(a,subname="www")]):
                self.assertFalse(valid_role(meta,bad,uid,role))
            self.assertFalse(valid_role(dict(meta,perm_manage_tokens=True),cases[role],uid,role))
