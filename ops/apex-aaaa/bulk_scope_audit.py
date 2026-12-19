"""Check redacted deSEC bulk-token metadata and RRset policies offline."""

import json
import sys

from saved_token import DEFAULT_DENY, EXACT_ALLOW, MAX_RESPONSE_BYTES, canonical_uuid, policy_matches


def valid_scope(metadata, policies, expected_id):
    return valid_role(metadata, policies, expected_id, "bulk")


def valid_role(metadata, policies, expected_id, role):
    """Validate redacted evidence; an empty policy list is not read-only."""
    grants = {"observer": (), "A": ("A",), "AAAA": ("AAAA",), "bulk": ("A", "AAAA")}
    if not isinstance(role, str) or role not in grants:
        return False
    if (not canonical_uuid(expected_id) or not isinstance(metadata, dict)
            or metadata.get("id") != expected_id or metadata.get("is_valid") is not True
            or not {"user_override", "mfa"}.issubset(metadata)
            or metadata["user_override"] is not None or metadata["mfa"] is not None
            # Legacy family tokens can retain automatic default-deny setup.
            # They cannot create domains, and the entire policy set is checked below.
            or type(metadata.get("auto_policy")) is not bool
            or (role in ("bulk", "observer") and metadata["auto_policy"])
            or any(metadata.get(name) is not False for name in (
                "perm_create_domain", "perm_delete_domain", "perm_manage_tokens"))):
        return False
    if not isinstance(policies, list) or len(policies) != 1 + len(grants[role]):
        return False
    expected = [DEFAULT_DENY] + [{**EXACT_ALLOW, "type": kind} for kind in grants[role]]
    return (all(sum(policy_matches(policy, rule) for policy in policies) == 1 for rule in expected)
            and len({policy["id"] for policy in policies}) == len(expected))


def main():
    try:
        content = sys.stdin.buffer.read(MAX_RESPONSE_BYTES + 1)
        if len(content) > MAX_RESPONSE_BYTES:
            raise ValueError
        evidence = json.loads(content)
        passed = valid_scope(evidence["metadata"], evidence["policies"], evidence["expected_id"])
    except (KeyError, OSError, TypeError, ValueError):
        passed = False
    print("Redacted bulk scope evidence passed." if passed else "Bulk scope evidence was rejected.")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
