"""Independent, offline checks for the recovery copy before first enrollment.

Call from a trusted reviewer using complete, fresh GitHub responses. Never
accept controller input or secrets. This module has no network, signing or
writer authority. A locked copy cannot authorize a production write.
"""
from hashlib import sha256

import ordinary_state

REPO = "Seven-Angels-Massage/sam-apex-recovery"
APP = 6257558
INSTALLATION = 193850427
OWNER = 235253333
REPOSITORY = 1499844047
REF = "refs/heads/main"
HISTORY = 29742927
TAGS = 29742970
LOCK = 29743826
PERMISSIONS = {"metadata": "read", "contents": "write"}


def _require(ok):
    if not ok:
        raise ValueError("Recovery evidence incomplete or inconsistent")


def _repository(repo):
    _require(type(repo["id"]) is int and repo["id"] == REPOSITORY and
             type(repo["owner"]["id"]) is int and repo["owner"]["id"] == OWNER and
             repo["full_name"] == REPO and repo["default_branch"] == "main" and
             repo["visibility"] == "public" and repo["fork"] is False and
             repo["archived"] is False and repo["disabled"] is False)


def _rules(rows):
    expected = {
        HISTORY: ("branch", "~ALL", {"creation", "deletion", "non_fast_forward"}),
        TAGS: ("tag", "~ALL", {"creation", "update", "deletion", "non_fast_forward"}),
        LOCK: ("branch", REF, {"update"}),
    }
    _require(type(rows) is list and len(rows) == len(expected))
    for row in rows:
        key = row["id"]
        _require(type(key) is int and key in expected)
        target, pattern, kinds = expected.pop(key)
        _require(row["source_type"] == "Repository" and row["source"] == REPO and
                 row["target"] == target and row["enforcement"] == "active" and
                 row["conditions"] == {"ref_name": {"include": [pattern], "exclude": []}} and
                 row["bypass_actors"] == [] and type(row["rules"]) is list and
                 len(row["rules"]) == len(kinds) and
                 {rule["type"] for rule in row["rules"]} == kinds)


def compare_inventory(incumbent, candidate, blob):
    """Compare independently collected bytes without reconstructing from DNS."""
    try:
        _require(type(incumbent) is bytes and type(candidate) is bytes and
                 0 < len(candidate) <= 98304 and incumbent == candidate and
                 ordinary_state.blob_sha(candidate) == blob)
        state = ordinary_state.decode(candidate)
        _require(ordinary_state.encode(state) == candidate and not state["retired"])
        return sha256(candidate).hexdigest()
    except Exception:
        raise ValueError("Recovery inventory held for reconciliation") from None


def review_locked(*, repo, actions, branches, tags, rulesets, tree, incumbent, candidate):
    """Review the locked copy only. Use a tree from the captured main commit."""
    try:
        _repository(repo)
        _rules(rulesets)
        _require(actions["enabled"] is False and tags == [] and
                 type(branches) is list and len(branches) == 1 and
                 branches[0]["name"] == "main" and branches[0]["protected"] is True)
        _require(tree["truncated"] is False and len(tree["tree"]) == 1)
        file = tree["tree"][0]
        _require(file["path"] == ordinary_state.PATH and file["type"] == "blob" and
                 file["mode"] == "100644")
        digest = compare_inventory(incumbent, candidate, file["sha"])
        return {"inventory": digest, "locked": True, "write_authorized": False}
    except Exception:
        raise ValueError("Recovery copy or protections unverified") from None


def review_selection(app_id, installation_id, installation, selected, effective, permissions,
                     *, read_trial=False):
    """Compare independent admin selection with the exact issued token's scope.

    The issuer supplies sanitized permissions only. Never pass token material.
    This does not establish that another administrator cannot change the rules.
    """
    try:
        _require(type(read_trial) is bool)
        expected = {"contents": "read", "metadata": "read"} if read_trial else PERMISSIONS
        _require(all(type(i) is int and i > 0 for i in (
            app_id, installation_id, installation["app_id"], installation["id"],
            installation["account"]["id"])))
        _require(installation["app_id"] == app_id == APP and
                 installation["id"] == installation_id == INSTALLATION and
                 installation["account"]["id"] == OWNER and installation["suspended_at"] is None and
                 installation["repository_selection"] == "selected" and
                 installation["permissions"] == PERMISSIONS and permissions == expected)
        for page in (selected, effective):
            _require(type(page["total_count"]) is int and page["total_count"] == 1 and
                     type(page["repositories"]) is list and len(page["repositories"]) == 1)
            _repository(page["repositories"][0])
        return REPOSITORY
    except Exception:
        raise ValueError("Recovery installation or credential scope unverified") from None
