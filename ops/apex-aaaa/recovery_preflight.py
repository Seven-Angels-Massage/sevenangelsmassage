"""Independent, offline checks for the recovery copy before first enrollment.

Call from a trusted reviewer using complete, fresh GitHub responses. Never
accept controller input or secrets. This module has no network, signing or
writer authority. A locked copy cannot authorize a production write.
"""
from hashlib import sha256
from types import MappingProxyType

import ordinary_state

REPO = "Seven-Angels-Massage/sam-apex-recovery"
APP = 6264634
INSTALLATION = 194116681
# Public GitHub key fingerprints (SHA-256 over DER SPKI). Rotate only by review.
VAULTS = MappingProxyType({
    "enrollment": (APP, INSTALLATION, "32ea6ba360d3234eed232dee8fb7fe618b92fa3771127921aa6cacbeb276fea2"),
    "rollback": (6278197, 194448156, "550325acb30250b4e596e581b782a918a5de83dd96153d233d3ac1bde1018f23"),
})


def identity(role):
    if type(role) is not str or role not in VAULTS:
        raise ValueError("Unknown Vault role")
    return VAULTS[role]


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


def _rules(rows, *, vault_only=False, role="enrollment"):
    app, _, _ = identity(role)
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
        actors = row["bypass_actors"]
        if vault_only and key == LOCK:
            _require(type(actors) is list and len(actors) == 1 and
                     type(actors[0]["actor_id"]) is int and
                     actors[0] == {"actor_type": "Integration", "actor_id": app,
                                   "bypass_mode": "always"})
        else:
            _require(actors == [])
        _require(row["source_type"] == "Repository" and row["source"] == REPO and
                 row["target"] == target and row["enforcement"] == "active" and
                 row["conditions"] == {"ref_name": {"include": [pattern], "exclude": []}} and
                 type(row["rules"]) is list and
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
    return _review_copy(repo=repo, actions=actions, branches=branches, tags=tags,
                        rulesets=rulesets, tree=tree, incumbent=incumbent,
                        candidate=candidate, vault_only=False)


def _review_copy(*, repo, actions, branches, tags, rulesets, tree, incumbent,
                 candidate, vault_only, role="enrollment"):
    try:
        _repository(repo)
        _rules(rulesets, vault_only=vault_only, role=role)
        _require(actions["enabled"] is False and tags == [] and
                 type(branches) is list and len(branches) == 1 and
                 branches[0]["name"] == "main" and branches[0]["protected"] is True)
        _require(tree["truncated"] is False and len(tree["tree"]) == 1)
        file = tree["tree"][0]
        _require(file["path"] == ordinary_state.PATH and file["type"] == "blob" and
                 file["mode"] == "100644")
        digest = compare_inventory(incumbent, candidate, file["sha"])
        return {"inventory": digest, "locked": not vault_only, "write_authorized": False}
    except Exception:
        raise ValueError("Recovery copy or protections unverified") from None


def review_selection(app_id, installation_id, installation, selected, effective, permissions,
                     *, read_trial=False, role="enrollment"):
    """Compare independent admin selection with the exact issued token's scope.

    The issuer supplies sanitized permissions only. Never pass token material.
    This does not establish that another administrator cannot change the rules.
    """
    try:
        app, expected_id, _ = identity(role)
        _require(type(read_trial) is bool and (role == "enrollment" or read_trial))
        expected = {"contents": "read", "metadata": "read"} if read_trial else PERMISSIONS
        _require(all(type(i) is int and i > 0 for i in (
            app_id, installation_id, installation["app_id"], installation["id"],
            installation["account"]["id"])))
        _require(installation["app_id"] == app_id == app and
                 installation["id"] == installation_id == expected_id and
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


def review_vault_window(*, locked, current, before_tip, current_tip, restored=False):
    """Compare two administrator captures before the first inventory write.

    Only the update rule may change. The same untouched inventory and tip
    must survive a no-write rollback. A real write needs separate settlement.
    The caller must collect the full captures independently of the issuer.
    """
    try:
        _require(type(restored) is bool and type(locked) is dict and type(current) is dict
                 and type(before_tip) is str and before_tip == current_tip
                 and len(before_tip) == 40 and before_tip != "0" * 40
                 and all(c in "0123456789abcdef" for c in before_tip))
        for capture in (locked, current):
            _require(capture["branches"][0]["commit"]["sha"] == before_tip)
        prior = review_locked(**locked)
        result = _review_copy(**current, vault_only=not restored)
        _require(result["inventory"] == prior["inventory"] and
                 locked["candidate"] == current["candidate"])
        return dict(inventory=prior["inventory"], tip=before_tip,
                    vault_exception=not restored, write_authorized=False)
    except Exception:
        raise ValueError("Vault protection or rollback evidence held") from None

def review_no_write_transfer(frames, *, before_tip, direction):
    """Offline five-capture review. No rule edits or issuer activation."""
    try:
        _require(direction in ("to-standby", "to-primary") and type(frames) is list and len(frames) == 5)
        _require(type(before_tip) is str and len(before_tip) == 40 and before_tip != "0"*40 and
                 all(c in "0123456789abcdef" for c in before_tip))
        order = ("enrollment", "rollback") if direction == "to-standby" else ("rollback", "enrollment")
        for i, role in enumerate((None, order[0], None, order[1], None)):
            frame = frames[i]
            _require(type(frame["sequence"]) is int and frame["sequence"] == i and
                     frame["admission"] == "closed" and frame["drained"] is True and
                     frame["pending"] == [] and frame["issuers_enabled"] == [] and
                     frame["settled"] is True and frame["all_leases_denied"] is True)
            capture = frame["capture"]
            _require(capture["branches"][0]["commit"]["sha"] == before_tip)
            reviewed = _review_copy(**capture, vault_only=role is not None, role=role or "enrollment")
            if i == 0:
                baseline = reviewed["inventory"]
            _require(reviewed["inventory"] == baseline)
        return dict(inventory=baseline, tip=before_tip, locked=True,
                    maintenance_authorized=False, write_authorized=False)
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        raise ValueError("HOLD recovery transition evidence") from None
