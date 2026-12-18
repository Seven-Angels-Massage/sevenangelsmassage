"""Executable design examples only. No standby ID is trusted by the application.

These invented IDs exist solely in this test fixture. Nothing here registers,
installs, requests credentials, signs, mutates rules or authorizes a write.
"""
from copy import deepcopy
from hashlib import sha256
import json
from unittest import TestCase

import ordinary_state
import recovery_preflight as primary
from rollback_preflight import recovery_grant
from test_recovery_preflight import rule


# Values for a closed simulation. Never deploy these as trust anchors.
APPS = {"primary": (primary.APP, primary.INSTALLATION),
        "standby": (900000001, 900000002)}
PINS = {"primary": "a" * 64, "standby": "b" * 64}
TIP = "c" * 40
READ = {"metadata": "read", "contents": "read"}


def check(condition):
    if not condition:
        raise ValueError("HOLD")


def grant(role):
    app, installation = APPS[role]
    data = dict(version=1, app=app, installation=installation, repository=primary.REPOSITORY,
                owner=primary.OWNER, name=primary.REPO, path=ordinary_state.PATH,
                branch="main", keyPin=PINS[role])
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def actor(role):
    return dict(actor_type="Integration", actor_id=APPS[role][0], bypass_mode="always")


def check_issuer(role, evidence):
    app, installation = APPS[role]
    record = evidence["installation"]
    check(type(record["app_id"]) is int and record["app_id"] == app)
    check(type(record["id"]) is int and record["id"] == installation)
    check(type(record["account"]["id"]) is int and record["account"]["id"] == primary.OWNER)
    check(record["repository_selection"] == "selected" and record["suspended_at"] is None)
    check(record["permissions"] == primary.PERMISSIONS and evidence["effective_permissions"] == READ)
    check(evidence["private"] is True and evidence["pin"] == PINS[role])
    check(evidence["grant"] == grant(role) and evidence["token_retired"] is True)
    for page in (evidence["selected"], evidence["effective"]):
        check(type(page["total_count"]) is int and page["total_count"] == 1)
        check(type(page["repositories"]) is list and len(page["repositories"]) == 1)
        primary._repository(page["repositories"][0])


def check_snapshot(frame, role, index, expected_blob):
    # Validate the original complete actor list first. Never filter actors by name.
    check(type(frame["sequence"]) is int and frame["sequence"] == index)
    check(frame["admission"] == "closed" and frame["drained"] is True)
    check(frame["pending"] == [] and frame["issuers_enabled"] == [])
    check(frame["settled"] is True and frame["all_leases_denied"] is True)
    capture = deepcopy(frame["capture"])
    branch = capture["branches"][0]
    check(branch["commit"]["sha"] == TIP and capture["tree"]["tree"][0]["sha"] == expected_blob)
    locks = [r for r in capture["rulesets"] if r["id"] == primary.LOCK]
    check(len(locks) == 1)
    actors = locks[0]["bypass_actors"]
    check(actors == ([] if role is None else [actor(role)]))
    if role is not None:
        check(type(actors[0]["actor_id"]) is int)
    # Only in the copied fixture, isolate the already checked variable field.
    # Reuse the strict locked-copy checks for every other invariant.
    locks[0]["bypass_actors"] = []
    return primary.review_locked(**capture)["inventory"]


def simulate(evidence, frames, *, reverse=False):
    try:
        check(type(reverse) is bool and set(evidence) == set(APPS))
        for role in APPS:
            check_issuer(role, evidence[role])
        for field in ("store", "wrapping_key_id", "issuer", "deploy_principal"):
            labels = [evidence[role][field] for role in APPS]
            check(all(type(x) is str and x.strip() for x in labels) and labels[0] != labels[1])
        order = ("standby", "primary") if reverse else ("primary", "standby")
        phases = (None, order[0], None, order[1], None)
        check(type(frames) is list and len(frames) == len(phases))
        expected_blob = ordinary_state.blob_sha(ordinary_state.encode(ordinary_state.initial([])))
        digests = [check_snapshot(frame, role, i, expected_blob)
                   for i, (frame, role) in enumerate(zip(frames, phases))]
        check(len(set(digests)) == 1)
        return {"simulation_only": True, "final_lock_empty": True,
                "write_authorized": False, "maintenance_authorized": False}
    except (KeyError, IndexError, TypeError, ValueError):
        raise ValueError("HOLD") from None


class StandbyDesign(TestCase):
    def setUp(self):
        repo = dict(id=primary.REPOSITORY, owner=dict(id=primary.OWNER), full_name=primary.REPO,
                    default_branch="main", visibility="public", fork=False, archived=False, disabled=False)
        page = dict(total_count=1, repositories=[repo])
        self.apps = {}
        for role, (app, installation) in APPS.items():
            record = dict(id=installation, app_id=app, account=dict(id=primary.OWNER),
                          repository_selection="selected", suspended_at=None,
                          permissions=dict(primary.PERMISSIONS))
            self.apps[role] = dict(installation=record, selected=deepcopy(page), effective=deepcopy(page),
                                   effective_permissions=dict(READ), token_retired=True, private=True,
                                   pin=PINS[role], grant=grant(role), store=role+"-store",
                                   wrapping_key_id=role+"-wrap", issuer=role+"-host",
                                   deploy_principal=role+"-deploy")
        data = ordinary_state.encode(ordinary_state.initial([]))
        capture = dict(repo=repo, actions=dict(enabled=False), tags=[], incumbent=data, candidate=data,
                       branches=[dict(name="main", protected=True, commit=dict(sha=TIP))],
                       tree=dict(truncated=False, tree=[dict(type="blob", mode="100644",
                                 path=ordinary_state.PATH, sha=ordinary_state.blob_sha(data))]),
                       rulesets=[rule(primary.LOCK, "branch", primary.REF, "update"),
                                 rule(primary.HISTORY, "branch", "~ALL", "creation", "deletion",
                                      "non_fast_forward"),
                                 rule(primary.TAGS, "tag", "~ALL", "creation", "update", "deletion",
                                      "non_fast_forward")])
        self.frames = []
        for i, role in enumerate((None, "primary", None, "standby", None)):
            view = deepcopy(capture)
            if role:
                view["rulesets"][0]["bypass_actors"] = [actor(role)]
            self.frames.append(dict(sequence=i, admission="closed", drained=True, settled=True,
                                    all_leases_denied=True, pending=[], issuers_enabled=[], capture=view))

    def hold(self):
        with self.assertRaisesRegex(ValueError, "^HOLD$"):
            simulate(self.apps, self.frames)

    def test_zero_one_zero_one_zero_and_return(self):
        expected = dict(simulation_only=True, final_lock_empty=True,
                        write_authorized=False, maintenance_authorized=False)
        self.assertEqual(simulate(self.apps, self.frames), expected)
        self.frames[1]["capture"], self.frames[3]["capture"] = (
            self.frames[3]["capture"], self.frames[1]["capture"])
        self.hold()
        self.assertEqual(simulate(self.apps, self.frames, reverse=True), expected)

    def test_old_grant_namespace_cannot_represent_standby(self):
        self.assertEqual(grant("primary"), recovery_grant(PINS["primary"]))
        self.assertNotEqual(grant("standby"), recovery_grant(PINS["standby"]))
        self.apps["standby"]["grant"] = recovery_grant(PINS["standby"])
        self.hold()

    def test_existing_primary_review_still_rejects_standby(self):
        s = self.apps["standby"]
        with self.assertRaises(ValueError):
            primary.review_selection(*APPS["standby"], s["installation"], s["selected"],
                                     s["effective"], READ, read_trial=True)
        with self.assertRaises(ValueError):
            primary.review_vault_window(locked=self.frames[0]["capture"], current=self.frames[3]["capture"],
                                        before_tip=TIP, current_tip=TIP)

    def test_no_overlap_or_duplicate_in_any_phase(self):
        for frame in self.frames:
            lock = frame["capture"]["rulesets"][0]
            original = lock["bypass_actors"]
            for extra in ("primary", "standby"):
                lock["bypass_actors"] = original + [actor(extra)]
                self.hold()
            lock["bypass_actors"] = original

    def test_no_direct_switch_or_replayed_barrier(self):
        for i in range(5):
            with self.assertRaises(ValueError):
                simulate(self.apps, self.frames[:i]+self.frames[i+1:])
        self.frames[2] = deepcopy(self.frames[0])
        self.hold()

    def test_only_expected_app_id_can_bypass_update(self):
        a = self.frames[3]["capture"]["rulesets"][0]["bypass_actors"][0]
        for key, value in (("actor_id", 6257558), ("actor_id", APPS["standby"][1]),
                           ("actor_id", float(APPS["standby"][0])), ("actor_id", primary.APP),
                           ("actor_type", "Team"), ("bypass_mode", "exempt")):
            old, a[key] = a[key], value
            self.hold()
            a[key] = old

    def test_history_tags_and_refs_stay_protected(self):
        c = self.frames[3]["capture"]
        for r in c["rulesets"][1:]:
            r["bypass_actors"] = [actor("standby")]
            self.hold()
            r["bypass_actors"] = []
        c["rulesets"][0]["conditions"]["ref_name"]["include"] = ["~ALL"]
        self.hold()

    def test_no_ambiguous_settlement_or_active_issuer(self):
        for key, value in (("admission", "open"), ("drained", False), ("pending", ["unknown"]),
                           ("settled", False), ("all_leases_denied", False),
                           ("issuers_enabled", ["primary"])):
            old, self.frames[2][key] = self.frames[2][key], value
            self.hold()
            self.frames[2][key] = old

    def test_crossed_installation_or_shared_custody(self):
        for field in ("store", "wrapping_key_id", "issuer", "deploy_principal", "pin", "grant",
                      "installation"):
            old = self.apps["standby"][field]
            self.apps["standby"][field] = self.apps["primary"][field]
            self.hold()
            self.apps["standby"][field] = old

    def test_no_wider_installation_or_token(self):
        for s in self.apps.values():
            for key in ("selected", "effective"):
                page = s[key]
                page["total_count"] = 2
                self.hold()
                page["total_count"] = 1
                page["repositories"][0]["id"] = 1123555108
                self.hold()
                page["repositories"][0]["id"] = primary.REPOSITORY
            for obj, key, val in ((s, "effective_permissions", primary.PERMISSIONS),
                                  (s, "token_retired", False), (s, "private", False),
                                  (s["installation"], "permissions", dict(READ, administration="write")),
                                  (s["installation"], "repository_selection", "all"),
                                  (s["installation"], "suspended_at", "now")):
                old, obj[key] = obj[key], val
                self.hold()
                obj[key] = old

    def test_no_tip_or_inventory_drift(self):
        c = self.frames[4]["capture"]
        c["branches"][0]["commit"]["sha"] = "d"*40
        self.hold()
        c["branches"][0]["commit"]["sha"] = TIP
        c["candidate"] += b" "
        self.hold()
