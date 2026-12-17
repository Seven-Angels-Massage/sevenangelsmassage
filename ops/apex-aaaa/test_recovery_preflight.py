from copy import deepcopy
from unittest import TestCase

import ordinary_state as state
import recovery_preflight as audit


def rule(key, target, match, *kinds):
    return dict(id=key, target=target, source_type="Repository", source=audit.REPO,
                enforcement="active", bypass_actors=[],
                conditions=dict(ref_name=dict(include=[match], exclude=[])),
                rules=[dict(type=k) for k in kinds])


class RecoveryReview(TestCase):
    def setUp(self):
        self.repo = dict(id=1499844047, owner=dict(id=235253333), full_name=audit.REPO,
                         default_branch="main", visibility="public", fork=False,
                         archived=False, disabled=False)
        data = state.encode(state.initial([]))
        self.evidence = dict(repo=self.repo, actions=dict(enabled=False), tags=[],
            branches=[dict(name="main", protected=True)], incumbent=data, candidate=data,
            rulesets=[
                rule(29743826, "branch", "refs/heads/main", "update"),
                rule(29742927, "branch", "~ALL", "creation", "non_fast_forward", "deletion"),
                rule(29742970, "tag", "~ALL", "creation", "deletion", "update", "non_fast_forward")],
            tree=dict(truncated=False, tree=[dict(type="blob", mode="100644", path=state.PATH,
                                                  sha=state.blob_sha(data))]))

    def test_locked_copy_is_not_a_write_permit(self):
        report = audit.review_locked(**self.evidence)
        self.assertEqual(len(report["inventory"]), 64)
        self.assertTrue(report["locked"])
        self.assertFalse(report["write_authorized"])

    def test_missing_or_drifted_rules(self):
        for index in range(3):
            for change in (lambda r: r.pop("bypass_actors"),
                           lambda r: r.update(bypass_actors=[{"actor_type":"Integration"}]),
                           lambda r: r.update(enforcement="disabled"),
                           lambda r: r["conditions"]["ref_name"].update(exclude=[audit.REF]),
                           lambda r: r["rules"].pop(), lambda r: r.update(id=123)):
                x = deepcopy(self.evidence)
                change(x["rulesets"][index])
                with self.assertRaises(ValueError):
                    audit.review_locked(**x)
        self.evidence["rulesets"].pop(0)
        with self.assertRaises(ValueError):
            audit.review_locked(**self.evidence)

    def test_unexpected_refs_files_and_repository(self):
        for mutate in (lambda x: x["tags"].append("x"), lambda x: x["branches"].append({}),
                       lambda x: x["actions"].update(enabled=True),
                       lambda x: x["repo"].update(id=1123555108),
                       lambda x: x["tree"].update(truncated=True),
                       lambda x: x["tree"]["tree"].append({}),
                       lambda x: x["tree"]["tree"][0].update(mode="120000"),
                       lambda x: x["tree"]["tree"][0].update(path="wrong.json"),
                       lambda x: x["tree"]["tree"][0].update(sha="1"*40),
                       lambda x: x.update(incumbent=b"different")):
            x = deepcopy(self.evidence)
            mutate(x)
            with self.assertRaises(ValueError):
                audit.review_locked(**x)

    def test_phase_and_canonical_bytes(self):
        original = self.evidence["incumbent"]
        paused = state.encode(dict(state.decode(original), phase="paused",
                                   closed_at="2026-12-17T00:00:00Z"))
        self.assertTrue(audit.compare_inventory(paused, paused, state.blob_sha(paused)))
        for a,b in [(original,paused), (paused,original), (original+b" ",original+b" "),
                    (b"secret-example",b"secret-example")]:
            with self.assertRaises(ValueError) as err:
                audit.compare_inventory(a,b,state.blob_sha(b))
            self.assertNotIn("secret-example",str(err.exception))

    def test_narrow_token_cannot_mask_an_overbroad_installation_or_vice_versa(self):
        perms=dict(metadata="read",contents="write")
        app=dict(id=194116681,app_id=6264634,account=dict(id=235253333),suspended_at=None,
                 repository_selection="selected",permissions=perms.copy())
        selected=dict(total_count=1,repositories=[self.repo])
        effective=deepcopy(selected)
        def review():
            return audit.review_selection(6264634,194116681,app,selected,effective,perms)
        self.assertEqual(review(),1499844047)
        with self.assertRaises(ValueError):
            audit.review_selection(6257558,193850427,dict(app,id=193850427,app_id=6257558),selected,effective,perms)
        for obj,key,val in [(app,"repository_selection","all"),(app,"suspended_at","now"),
                (app,"app_id",24),(app,"id",13),(app,"permissions",dict(perms,administration="write")),
                (perms,"contents","read"),(selected,"total_count",2),(effective,"total_count",2),
                (self.repo,"id",1123555108),(effective["repositories"][0],"id",1498017950)]:
            old,obj[key]=obj[key],val
            with self.assertRaises(ValueError):
                review()
            obj[key]=old

    def test_read_trial_requires_narrow_token_and_unchanged_admin_selection(self):
        app = dict(id=audit.INSTALLATION, app_id=audit.APP, account=dict(id=audit.OWNER),
                   suspended_at=None, repository_selection="selected", permissions=dict(audit.PERMISSIONS))
        page = dict(total_count=1, repositories=[self.repo])
        read = dict(metadata="read", contents="read")
        def verify(scope, mode=True):
            return audit.review_selection(audit.APP, audit.INSTALLATION, app, page,
                                          deepcopy(page), scope, read_trial=mode)
        self.assertEqual(verify(read), audit.REPOSITORY)
        for scope, mode in ((read, False), (read, 1), (audit.PERMISSIONS, True),
                            (dict(read, issues="read"), True)):
            with self.assertRaises(ValueError):
                verify(scope, mode)
        app["permissions"] = read
        with self.assertRaises(ValueError):
            verify(read)

    def window(self):
        tip = "a" * 40
        locked = deepcopy(self.evidence)
        locked["branches"][0]["commit"] = {"sha": tip}
        current = deepcopy(locked)
        current["rulesets"][0]["bypass_actors"] = [
            dict(actor_type="Integration", actor_id=audit.APP, bypass_mode="always")]
        return dict(locked=locked, current=current, before_tip=tip, current_tip=tip)

    def test_only_vault_update_exception_then_restoration_without_any_write(self):
        args = self.window()
        with self.assertRaises(ValueError):
            audit.review_locked(**args["current"])
        report = audit.review_vault_window(**args)
        self.assertTrue(report["vault_exception"])
        self.assertFalse(report["write_authorized"])
        with self.assertRaises(ValueError):
            audit.review_vault_window(**args, restored=True)
        args["current"]["rulesets"][0]["bypass_actors"].clear()
        restored = audit.review_vault_window(**args, restored=True)
        self.assertFalse(restored["vault_exception"])
        self.assertFalse(restored["write_authorized"])
        self.assertEqual(restored["inventory"], report["inventory"])
        with self.assertRaises(ValueError):
            audit.review_vault_window(**args)

    def test_vault_window_refuses_unapproved_app_role_or_rule_change(self):
        for patch in (dict(actor_id=6257558), dict(actor_id=audit.INSTALLATION),
                      dict(actor_id=float(audit.APP)), dict(actor_type="Team"),
                      dict(bypass_mode="pull_request"), dict(bypass_mode="exempt")):
            args = self.window()
            args["current"]["rulesets"][0]["bypass_actors"][0].update(patch)
            with self.assertRaises(ValueError):
                audit.review_vault_window(**args)
        for i in range(3):
            args = self.window()
            rules = args["current"]["rulesets"]
            rules[i]["bypass_actors"].append(dict(rules[0]["bypass_actors"][0]))
            with self.assertRaises(ValueError):
                audit.review_vault_window(**args)

    def test_vault_window_rejects_drift_even_when_blob_matches(self):
        for mutate in (lambda a: a.update(current_tip="b"*40),
                       lambda a: a["current"]["branches"][0]["commit"].update(sha="c"*40),
                       lambda a: a["locked"]["branches"][0].pop("commit"),
                       lambda a: a["current"]["actions"].update(enabled=True),
                       lambda a: a["current"]["rulesets"][0].update(enforcement="disabled"),
                       lambda a: a["current"]["tree"].update(truncated=True),
                       lambda a: a["current"].update(tags=[dict(name="unexpected")]),
                       lambda a: a.update(restored=1)):
            args = self.window()
            mutate(args)
            with self.assertRaises(ValueError):
                audit.review_vault_window(**args)
