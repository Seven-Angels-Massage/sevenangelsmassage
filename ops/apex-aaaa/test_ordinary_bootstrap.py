import base64
import hashlib
import requests
import unittest
from unittest.mock import Mock

import controller as dns
import ordinary_apex as ordinary
import ordinary_bootstrap as bootstrap
import ordinary_state as state
import test_apex_switch as fixtures
from test_apex_switch import snapshot


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.cf, self.clients, self.journal = fixtures.SwitchTests().configured()
        self.clients["A"].current = snapshot(*(ip for ip, (_, r) in ordinary.inventory(self.cf).items()
                                               if r["type"] == "A"))
        self.control = Mock(return_value=dns.MaintenanceState("open", updated_at="2026-12-12T00:00:00Z"))
        self.git = Mock()
        self.git.check_main.return_value = "1"*40
        self.git.create_objects.return_value = "2"*40

    def run_init(self, **options):
        return bootstrap.initialize(self.git, cf=self.cf, clients=self.clients, read_control=self.control,
                                    **options)

    def test_read_only_bootstrap_verified_ordinary_inventory(self):
        result = self.run_init()
        self.assertEqual((result["ordinary_A"], result["ordinary_AAAA"]), (1, 1))
        self.assertEqual(result["mode"], "read-only")
        self.assertFalse(self.git.create_objects.called)
        self.assertFalse(self.git.create_ref.called)
        self.assertFalse(self.cf.writes)
        self.assertFalse(any(api.writes for api in self.clients.values()))
        self.assertTrue(result["api_inventory_verified"])

    def test_closed_issue_refuses_bootstrap(self):
        self.control.return_value = fixtures.SwitchTests.closed
        with self.assertRaisesRegex(dns.ControllerError, "verified START"):
            self.run_init()

    def test_mismatched_provider_refuses_bootstrap(self):
        self.clients["AAAA"].current = None
        with self.assertRaisesRegex(dns.ControllerError, "inventories or TTL differ"):
            self.run_init()
        self.git.create_ref.assert_not_called()

    def test_changed_issue_during_observation_never_creates_objects(self):
        original = self.control.return_value
        updated = dns.MaintenanceState("open", updated_at="2026-12-12T00:01:00Z")
        self.control.side_effect = [original, original, updated, updated]
        with self.assertRaisesRegex(dns.ControllerError, "changed"):
            self.run_init()
        self.git.create_objects.assert_not_called()

    def test_publish_only_keyless_inventory_and_readback(self):
        def objects(files):
            self.assertEqual(set(files), {state.PATH})
            self.assertEqual(state.decode(files[state.PATH]), state.initial(self.journal["records"]))
            return "2"*40
        self.git.create_objects.side_effect = objects
        expected = state.initial(self.journal["records"])
        result = self.run_init(publish=True, state_readback=lambda: (expected, state.blob_sha(state.encode(expected))))
        self.assertEqual(result["mode"], "published")
        self.git.create_ref.assert_called_once_with("2"*40)
        self.assertFalse(self.cf.writes)

    def test_bootstrap_readback_with_wrong_blob_identity_remains_unactivated(self):
        with self.assertRaisesRegex(dns.ControllerError, "inventory readback differs"):
            self.run_init(publish=True, state_readback=lambda: (state.initial(self.journal["records"]), "3"*40))
        self.git.create_ref.assert_called_once_with("2"*40)
        self.assertFalse(self.cf.writes)

    def test_race_before_final_ref_never_creates_branch(self):
        def objects(files):
            self.control.return_value = dns.MaintenanceState("open", updated_at="2026-12-12T00:01:00Z")
            return "2"*40
        self.git.create_objects.side_effect = objects
        with self.assertRaisesRegex(dns.ControllerError, "baseline changed"):
            self.run_init(publish=True, state_readback=Mock())
        self.git.create_ref.assert_not_called()

    def test_existing_branch_cannot_be_overwritten(self):
        session = Mock()
        session.request.return_value = Mock(status_code=200, json=lambda: {"ref": bootstrap.REF})
        git = bootstrap.Git(session, "fake-token")
        with self.assertRaisesRegex(dns.ControllerError, "already exists"):
            git.check_absent()
        self.assertEqual(session.request.call_count, 1)
        self.assertEqual(session.request.call_args.args[0], "GET")

    def test_real_git_transport_creates_only_verified_root_and_new_ref(self):
        session = Mock()
        files = {state.PATH: state.encode(state.initial(self.journal["records"]))}
        root = "2"*40
        tree = "3"*40
        created = False
        entries = []
        def http(method, url, **kwargs):
            nonlocal created, entries
            self.assertTrue(url.startswith(bootstrap.API))
            path = url[len(bootstrap.API):]
            body = kwargs["json"]
            self.assertTrue(kwargs["verify"])
            self.assertFalse(kwargs["allow_redirects"])
            status = 201 if method == "POST" else 200
            if path == "/branches/main":
                response = {"name":"main","protected":True,"commit":{"sha":"1"*40}}
            elif path == f"/rulesets/{bootstrap.RULESET}":
                response = {"id":bootstrap.RULESET,"enforcement":"active","target":"branch",
                            "conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},
                            "rules":[{"type":r} for r in ("update","deletion","non_fast_forward")],
                            "bypass_actors":[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}]}
            elif method == "POST" and path == "/git/blobs":
                data = base64.b64decode(body["content"])
                self.assertIn(data, files.values())
                response = {"sha":hashlib.sha1(f"blob {len(data)}\0".encode()+data,usedforsecurity=False).hexdigest()}
            elif method == "POST" and path == "/git/trees":
                entries = body["tree"]
                self.assertEqual({r["path"] for r in entries}, set(files))
                response = {"sha":tree}
            elif method == "POST" and path == "/git/commits":
                self.assertEqual(body["parents"], [])
                self.assertEqual(body["tree"], tree)
                response = {"sha":root}
            elif path == "/git/commits/"+root:
                response = {"sha":root,"tree":{"sha":tree},"parents":[]}
            elif path == "/git/trees/"+tree:
                response = {"truncated":False,"tree":entries}
            elif method == "POST" and path == "/git/refs":
                self.assertFalse(created)
                self.assertEqual(body,{"ref":bootstrap.REF,"sha":root})
                created = True
                response = {"ref":bootstrap.REF,"object":{"sha":root}}
            elif path == "/git/ref/heads/"+state.BRANCH:
                status = 200 if created else 404
                response = {"ref":bootstrap.REF,"object":{"sha":root}} if created else {}
            else:
                self.fail(f"Unexpected request {method} {path}")
            return Mock(status_code=status,json=Mock(return_value=response))
        session.request.side_effect = http
        git = bootstrap.Git(session,"fake-token")
        self.assertEqual(git.check_main(),"1"*40)
        git.check_absent()
        self.assertEqual(git.create_objects(files),root)
        git.create_ref(root)
        self.assertTrue(created)
        self.assertEqual([call.args[0] for call in session.request.call_args_list].count("POST"),4)

    def test_ambiguous_ref_creation_is_never_retried(self):
        session = Mock()
        session.request.side_effect = requests.Timeout()
        git = bootstrap.Git(session,"fake-token")
        with self.assertRaisesRegex(dns.ControllerError,"inspect before retrying"):
            git.create_ref("2"*40)
        session.request.assert_called_once()



if __name__ == "__main__":
    unittest.main()
