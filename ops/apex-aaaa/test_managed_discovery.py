import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Barrier
from unittest.mock import Mock, patch
import unittest

import managed_discovery as m
import controller as dns


class ManagedDiscoveryTests(unittest.TestCase):
    def test_stop_kills_actual_read_only_child_process(self):
        before = {4: ("open", None), 25: ("open", None), 32: ("open", None)}
        closed = {**before, 4: ("closed", "2026-12-12T01:00:00Z")}
        actual = subprocess.Popen
        processes = []
        def spawn(*args, **kwargs):
            # Exercise real process-group termination without external DNS.
            process = actual([sys.executable, "-c", "import time; time.sleep(60)"],
                             start_new_session=True)
            processes.append(process)
            return process
        with patch.object(m.subprocess, "Popen", side_effect=spawn):
            with self.assertRaisesRegex(dns.ControllerError, "STOP superseded"):
                m.run("switch", {"number":4}, snapshot=Mock(side_effect=[before,closed]),
                      guard=Mock(), poll=0.01)
        self.assertEqual(len(processes), 1)
        self.assertIsNotNone(processes[0].poll())

    def test_stop_preempts_probe_but_keeps_independent_standby_ready_for_start(self):
        before = {4: ("open", None), 25: ("open", None), 32: ("open", None)}
        closed = {**before, 4: ("closed", "2026-12-12T01:00:00Z")}
        actual = subprocess.Popen
        # A separate long-lived service has a different process group.
        # It must still accept a request immediately after the probe is killed.
        standby = actual(
            [sys.executable, "-u", "-c",
             "import sys; [print(line.strip(), flush=True) for line in sys.stdin]"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            start_new_session=True)
        probes = []
        try:
            def spawn(*args, **kwargs):
                process = actual([sys.executable, "-c", "import time; time.sleep(60)"],
                                 start_new_session=True)
                probes.append(process)
                return process
            with patch.object(m.subprocess, "Popen", side_effect=spawn):
                with self.assertRaisesRegex(dns.ControllerError, "STOP superseded"):
                    m.run("switch", {"number": 4},
                          snapshot=Mock(side_effect=[before, closed]),
                          guard=Mock(), poll=0.01)
            self.assertEqual(len(probes), 1)
            self.assertIsNotNone(probes[0].poll())
            self.assertIsNone(standby.poll())
            self.assertNotEqual(os.getpgid(standby.pid), probes[0].pid)
            output, _ = standby.communicate("START-ready\n", timeout=2)
            self.assertEqual(output.strip(), "START-ready")
            self.assertEqual(standby.returncode, 0)
        finally:
            if standby.poll() is None:
                standby.kill()
                standby.communicate(timeout=2)

    def test_closed_group_already_settled_does_not_cancel_other_discovery(self):
        before = {4: ("closed","2026-12-12T00:00:00Z"), 25:("open",None),32:("open",None)}
        m.ensure_no_stop(before, before)

    def test_child_result_and_state_serialization_no_network(self):
        import apex_ipv4 as a
        for task in ("A",):
            state = a.empty()
            with patch.object(a,"observe",return_value=("sync",("8.8.8.8",),"DUAL_SYNC",1)):
                result = m.child(task,{"state":state,"now":"2026-12-12T00:00:00Z"})
                self.assertEqual(json.loads(json.dumps(result))["answer"][1],["8.8.8.8"])

    def test_cloudflare_start_child_shares_one_apex_and_one_alias_get(self):
        import apex_switch as s
        import dual_controller as cf
        from test_apex_switch import row
        rows = [{"id": f"{i:032x}", **value} for i, value in enumerate([
            row("75.2.60.5"), row("99.83.231.61"), row("104.21.65.87", cf.MANAGED_A_COMMENT),
            row("2606:4700:3034::6815:4157", cf.MANAGED_AAAA_COMMENT)], 1)]
        alias = [{"id": "f"*32, "name": cf.SOURCE, "type": "CNAME",
                "content": cf.SOURCE_CNAME, "proxied": True}]
        wanted = {"A": ("104.21.65.87",), "AAAA": ("2606:4700:3034::6815:4157",)}
        barrier = Barrier(2)
        def read(method, *, name=None, payload=None, page=1):
            self.assertEqual((method, payload, page), ("GET", None, 1))
            barrier.wait(timeout=2)
            data = {dns.DOMAIN: rows, "cloudflare." + dns.DOMAIN: alias,
                    "www." + dns.DOMAIN: [{"name": "www." + dns.DOMAIN, "type": "CNAME",
                                           "content": "standby.netlify.app", "proxied": False}]}[name]
            return {"success": True, "result": data,
                    "result_info": {"total_pages": 1, "total_count": len(data)}}
        with (patch.dict(os.environ, {"CLOUDFLARE_APEX_AAAA_TOKEN": "mock"}, clear=True),
              patch.object(cf.Cloudflare, "request", side_effect=read) as request,
              patch.object(dns, "discover", return_value=({}, True)),
              patch.object(s, "cloudflare_source", side_effect=lambda kind, ready, **kwargs:
                           ("sync", wanted[kind], "DUAL_SYNC") if ready else
                           ("hold", (), "unready")) as discovery):
            self.assertEqual(m.child("switch", {"number": 4}), wanted)
            self.assertEqual(request.call_count, 2)
            self.assertEqual({call.kwargs["name"] for call in request.call_args_list}, {dns.DOMAIN, cf.SOURCE})
            self.assertEqual({call.args for call in discovery.call_args_list},
                             {("A", True), ("AAAA", True)})

    def test_cloudflare_start_child_shares_only_first_bootstrap_both_families_remain_fresh(self):
        import apex_switch as s
        import apex_ipv4 as a
        import reconcile_state as v6
        import dual_controller as cf
        from test_apex_switch import row
        rows = [{"id": f"{i:032x}", **value} for i, value in enumerate([
            row("75.2.60.5"), row("99.83.231.61"), row("104.21.65.87", cf.MANAGED_A_COMMENT),
            row("2606:4700:3034::6815:4157", cf.MANAGED_AAAA_COMMENT)], 1)]
        alias = [{"id": "f"*32, "name": cf.SOURCE, "type": "CNAME",
                "content": cf.SOURCE_CNAME, "proxied": True}]
        wanted = {"A": ("104.21.65.87",), "AAAA": ("2606:4700:3034::6815:4157",)}
        endpoints = {h: tuple(sorted(dns.BOOTSTRAP[h])) for h in dns.CF_NS}

        def read(method, *, name=None, payload=None, page=1):
            self.assertEqual((method, payload), ("GET", None))
            data = {dns.DOMAIN: rows, "cloudflare." + dns.DOMAIN: alias,
                    "www." + dns.DOMAIN: [{"name": "www." + dns.DOMAIN, "type": "CNAME",
                                           "content": "standby.netlify.app", "proxied": False}]}[name]
            return {"success": True, "result": data,
                    "result_info": {"total_pages": 1, "total_count": len(data)}}

        def observe(endpoints, *, rrtype, suspected=False):
            return cf.Sample((dns.Probe("healthy", wanted[rrtype]),)*2, ("healthy",)*2)

        for first_trusted in (True, False):
            with self.subTest(first_trusted=first_trusted):
                # Both checkpoints empty: four fresh observations for each
                # family, with independent candidate TLS verification.
                bootstraps = [(endpoints, True)] if first_trusted else [
                    (endpoints, False), (endpoints, True), (endpoints, True)]
                with (patch.dict(os.environ, {"CLOUDFLARE_APEX_AAAA_TOKEN": "mock"}, clear=True),
                      patch.object(s, "gh_credentials", return_value=("dummy", "123")),
                      patch.object(a, "Store") as store_a,
                      patch.object(v6, "Store") as store_v6,
                      patch.object(cf.Cloudflare, "request", side_effect=read),
                      patch.object(dns, "discover", side_effect=bootstraps) as discovery,
                      patch.object(cf, "sample", side_effect=observe) as sample,
                      patch.object(cf.time, "sleep") as pause,
                      patch.object(a, "https_ok", return_value=True) as curl_a,
                      patch.object(cf, "https_ok", return_value=True) as curl_v6):
                    store_a.return_value.restore.return_value = a.empty(), None
                    store_v6.return_value.restore.return_value = v6.empty(), None
                    self.assertEqual(m.child("switch", {"number": 4}), wanted)
                    self.assertEqual(discovery.call_count, len(bootstraps))
                    self.assertTrue(all(not call.kwargs["include_desec"] for call in discovery.call_args_list))
                    for kind in wanted:
                        self.assertEqual(sum(call.kwargs["rrtype"] == kind for call in sample.call_args_list), 4)
                    self.assertEqual(sorted(call.args[0] for call in pause.call_args_list),
                                     [0.7]*6 + ([] if first_trusted else [5]*2))
                    curl_a.assert_called_once_with(wanted["A"][0])
                    curl_v6.assert_called_once_with(wanted["AAAA"][0])

    def test_shared_start_snapshot_fails_closed_for_either_family_or_alias(self):
        import apex_switch as s
        import dual_controller as cf
        from test_apex_switch import row
        base = [{"id": f"{i:032x}", **value} for i, value in enumerate([
            row("75.2.60.5"), row("99.83.231.61"), row("104.21.65.87", cf.MANAGED_A_COMMENT),
            row("2606:4700:3034::6815:4157", cf.MANAGED_AAAA_COMMENT)], 1)]
        alias = {"id": "f"*32, "name": cf.SOURCE, "type": "CNAME",
               "content": cf.SOURCE_CNAME, "proxied": True}
        for error in ("A", "AAAA", "alias"):
            with self.subTest(error=error):
                rows = [{**item, "content": "bad"} if item["type"] == error else item for item in base]
                source = [{**alias, "proxied": False}] if error == "alias" else [alias]
                def read(method, *, name=None, payload=None, page=1):
                    self.assertEqual(method, "GET")
                    data = rows if name == dns.DOMAIN else source
                    return {"success": True, "result": data,
                            "result_info": {"total_pages": 1, "total_count": len(data)}}
                with (patch.dict(os.environ, {"CLOUDFLARE_APEX_AAAA_TOKEN": "mock"}, clear=True),
                      patch.object(cf.Cloudflare, "request", side_effect=read),
                      patch.object(s, "cloudflare_source") as discovery):
                    with self.assertRaises(dns.ControllerError):
                        m.child("switch", {"number": 4})
                    discovery.assert_not_called()

    def test_bunny_start_does_not_read_cloudflare_alias_config(self):
        import apex_switch as s
        import dual_controller as cf
        with (patch.dict(os.environ, {"CLOUDFLARE_APEX_AAAA_TOKEN": "mock"}, clear=True),
              patch.object(cf.Cloudflare, "request") as request,
              patch.object(s, "bunny_state", return_value={}),
              patch.object(s.bunny_watch, "start_candidates", return_value={"A": ["1.1.1.1"]}) as discovery):
            self.assertEqual(m.child("switch", {"number": 25}), {"A": ["1.1.1.1"]})
            discovery.assert_called_once()
            request.assert_not_called()

    def test_ordinary_switch_never_invokes_managed_discovery(self):
        import apex_switch as s
        self.assertNotIn(32,s.MANAGED)

class DependencyDiagnosticTests(unittest.TestCase):
    def test_identify_unreadable_control_without_response_data(self):
        def read(token, *, issue_number, issue_id):
            return dns.MaintenanceState("unknown" if issue_number == 25 else "open","private detail")
        with patch.dict(os.environ,GITHUB_TOKEN="test"),patch.object(dns,"read_maintenance_state",read):
            with self.assertRaisesRegex(dns.ControllerError,"^Managed discovery control unavailable: #25$"):
                m.control_snapshot()
