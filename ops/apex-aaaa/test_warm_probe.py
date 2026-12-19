"""Real Linux subprocess / parent IPC / STOP-priority tests, no provider calls."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event, Thread, Lock
from time import monotonic, sleep
from unittest import TestCase, main
from unittest.mock import Mock, patch
from tempfile import TemporaryDirectory
from uuid import uuid4
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys

# Mounted test file in the otherwise credential-free runtime container.
if Path("/controller/warm_probe.py").is_file():
    sys.path.insert(0, "/controller")
import controller as dns
import ipv6_witness
import warm_probe as probe
import warm_runtime
import warm_service
import warm_shadow


def fixture_child(fd):
    """Same framed wire protocol with a deliberately slow read-only workload."""
    with socket.socket(fileno=fd) as conn, conn.makefile("rwb") as stream:
        os.set_inheritable(fd, False)
        if os.environ.pop("APEX_IMPORT_ACK", "") == "1":
            conn.sendall(b"!")
        spec = probe.read_frame(stream)
        payload = spec["payload"]
        assert not any(k in os.environ for k in
                   ("SAM_APEX_CF_TOKEN", "SAM_APEX_COORDINATOR_HMAC", "GITHUB_TOKEN"))
        if spec["task"] in probe.BUDGETED:
            stream.write(probe.frame({"reserve": payload.get("count", 4)}))
            stream.flush()
            allowed = probe.read_frame(stream)["reserved"]
            if not allowed:
                stream.write(probe.frame({"result": {"denied": True}}))
                stream.flush()
                return
        if payload.get("block"):
            # A descendant ignores TERM; the process-group cleanup must kill it.
            descendant = subprocess.Popen([sys.executable, "-c",
              "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(60)"])
            Path(payload["marker"]).write_text(str(descendant.pid))
            sleep(60)
        stream.write(probe.frame({"result": {"A": ["192.0.2.1"], "AAAA": ["2001:db8::1"]}}))
        stream.flush()


def until(fn, seconds=20):
    deadline = monotonic() + seconds
    while monotonic() < deadline:
        if fn():
            return True
        sleep(.025)
    return bool(fn())


def alive(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1]
        return stat.split()[0] != "Z"
    except (FileNotFoundError, ProcessLookupError):
        # Linux procfs may race process exit between open and read.
        return False


class ProbeTests(TestCase):
    def setUp(self):
        self.control = {"4": {"mode": "START", "revision": "1"},
                        "25": {"mode": "START", "revision": "1"},
                        "32": {"mode": "START", "revision": "1"}}
        self.command = [sys.executable, "-u", str(Path(__file__).resolve()), "--child"]
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.mark = Path(self.tmp.name) / "descendant"
        self.env = {**os.environ, "SAM_APEX_CF_TOKEN": "fixture-only",
                    "SAM_APEX_COORDINATOR_HMAC": "fixture-only", "GITHUB_TOKEN": "fixture-only"}
        self.supervisor = probe.Supervisor(lambda: deepcopy(self.control), self.env,
                                           command=self.command, interval=.5, poll=.05)
        self.addCleanup(self.supervisor.close)

    def block(self, task, reserve=None):
        result = []
        def run():
            try:
                result.append(self.supervisor.run(task, {"block": True, "marker": str(self.mark)},
                        control=deepcopy(self.control), reserve_probe=reserve))
            except Exception as exc:
                result.append(exc)
        thread = Thread(target=run, daemon=True)
        thread.start()
        self.assertTrue(until(self.mark.exists), "child did not enter probe")
        return result, thread, int(self.mark.read_text())

    def test_child_success_and_stripped_environment(self):
        result = self.supervisor.run("cf-start", {}, control=self.control)
        self.assertEqual(set(result), {"A", "AAAA"})
        env = probe.child_env({**self.env, ipv6_witness.RUNTIME: ipv6_witness.NF_RUNTIME,
                               ipv6_witness.NF_TOKEN_FILE: "/fixture", ipv6_witness.ENABLE: "true"}, "cf-start")
        self.assertNotIn("SAM_APEX_CF_TOKEN", env)
        # A fixture GITHUB_TOKEN is not a writable identity, but is stripped.
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("SAM_APEX_COORDINATOR_HMAC", env)

    def test_clean_one_shots_have_no_input_before_control_guard(self):
        s = self.supervisor
        s.prewarm()
        a, b = (s.idle[k][1] for k in ("cf-start", "bunny-start"))
        self.assertNotEqual(a.pid, b.pid)
        with self.assertRaises(probe.Superseded):
            s.run("cf-start", {}, control={})
        self.assertIsNone(a.poll())
        with patch.object(s, "_spawn", side_effect=AssertionError("cold launch")):
            self.assertIn("A", s.run("cf-start", {}, control=self.control))
            spent = []
            self.assertIn("AAAA", s.run("bunny-start", {}, control=self.control,
                          reserve_probe=lambda n: spent.append(n) or True))
            self.assertEqual(spent, [4])
        self.assertEqual((a.poll(), b.poll()), (0, 0))
        s.close()
        self.assertFalse(s.refill)
        self.assertFalse(s.idle)

    def test_lost_slot_rearms_without_polling_or_reusing_dead_child(self):
        s = self.supervisor
        s.read_controls = lambda: self.fail("read while idle")
        self.assertFalse(s.hot_ready())
        s.ensure_hot()
        s.ensure_hot()
        self.assertTrue(s.hot_ready())
        old = s.idle["bunny-start"][1]
        other = s.idle["cf-start"][1]
        old.terminate()
        old.wait(timeout=5)
        self.assertFalse(s.hot_ready())
        s.maintain_hot()
        self.assertTrue(until(s.hot_ready,60))
        self.assertIs(other,s.idle["cf-start"][1])
        self.assertNotEqual(old.pid,s.idle["bunny-start"][1].pid)
        s.close()
        self.assertFalse(s.hot_ready())

    def test_real_preload_and_shutdown_without_sampling(self):
        s = probe.Supervisor(lambda: self.fail("unexpected read"), self.env)
        self.addCleanup(s.close)
        s.prewarm()
        children = [slot[1] for slot in s.idle.values()]
        self.assertEqual(len(children), 2)
        s.close()
        self.assertTrue(all(child.poll() is not None for child in children))

    def test_wake_cancels_group_and_descendant_without_refund(self):
        spent = []
        result, thread, pid = self.block("bunny-start", lambda n: spent.append(n) or True)
        self.assertEqual(spent, [4])
        self.control["25"] = {"mode": "STOP", "revision": "2"}
        started = monotonic()
        self.supervisor.wake()
        thread.join(8)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(result[0], probe.Superseded)
        self.assertTrue(until(lambda: not alive(pid), 3))
        self.assertEqual(spent, [4])
        print("CANCEL_BUNNY_S", round(monotonic()-started, 3), flush=True)
        # The supervisor can immediately qualify another child.
        self.assertEqual(set(self.supervisor.run("A", {}, control=self.control)), {"A", "AAAA"})

    def test_lost_webhook_fallback_detects_change(self):
        result, thread, pid = self.block("AAAA")
        started = monotonic()
        self.control["32"] = {"mode": "STOP", "revision": "2"}
        thread.join(8)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(result[0], probe.Superseded)
        self.assertTrue(until(lambda: not alive(pid), 3))
        print("CANCEL_FALLBACK_S", round(monotonic()-started, 3), flush=True)

    def test_hint_without_trusted_change_does_not_cancel(self):
        result, thread, pid = self.block("A")
        self.supervisor.wake()
        sleep(.25)
        self.assertTrue(thread.is_alive())
        self.supervisor.close()
        thread.join(8)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(result[0], dns.ControllerError)
        self.assertNotIsInstance(result[0], probe.Superseded)
        self.assertTrue(until(lambda: not alive(pid), 3))

    def test_denied_budget_and_invalid_count(self):
        self.assertEqual(self.supervisor.run("bunny", {}, control=self.control,
                            reserve_probe=lambda n: False), {"denied": True})
        reserve = Mock(return_value=True)
        with self.assertRaises(dns.ControllerError):
            self.supervisor.run("bunny", {"count": 2}, control=self.control, reserve_probe=reserve)
        reserve.assert_not_called()

    def test_stale_control_at_launch_does_not_spawn(self):
        stale = deepcopy(self.control)
        self.control["25"]["mode"] = "STOP"
        with patch("warm_probe.subprocess.Popen") as launch:
            with self.assertRaises(probe.Superseded):
                self.supervisor.run("cf-start", {}, control=stale)
            launch.assert_not_called()

    def test_real_dispatch_passes_parent_budget_and_no_provider_token(self):
        reserve = Mock(return_value=True)
        with patch("apex_switch.candidates", return_value={"A": []}) as start:
            probe.dispatch("bunny-start", {"checkpoint": {}}, reserve)
        start.assert_called_once_with(25, token="", bunny_checkpoint={}, reserve_probe=reserve)
        with patch("apex_switch.cloudflare_start_discover", return_value={}) as cf, \
             patch("ipv6_witness.start_if_enabled", return_value=None):
            probe.dispatch("cf-start", {"checkpoint": {"A": {}, "AAAA": {}}}, None)
        cf.assert_called_once_with({"A": {}, "AAAA": {}}, witness=None)

    def test_service_stop_priority_same_pid_and_no_stale_start(self):
        stamp = lambda dt: dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        base = datetime.now(timezone.utc) - timedelta(seconds=10)
        first, second, third = (stamp(base + timedelta(seconds=i)) for i in range(3))
        desired = {str(n): {"mode": "START", "revision": first} for n in (4, 25, 32)}
        applied = deepcopy(desired)
        applied["4"] = {"mode": "STOP", "revision": first}
        desired["4"]["revision"] = second
        writes, calls = [], []
        lock = Lock()
        status = {"owner": "northflank", "epoch": 1, "active": None}
        def controls():
            with lock: return deepcopy(desired)
        def states():
            return {int(n): dns.MaintenanceState("closed" if v["mode"] == "STOP" else "open",
                    closed_at=v["revision"] if v["mode"] == "STOP" else None,
                    updated_at=v["revision"]) for n,v in controls().items()}
        def rpc(command):
            with lock:
                if command["op"] == "status":
                    return {**status, "applied": deepcopy(applied)}
                assert command["op"] == "observe"
                return {}
        def switch(number, state, **kwargs):
            with lock:
                writes.append((number, desired[str(number)]["mode"]))
                applied[str(number)] = deepcopy(desired[str(number)])
                status["epoch"] += 1
            return {}, True
        reserved = Mock(switch=Mock(side_effect=switch))
        supervisor = probe.Supervisor(controls, self.env, command=self.command, interval=5, poll=.05)
        def discover(number, control):
            calls.append(number)
            # First START stalls; retry is eligible only after separate STOP.
            options = {"block": True, "marker": str(self.mark)} if len(calls) == 1 else {}
            return supervisor.run("cf-start", options, control=control)
        runtime = warm_runtime.Runtime(actor="northflank", rpc=rpc, read_states=states,
                      reserved=reserved, discover_managed=None, managed_history=lambda n: (),
                      controlled_discover=discover)
        reporter=Mock()
        reporter.switch.pending.return_value=[]
        reporter.drain.return_value=(0,())
        reporter.deliver_switch_page.return_value=0
        secret=b"fixture secret"*4
        service=warm_service.Service(runtime, reporter, rpc=rpc, actor="northflank",
                    secret=secret, probes=supervisor)
        self.addCleanup(service.close)
        service.start()
        self.assertTrue(until(self.mark.exists))
        with lock: desired["32"]={"mode":"STOP","revision":third}
        body=json.dumps({"repository":{"full_name":warm_shadow.REPOSITORY,"id":warm_shadow.REPOSITORY_ID},
                 "action":"closed","issue":{"number":32,"id":warm_shadow.ISSUES[32],
                     "state":"closed","closed_at":third,"updated_at":third}}).encode()
        headers={"X-Hub-Signature-256":"sha256="+hmac.new(secret,body,hashlib.sha256).hexdigest(),
                 "X-GitHub-Event":"issues","X-GitHub-Delivery":str(uuid4())}
        began=monotonic()
        self.assertEqual(service.admit(headers,body),204)
        self.assertTrue(until(lambda:len(writes)>=2))
        self.assertEqual(writes,[(32,"STOP"),(4,"START")])
        self.assertEqual(calls,[4,4])
        self.assertTrue(service.alive())
        self.assertFalse(service.stop.is_set())
        print("STOP_THEN_FRESH_START_S",round(monotonic()-began,3),flush=True)

    def test_active_uncertain_write_never_enters_probe(self):
        reserved=Mock()
        read=Mock(return_value={n:dns.MaintenanceState("open",updated_at="2026-12-13T01:00:00Z")
                               for n in (4,25,32)})
        discover=Mock()
        runtime=warm_runtime.Runtime(actor="northflank",rpc=Mock(return_value={"owner":"northflank","active":{"uncertain":True}}),
                      read_states=read,reserved=reserved,discover_managed=None,
                      managed_history=Mock(),controlled_discover=discover)
        self.assertEqual(runtime.tick().status,"held-unsettled")
        discover.assert_not_called()
        reserved.switch.assert_not_called()


if __name__ == "__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--child":
        fixture_child(int(sys.argv[2]))
    else:
        main()
