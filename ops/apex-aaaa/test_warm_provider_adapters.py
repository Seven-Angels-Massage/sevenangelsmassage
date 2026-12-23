"""Real scoped API client classes against isolated HTTP and coordinator fixtures."""
import atexit
import base64
from copy import deepcopy
import json
from pathlib import Path
import subprocess
from threading import Barrier, Lock
from unittest import TestCase
from unittest.mock import Mock

import requests

import controller as dns
from desec_bulk_transport import BulkTransport
from dual_controller import Cloudflare
import ordinary_apex as ordinary
import ordinary_state
import test_apex_switch as fixtures
from warm_provider_adapters import Providers, Reserved, checkpoint

BASE = "2026-12-13T00:00:00Z"
STOP = "2026-12-13T00:00:01Z"
START = "2026-12-13T00:00:02Z"
SCRIPT = Path(__file__).parent / "apex-coordinator/state.mjs"

# Keep the JS interpreter warm while preserving the JSON boundary. Each
# invocation supplies all state. No DNS or coordinator state lives in Node.
_node_lock = Lock()
_node = None

@atexit.register
def _close_node():
    if _node is not None:
        _node.stdin.close()
        _node.wait()
        _node.stdout.close()


def _transition(state, actor, command):
    global _node
    with _node_lock:
        if _node is None:
            program = """
import {createInterface} from 'node:readline';
import {initialState, transition} from %s;
for await (const line of createInterface({input:process.stdin})) {
    const {state,actor,command}=JSON.parse(line);
    try { console.log(JSON.stringify(transition(state??initialState(),actor,command))); }
    catch { console.log('null'); }
}
""" % json.dumps(SCRIPT.resolve().as_uri())
            _node = subprocess.Popen(["node","--input-type=module","-e",program],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        print(json.dumps({"state":state,"actor":actor,"command":command}), file=_node.stdin, flush=True)
        return json.loads(_node.stdout.readline())


class LocalCoordinator:
    """Exact JS transition code; no network and no claim of real DO persistence."""
    def __init__(self, controls, cp):
        self.state = None
        self.lock = Lock()
        self.call("operator", {"op":"activate", "epoch":0, "owner":"actions",
                               "control":controls, "ordinaryCheckpoint":cp, "evidence":"a"*64})

    def call(self, actor, command):
        with self.lock:
            result = _transition(self.state, actor, command)
            if result is None:
                raise dns.ControllerError("Fixture coordinator rejected command")
            self.state = result["state"]
            return result["result"]

    def rpc(self, cmd):
        return self.call("actions", cmd)


def response(status, payload=None):
    r = Mock(status_code=status, headers={})
    r.json.return_value = deepcopy(payload)
    return r


class Wire:
    def __init__(self):
        cf, ds, journal = fixtures.SwitchTests().configured()
        self.cf = cf
        self.ds = {k: list(v.current.records) for k,v in ds.items()}
        self.store = ordinary_state.initial(journal["records"])
        self.calls = []
        self.fail = None
        self.barrier = None

    def cf_request(self, method, url, **kw):
        if method == "GET":
            rows = self.cf.list_name(dns.DOMAIN)
            return response(200, {"success":True,"result":rows,"result_info":{
                "total_pages":1,"total_count":len(rows),"page":1,"count":len(rows)}})
        self.calls.append("cloudflare")
        for item in kw["json"].get("deletes", []):
            del self.cf.rows[item["id"]]
        for item in kw["json"].get("posts", []):
            identifier = f"{max([int(k,16) for k in self.cf.rows] + [100])+1:032x}"
            self.cf.rows[identifier] = deepcopy(item)
        return response(200, {"success":True})

    def ds_request(self, method, url, **kw):
        if method == "GET":
            return response(200, [{"domain":dns.DOMAIN,"subname":"","type":k,
                                   "ttl":900,"touched":BASE,"records":v}
                                  for k,v in self.ds.items() if v])
        self.calls.append("desec")
        if self.barrier: self.barrier.wait(5)
        for item in kw["json"]:
            self.ds[item["type"]] = item["records"]
        if self.fail == "desec": raise requests.Timeout("fixture ambiguous")
        return response(204)

    def storage_request(self, method, url, **kw):
        if method == "GET":
            if self.fail == "storage": return response(503)
            data = ordinary_state.encode(self.store)
            return response(200,{"type":"file","encoding":"base64","sha":ordinary_state.blob_sha(data),
                                 "content":base64.b64encode(data).decode()})
        self.calls.append("recovery")
        if self.barrier: self.barrier.wait(5)
        assert kw["json"]["sha"] == ordinary_state.blob_sha(ordinary_state.encode(self.store))
        self.store = ordinary_state.decode(base64.b64decode(kw["json"]["content"]))
        return response(200)


class AdaptersTests(TestCase):
    def setUp(self):
        self.wire = Wire()
        self.controls = {str(k):{"mode":"START","revision":BASE} for k in (4,25,32)}
        self.coordinator = LocalCoordinator(self.controls, checkpoint(self.wire.store))
        self.provider = Providers(
            Cloudflare("fixture", session=Mock(request=Mock(side_effect=self.wire.cf_request)), read_attempts=1),
            BulkTransport("fixture", Mock(request=Mock(side_effect=self.wire.ds_request)), requests.RequestException),
            ordinary_state.Store(Mock(request=Mock(side_effect=self.wire.storage_request)), "fixture"))
        self.runner = Reserved(self.coordinator.rpc, lambda: deepcopy(self.controls), self.provider)

    def test_noop_uses_exact_guard_snapshot_without_more_reads(self):
        before = self.provider.source()
        target = {ip:row for ip,(_,row) in before.items()}
        plan = Mock(cloudflare_target=target, cloudflare_batch={})
        self.provider.source = Mock(side_effect=AssertionError("duplicate Cloudflare read"))
        self.assertEqual(self.provider.cloudflare(before, plan, lambda: deepcopy(before)), target)
        changed = deepcopy(before)
        ip = next(iter(changed))
        changed[ip] = (f"{int(before[ip][0],16) ^ 1:032x}", target[ip])
        with self.assertRaises(dns.ControllerError):
            self.provider.cloudflare(before, plan, lambda: changed)
        self.assertEqual(self.wire.calls, [])

    def modify_ordinary(self):
        self.wire.cf.rows = {k:v for k,v in self.wire.cf.rows.items()
                             if v["content"] != fixtures.SwitchTests.ordinary_a}
        self.wire.cf.rows["f"*32] = fixtures.row("8.8.8.8", "manual")

    def test_normal_real_transports_parallel_and_exact_reduction(self):
        self.modify_ordinary()
        self.wire.barrier = Barrier(2)
        outcomes, complete = self.runner.ordinary_normal()
        self.assertTrue(complete, outcomes)
        self.assertCountEqual(self.wire.calls, ["recovery","desec"])
        self.assertNotIn(fixtures.SwitchTests.ordinary_a, self.wire.ds["A"])
        self.assertIn("8.8.8.8", self.wire.ds["A"])
        self.assertIn("1.1.1.1", self.wire.ds["A"])
        self.assertIn(ordinary.NETLIFY_ADDRESS, self.wire.ds["A"])
        self.assertEqual(self.coordinator.state["ordinaryCheckpoint"], checkpoint(self.wire.store))
        self.assertIn(fixtures.SwitchTests.ordinary_a,
                      self.coordinator.state["last"]["plan"]["journal"]["detail"]["retired"])

    def test_storage_unavailable_does_not_block_desec(self):
        self.modify_ordinary()
        self.wire.fail = "storage"
        result, complete = self.runner.ordinary_normal()
        self.assertFalse(complete)
        self.assertEqual(result, {"recovery":"unconfirmed","desec":"verified"})
        self.assertEqual(self.wire.calls, ["desec"])
        self.assertIsNotNone(self.coordinator.state["active"])

    def test_ambiguous_desec_never_retried_even_if_write_applied(self):
        self.modify_ordinary()
        self.wire.fail = "desec"
        result, complete = self.runner.ordinary_normal()
        self.assertFalse(complete)
        self.assertEqual(result, {"recovery":"verified","desec":"unconfirmed"})
        self.assertEqual(self.wire.calls.count("desec"), 1)
        self.assertIn(fixtures.SwitchTests.ordinary_a, self.coordinator.state["ordinaryCheckpoint"]["records"])
        with self.assertRaises(dns.ControllerError):
            self.runner.ordinary_normal()

    def test_all_six_switches_keep_order_and_restore(self):
        original = {k:row for k,(_,row) in self.provider.source().items()}
        for number in (32,4,25):
            self.wire.calls.clear()
            self.controls[str(number)] = {"mode":"STOP","revision":STOP}
            result, complete = self.runner.switch(number, dns.MaintenanceState("closed",closed_at=STOP,updated_at=STOP))
            self.assertTrue(complete, result)
            if number == 32:
                self.assertEqual(self.wire.calls[0], "recovery")
                self.assertEqual(self.wire.store["phase"],"paused")
            else:
                self.assertCountEqual(self.wire.calls, ["cloudflare","desec"])
            self.wire.calls.clear()
            self.controls[str(number)] = {"mode":"START","revision":START}
            desired = {4:fixtures.SwitchTests.cf,25:fixtures.SwitchTests.bunny}.get(number)
            result, complete = self.runner.switch(number, dns.MaintenanceState("open",updated_at=START),desired=desired)
            self.assertTrue(complete, result)
            if number == 32:
                self.assertEqual(self.wire.calls[-1], "recovery")
                self.assertEqual(self.wire.store["phase"],"active")
            else:
                self.assertCountEqual(self.wire.calls, ["cloudflare","desec"])
            self.assertEqual({k:row for k,(_,row) in self.provider.source().items()}, original)

    def test_stop_storage_failure_blocks_both_provider_writes(self):
        self.wire.fail = "storage"
        self.controls["32"] = {"mode":"STOP","revision":STOP}
        with self.assertRaises(dns.ControllerError):
            self.runner.switch(32,dns.MaintenanceState("closed",closed_at=STOP,updated_at=STOP))
        self.assertEqual(self.wire.calls, [])

    def test_secondary_not_admitted(self):
        self.modify_ordinary()
        runner = Reserved(lambda cmd:self.coordinator.call("northflank",cmd),
                          lambda: deepcopy(self.controls), self.provider)
        with self.assertRaises(dns.ControllerError):
            runner.ordinary_normal()
        self.assertEqual(self.wire.calls, [])

    def test_unchanged_normal_tick_avoids_all_mutations(self):
        self.provider.bulk.snapshot_pair = Mock(side_effect=AssertionError("idle deSEC read"))
        result, complete = self.runner.ordinary_normal()
        self.assertTrue(complete, result)
        self.assertEqual(result, {"desec":"standby"})
        self.provider.bulk.snapshot_pair.assert_not_called()
        self.assertEqual(self.wire.calls, [])

    def test_issue_change_during_write_prevents_completion(self):
        self.modify_ordinary()
        actual = self.wire.ds_request
        def supersede(method, url, **kw):
            response = actual(method, url, **kw)
            if method == "PATCH":
                self.controls["32"] = {"mode":"STOP","revision":STOP}
            return response
        self.provider.bulk._session.request.side_effect = supersede
        result, complete = self.runner.ordinary_normal()
        self.assertFalse(complete)
        self.assertIsNotNone(self.coordinator.state["active"])
        self.assertEqual(self.coordinator.state["observed"]["32"]["mode"],"STOP")
