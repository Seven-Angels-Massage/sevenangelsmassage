"""Cold-start qualification with signed RPC, local SQL and synthetic providers."""
from copy import deepcopy
import hashlib
import hmac
import json
import secrets
import unittest
from unittest.mock import patch, MagicMock

import resident_shadow
import warm_broker_entrypoint as boot
from warm_provider_adapters import digest


class StartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        f = resident_shadow.ResidentFixture()
        cls.addClassCleanup(f.doCleanups)
        f.setUp()
        cls.state = f.rpc({"op": "status"})
        cls.cp = f.rpc({"op": "checkpoint-get"})
        cls.options = dict(actor="northflank", read_states=f.states,
                           expected_epoch=cls.state["epoch"],
                           expected_ordinary=cls.state["ordinaryCheckpoint"]["digest"])

    def simulate(self, mutate, **kwargs):
        queue = list(map(deepcopy, (self.state, self.cp, self.cp, self.state)))
        mutate(queue)
        receipt = boot.inspect_startup(lambda _: queue.pop(0), **{**self.options, **kwargs})
        self.assertEqual(queue, [])
        self.assertEqual(receipt.generation, self.cp["checkpoint"]["generation"])
        return receipt

    def test_cold_start_stays_read_only_and_checks_both_pins(self):
        key = secrets.token_hex(32)
        options = dict(self.options, origin="https://broker.example.invalid", admission_key=key,
                       expected_checkpoint=digest(self.cp["checkpoint"]))
        calls, nonces = [], set()
        def exchange(session, url, **kw):
            self.assertEqual(url, options["origin"]+"/v1/apex-private-broker")
            self.assertTrue(kw["verify"])
            self.assertFalse(kw["allow_redirects"])
            self.assertFalse(session.trust_env)
            h, body = kw["headers"], kw["data"]
            nonce = h["X-SAM-Nonce"]
            self.assertNotIn(nonce, nonces)
            nonces.add(nonce)
            msg = "\n".join(["sam-apex-writer-v1","POST","/v1/apex-private-broker","northflank",
                              h["X-SAM-Stamp"],nonce,hashlib.sha256(body).hexdigest()])
            self.assertEqual(h["X-SAM-Signature"], hmac.new(bytes.fromhex(key),msg.encode(),"sha256").hexdigest())
            payload = json.loads(body)
            self.assertEqual(set(payload), {"op"})
            calls.append(payload["op"])
            data = {"status":self.state, "checkpoint-get":self.cp}[payload["op"]]
            r = MagicMock()
            reply = r.__enter__.return_value
            reply.status_code = 200
            reply.headers = {"content-type":"application/json"}
            reply.iter_content.return_value = [json.dumps({"accepted":True,"result":data}).encode()]
            return r
        with patch("requests.Session.post", exchange):
            self.assertEqual(boot.stage_private(**options),self.simulate(lambda _:None))
            self.assertEqual(calls, ["status","checkpoint-get","checkpoint-get","status"])
            with self.assertRaises(ValueError):
                boot.stage_private(**{**options, "expected_checkpoint":"f"*64})
        self.assertEqual(boot.main(["--serve-enrolled"]),2)

    def test_transfer_or_drift_prevents_startup(self):
        for i, change in enumerate([
            lambda q:q[0].update(owner="actions"), lambda q:q[0].update(epoch=True),
            lambda q:q[0].update(active={}), lambda q:q[0].update(observed={}),
            lambda q:q[0].update(ordinaryCheckpoint=None), lambda q:q[1].update(active=True),
            lambda q:q[1].update(epoch=0), lambda q:q[1]["checkpoint"].update(generation=0),
            lambda q:q[1]["checkpoint"].update(payload={}), lambda q:q[2]["checkpoint"].update(generation=9),
            lambda q:q[3].update(owner=None), lambda q:q[3].update(epoch=500)]):
            with self.subTest(case=i), self.assertRaises(ValueError):
                self.simulate(change)
        for seq in [[30,29],[0,31]]:
            with self.assertRaises(ValueError):
                self.simulate(lambda _:None,clock=iter(seq).__next__)

    def test_stop_before_broker_wake_prevents_startup(self):
        original = self.options["read_states"]()
        for issue in (4, 25, 32):
            with self.subTest(issue=issue):
                changed = deepcopy(original)
                row = changed[issue]
                self.assertEqual(row.state, "open")
                stamp = "2030-01-01T00:00:00Z"
                changed[issue] = type(row)("closed", closed_at=stamp, updated_at=stamp)
                states = iter((original, changed))
                with self.assertRaisesRegex(ValueError, "Controller startup held"):
                    self.simulate(lambda _: None, read_states=lambda: next(states))
                self.assertIsNone(next(states, None))
