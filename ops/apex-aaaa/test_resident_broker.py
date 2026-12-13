"""No network: stream reuse, authentication and ambiguous failure isolation."""
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time
import unittest

import broker_integration_shadow as core
import resident_shadow
from resident_broker import REQUEST_LIMIT


class ResidentBrokerTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        keys = {key: secrets.token_hex(32) for key in core.KEYS}
        self.co = resident_shadow.ResidentCoordinator(Path(directory.name) / 'coordinator.db', keys)
        self.addCleanup(self.co.transport.close)

    def test_same_child_signed_calls_replay_and_input_limit(self):
        transport = self.co.transport
        pid = transport.process.pid
        self.assertTrue(self.co.call('inspect')['accepted'])
        self.assertFalse(self.co.call('inspect', key=secrets.token_hex(32))['accepted'])
        now = self.co.now()
        body = core.raw({'stamp': now, 'nonce': secrets.token_hex(16), 'run': self.co.run,
                         'case': self.co.case, 'op': 'inspect', 'data': None})
        frame = {'now': now, 'expires': int(time.time()*1000) + 15*60*1000,
                 'envelope': {'body': body, 'signature': core.mac(self.co.keys['SHADOW_BROKER_KEY'],
                              'sam-private-broker-network-v1\n'+body)}}
        self.assertTrue(transport.exchange(frame)['accepted'])
        self.assertFalse(transport.exchange(frame)['accepted'])
        with self.assertRaises(ValueError):
            transport.exchange({'data': 'x' * REQUEST_LIMIT})
        self.assertTrue(self.co.call('inspect')['accepted'])
        self.assertEqual(transport.requests, 5)
        self.assertEqual(transport.process.pid, pid)

    def test_dead_child_and_invalid_frame_never_reconnect_or_retry(self):
        transport = self.co.transport
        self.assertTrue(self.co.call('inspect')['accepted'])
        pid = transport.process.pid
        # The invalid frame must terminate this isolated server. Subsequent
        # exchanges cannot start a replacement process after an uncertain outcome.
        with self.assertRaises(RuntimeError):
            transport.exchange({'bad': True})
        self.assertFalse(transport.alive())
        with self.assertRaises(RuntimeError):
            self.co.call('inspect')
        self.assertEqual(transport.process.pid, pid)
        self.assertEqual(transport.requests, 1)


if __name__ == '__main__':
    unittest.main()
