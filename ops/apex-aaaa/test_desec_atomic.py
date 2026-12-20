import unittest
from dataclasses import dataclass
from unittest.mock import Mock
from desec_atomic import apply_atomic, AtomicUpdateError, BULK_URL

@dataclass(frozen=True)
class Snapshot:
    records: tuple
    ttl: int = 900
    touched: str = 'initial'

class ApiError(Exception):
    def __init__(self, uncertain):
        self.uncertain = uncertain

class AtomicTests(unittest.TestCase):
    def setUp(self):
        self.initial = {'A': Snapshot(('192.0.2.1', '75.2.60.5', '99.83.231.61')), 'AAAA': Snapshot(('2001:db8::1',))}
        self.live = self.initial.copy()
        self.targets = {'A': ('192.0.2.2', '75.2.60.5', '99.83.231.61'), 'AAAA': ('2001:db8::2',)}
        self.guard = Mock(return_value=True)
        self.request = Mock(side_effect=self.write)
    def write(self, method, url, payload):
        for item in payload:
            self.live[item['type']] = Snapshot(tuple(item['records'])) if item['records'] else None
    def apply(self):
        return apply_atomic(request=self.request, bulk_url=getattr(self, 'url', BULK_URL), readers={k:lambda k=k:self.live[k] for k in self.live}, initial=self.initial, targets=self.targets, ttl=getattr(self, 'ttl', 900), api_error=ApiError, guard=self.guard, wait=getattr(self, "wait", lambda _: None), retry_current=getattr(self, "retry_current", False), settlement_guard=getattr(self, "settlement_guard", None))
    def test_two_families_one_request(self):
        self.assertTrue(self.apply())
        self.request.assert_called_once()
        self.assertEqual(len(self.request.call_args.args[2]),2)
    def test_noop(self):
        self.targets = {k:v.records for k,v in self.initial.items()}
        self.assertFalse(self.apply()); self.request.assert_not_called()
    def test_delete(self):
        self.targets['AAAA']=()
        self.assertTrue(self.apply()); self.assertIsNone(self.live['AAAA'])
        self.assertNotIn('ttl',self.request.call_args.args[2][1])
    def test_revision_conflict(self):
        self.live['A']=Snapshot(('192.0.2.3',))
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_not_called()
    def test_stale_control(self):
        self.guard.side_effect=[True,False]
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_not_called()
    def test_uncertain_applied(self):
        def ambiguous(*args):
            self.write(*args); raise ApiError(True)
        self.request.side_effect=ambiguous
        self.assertTrue(self.apply()); self.request.assert_called_once()
    def test_uncertain_not_applied(self):
        self.request.side_effect=ApiError(True)
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_called_once()
    def test_current_intent_uncertain_write_retries_once(self):
        self.retry_current = True
        self.request.side_effect = [ApiError(True), None]
        def recover(*args):
            if self.request.call_count == 1:
                raise ApiError(True)
            self.write(*args)
        self.request.side_effect = recover
        self.assertTrue(self.apply())
        self.assertEqual(self.request.call_count, 2)
        self.assertEqual(self.request.call_args_list[0], self.request.call_args_list[1])

    def test_current_intent_retry_rejects_source_drift(self):
        self.retry_current = True
        def drift(*args):
            self.live['A'] = Snapshot(('75.2.60.5', '99.83.231.61','192.0.2.99'))
            raise ApiError(True)
        self.request.side_effect = drift
        with self.assertRaises(AtomicUpdateError):
            self.apply()
        self.request.assert_called_once()

    def test_current_intent_retry_rejects_supersession(self):
        self.retry_current = True
        self.guard.side_effect = [True, True, False]
        self.request.side_effect = ApiError(True)
        with self.assertRaises(AtomicUpdateError):
            self.apply()
        self.request.assert_called_once()

    def test_uncertain_request_yields_to_other_group_stop_before_delayed_readback(self):
        self.retry_current = True
        self.request.side_effect = ApiError(True)
        self.wait = Mock()
        self.settlement_guard = Mock(side_effect=AtomicUpdateError("STOP pending"))
        with self.assertRaisesRegex(AtomicUpdateError, "STOP pending"):
            self.apply()
        self.request.assert_called_once()
        self.wait.assert_not_called()

    def test_accepted_ambiguous_bulk_cannot_claim_success_after_supersession(self):
        def applied(*args):
            self.write(*args)
            raise ApiError(True)
        self.request.side_effect = applied
        self.settlement_guard = Mock(side_effect=[None, AtomicUpdateError("STOP pending")])
        self.wait = Mock()
        with self.assertRaisesRegex(AtomicUpdateError, "STOP pending"):
            self.apply()
        self.request.assert_called_once()
        self.wait.assert_not_called()
        self.assertEqual(self.settlement_guard.call_count, 2)

    def test_healthy_atomic_write_has_no_exceptional_guard(self):
        self.settlement_guard = Mock()
        self.wait = Mock()
        self.assertTrue(self.apply())
        self.settlement_guard.assert_not_called()
        self.wait.assert_not_called()
        self.assertEqual(self.guard.call_count, 2)

    def test_rejected(self):
        self.request.side_effect=ApiError(False)
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_called_once()
    def test_partial_readback(self):
        self.request.side_effect=lambda m,u,p:self.write(m,u,p[:1])
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_called_once()
    def test_wrong_family(self):
        self.targets['A']=('2001:db8::2',)
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_not_called()

    def test_wrong_endpoint(self):
        self.url = 'https://desec.io/api/v1/domains/other.example/rrsets/'
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_not_called()
    def test_protected_address(self):
        self.targets['A'] = ('192.0.2.2',)
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_not_called()
    def test_wrong_ttl(self):
        self.ttl = 60
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_not_called()
    def test_invalid_address(self):
        self.targets['AAAA'] = ('invalid',)
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_not_called()
    def test_scoped_address(self):
        self.targets['AAAA'] = ('fe80::1%eth0',)
        with self.assertRaises(AtomicUpdateError): self.apply()
        self.request.assert_not_called()
    def test_large_rrsets(self):
        self.targets['AAAA'] = tuple(f'2001:db8::{i:x}' for i in range(65))
        self.targets['A'] = ('75.2.60.5', '99.83.231.61',) + tuple(f'192.0.2.{i}' for i in range(1,65))
        self.assertTrue(self.apply())
        self.assertEqual([len(x['records']) for x in self.request.call_args.args[2]], [66,65])
    def test_unfamiliar_prefixes(self):
        self.targets = {'A': ('75.2.60.5', '99.83.231.61', '203.0.113.250'), 'AAAA': ('2001:db8:abcd::1234', 'fd00::1')}
        self.assertTrue(self.apply())
    def test_equivalent_ipv6_spelling(self):
        self.targets['AAAA'] = ('2001:0db8:0000:0000:0000:0000:0000:0001',)
        self.targets['A'] = self.initial['A'].records
        self.assertFalse(self.apply())
        self.request.assert_not_called()
    def test_single_family(self):
        self.targets['A'] = self.initial['A'].records
        self.assertTrue(self.apply())
        self.assertEqual([x['type'] for x in self.request.call_args.args[2]], ['AAAA'])

if __name__ == '__main__': unittest.main()
