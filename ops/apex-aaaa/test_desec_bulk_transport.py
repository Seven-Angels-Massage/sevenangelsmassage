import unittest
from unittest.mock import Mock
from desec_bulk_transport import BulkTransport, BulkAPIError
from desec_atomic import BULK_URL, AtomicUpdateError

class TransportTests(unittest.TestCase):
    def setUp(self):
        self.session=Mock(); self.session.request.return_value.status_code=204
        self.api=BulkTransport('fake-test-token',self.session,OSError)
        self.payload=[{'subname':'','type':'A','records':['75.2.60.5', '99.83.231.61'],'ttl':900},{'subname':'','type':'AAAA','records':[]}]
    def test_bulk(self):
        self.api.request('PATCH',BULK_URL,self.payload)
        self.session.request.assert_called_once()
        self.assertFalse(self.session.request.call_args.kwargs['allow_redirects'])
    def test_scope(self):
        self.payload[0]['subname']='www'
        with self.assertRaises(AtomicUpdateError): self.api.request('PATCH',BULK_URL,self.payload)
        self.session.request.assert_not_called()
    def test_protected(self):
        self.payload[0]['records']=['192.0.2.1']
        with self.assertRaises(AtomicUpdateError): self.api.request('PATCH',BULK_URL,self.payload)
        self.session.request.assert_not_called()
    def test_uncertain(self):
        self.session.request.side_effect=OSError('private')
        with self.assertRaises(BulkAPIError) as e: self.api.request('PATCH',BULK_URL,self.payload)
        self.assertTrue(e.exception.uncertain); self.session.request.assert_called_once()
    def test_denied(self):
        self.session.request.return_value.status_code=403
        with self.assertRaises(BulkAPIError) as e: self.api.request('PATCH',BULK_URL,self.payload)
        self.assertFalse(e.exception.uncertain); self.session.request.assert_called_once()

    def test_combined_read_and_absence(self):
        import controller as c
        row = {"type":"A","domain":c.DOMAIN,"subname":"","ttl":900,
               "records":["75.2.60.5", "99.83.231.61"],"touched":"2026-12-12T00:00:00Z"}
        r = self.session.request.return_value
        r.status_code=200; r.headers={}; r.json.return_value=[row]
        self.assertEqual(self.api.snapshot_pair(), {"A": c.Snapshot(("75.2.60.5", "99.83.231.61",),900,row["touched"]), "AAAA": None})
        self.session.request.assert_called_once()
        self.assertEqual(self.session.request.call_args.kwargs["params"], {"subname":""})

    def test_combined_read_rejects_partial_or_wrong_inventory(self):
        import controller as c
        row = {"type":"A","domain":c.DOMAIN,"subname":"","ttl":900,
               "records":["75.2.60.5", "99.83.231.61"],"touched":"2026-12-12T00:00:00Z"}
        r = self.session.request.return_value
        r.status_code=200
        for headers, rows in (({"Link":"next"}, [row]), ({}, [row,row]), ({}, [{**row,"subname":"www"}]),
                              ({}, [{**row,"domain":"example.org"}]), ({}, [{**row,"touched":None}]),
                              ({}, [{**row,"ttl":0}]), ({}, [{**row,"records":[]}])):
            with self.subTest(headers=headers, rows=rows):
                r.headers=headers; r.json.return_value=rows
                with self.assertRaises(c.ControllerError): self.api.snapshot_pair()
