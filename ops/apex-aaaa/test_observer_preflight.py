from unittest import TestCase
from unittest.mock import Mock
from test_warm_provider_adapters import Wire, response, BASE
from observer_preflight import verify, ReadOnly, dns, cf, DeSECA

class Observer(TestCase):
    def test_reads(self):
        wire=Wire()
        def get(method,url,**kwargs):
            self.assertEqual(method,"GET")
            if url==cf.CF_URL:
                return wire.cf_request(method,url,**kwargs)
            if url==dns.API_DOMAIN:
                return response(200,dict(name=dns.DOMAIN,published=BASE,touched=BASE))
            k="A" if url==DeSECA.rrset_url else "AAAA"
            return response(200,dict(subname="",type=k,ttl=900,touched=BASE,records=wire.ds[k]))
        session=Mock(request=Mock(side_effect=get))
        self.assertTrue(verify(dict(CLOUDFLARE_APEX_OBSERVER_TOKEN='cf',DESEC_APEX_OBSERVER_TOKEN='ds'),session).startswith('PASS'))
        self.assertEqual(session.request.call_count,4)
    def test_no_writer_fallback(self):
        s=Mock()
        with self.assertRaises(ValueError):
            verify(dict(DESEC_APEX_BULK_TOKEN='ds',CLOUDFLARE_APEX_AAAA_TOKEN='cf'),s)
        s.request.assert_not_called()
    def test_scope(self):
        s=Mock()
        for method,url,redirect in [('PATCH',cf.CF_URL,False),('GET',cf.CF_URL,True),('GET',dns.API_DOMAIN,False)]:
            with self.assertRaises(ValueError):
                ReadOnly(s,{cf.CF_URL}).request(method,url,allow_redirects=redirect,verify=True)
        s.request.assert_not_called()
