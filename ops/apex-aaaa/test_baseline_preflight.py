from unittest import TestCase

import baseline_preflight
import warm_checkpoint as w


def example():
    control = {i:dict(mode='STOP', revision='2026-01-01T00:00:00Z') for i in ('4','25','32')}
    domain = 'sevenangelsmassage.com'
    return dict(control=control,
                saved=dict(version=3, phase='paused', closed_at=control['32']['revision'],
                           records=[], retired=[]),
                cloudflare=[dict(id='1'*32, name=domain, type='A', content='75.2.60.5', ttl=900, proxied=False),
                            dict(id='2'*32, name=domain, type='A', content='99.83.231.61',
                                 ttl=900, proxied=False)],
                desec=[dict(domain=domain, subname='', type='A', records=['75.2.60.5','99.83.231.61'],
                            ttl=900, touched='2026-01-01T00:00:00Z')],
                payload=dict(A=w.apex_ipv4.empty(), AAAA=w.reconcile_state.empty(),
                             bunny=w.bunny_watch.empty(), alerts=[]))


class Preflight(TestCase):
    def test_paused_no_ipv6(self):
        m = baseline_preflight.prepare(example())
        self.assertEqual(m['ordinaryCheckpoint'],dict(records=[],digest=m['baselines']['recovery']))
        self.assertEqual(len(m['seedDigest']),64)

    def test_active_drift(self):
        x = example()
        x['control']['32']['mode']='START'
        with self.assertRaises(ValueError):
            baseline_preflight.prepare(x)

    def test_malformed_managed_state(self):
        x = example()
        x['payload']['bunny']['eligibility_version']=99
        with self.assertRaises(w.dns.ControllerError):
            baseline_preflight.prepare(x)

    def test_private_history_cross_runtime(self):
        at=1797123200000
        minutes={str(at//60000-i): (150 if i==12 else 0) for i in range(64)}
        history=dict(scope='globalping-all-reservations-v1',receipt='a'*64,at=at,minutes=minutes)
        x=example()
        def prepare():
            return baseline_preflight.prepare(x,history=history,drained=at-1,now=at+20)
        self.assertEqual(prepare()['probeHistory'],history)
        self.assertNotIn('probeHistory',baseline_preflight.prepare(x))
        x['payload']['bunny']['probe_minutes']={str(at//60000-12):151}
        with self.assertRaises(ValueError):
            prepare()
        x['payload']['bunny']['probe_minutes']={}
        del minutes[str(at//60000-63)]
        with self.assertRaises(ValueError):
            prepare()
