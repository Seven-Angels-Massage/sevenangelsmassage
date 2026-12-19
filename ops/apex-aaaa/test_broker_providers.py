from copy import deepcopy
from unittest import TestCase
from unittest.mock import Mock
import controller as dns
import broker_providers as bp
import test_warm_provider_adapters as fixture
from broker_private_plan import PrivatePlanner
from warm_broker import Capture
from warm_provider_adapters import digest

class PrivateWire(TestCase):
    def setUp(self):
        f=self.f=fixture.AdaptersTests()
        f.setUp()
        self.creds={s:"fixture-"+s for s in bp.STAGES}
        self.ids={s:digest(s) for s in bp.STAGES}
        self.ack=Mock(return_value=True)
        self.sessions=[Mock(request=Mock(side_effect=fn)) for fn in
                 (f.wire.cf_request,f.wire.ds_request,f.wire.storage_request)]
        self.options=dict(attest=lambda s,v:digest(s),enrolled=lambda:self.ids,
                          acknowledge=self.ack,session_factory=Mock(side_effect=self.sessions))
        self.p=bp.bind(self.creds,**self.options)
        f.controls['32']=dict(mode='STOP',revision=fixture.STOP)
        state=dns.MaintenanceState('closed',closed_at=fixture.STOP,updated_at=fixture.STOP)
        def plan(cls,providers):
            return cls(f.coordinator.rpc,lambda:deepcopy(f.controls),providers).switch(32,state)
        self.r=plan(Capture,f.provider)
        self.private=plan(PrivatePlanner,self.p)

    def send(self,s):
        p=self.r['plan']
        c=dict(actor='actions',epoch=self.r['epoch']+1,source=p['source'],stage=s,target=p['targets'][s])
        return self.private.execute(c,owner='actions',reservation=self.r,guard=lambda c:True)

    def test_exact_real_adapters_on_mock_http(self):
        for stage in ('recovery','cloudflare','desec'):
            self.send(stage)
            claim,grant=self.ack.call_args.args
            self.assertEqual(grant,self.ids[stage])
            self.assertEqual(claim,dict(actor="actions",epoch=self.r["epoch"]+1,
                             source=self.r["plan"]["source"],stage=stage,target=self.r["plan"]["targets"][stage]))
        self.assertEqual(self.f.wire.calls,['recovery','cloudflare','desec'])
        for s,session in zip(bp.STAGES,self.sessions):
            self.assertFalse(session.trust_env)
            for call in session.request.call_args_list:
                self.assertFalse(call.kwargs['allow_redirects'])
                self.assertTrue(call.kwargs['verify'])
                self.assertEqual(call.kwargs['headers']['Authorization'].split()[1],self.creds[s])

    def test_isolated_recovery_credentials_and_ref(self):
        self.send('recovery')
        requests = self.sessions[2].request.call_args_list
        self.assertIn('PUT',[call.args[0] for call in requests])
        for call in requests:
            self.assertEqual(call.args[1],
                'https://api.github.com/repos/Seven-Angels-Massage/sam-apex-recovery/contents/ordinary-apex-state.json')
            self.assertEqual(call.kwargs['params'] if call.args[0]=='GET' else
                             {'ref':call.kwargs['json']['branch']}, {'ref':'main'})
        with self.assertRaises(dns.ControllerError):
            self.p.store.session.request('GET',bp.recovery.URL,allow_redirects=False,verify=True)

    def test_unavailable_recovery_never_uses_legacy_store(self):
        self.f.wire.fail='storage'
        self.sessions[2].request.reset_mock()
        with self.assertRaises(dns.ControllerError):
            self.send('recovery')
        self.sessions[2].request.assert_called_once()
        self.assertEqual(self.sessions[2].request.call_args.args,('GET',bp.scope.BrokerInventory.url))
        self.ack.assert_not_called()

    def test_drift(self):
        self.ids['cloudflare']=digest('other')
        with self.assertRaises(dns.ControllerError):self.send('recovery')
        self.assertFalse(self.f.wire.calls)

    def test_bad_credentials(self):
        for values in ({},dict.fromkeys(bp.STAGES,'same'),dict(self.creds,extra='value')):
            with self.assertRaises(dns.ControllerError):bp.bind(values,**self.options)

    def test_lost_ack_never_retries(self):
        self.ack.return_value=False
        for _ in range(2):
            with self.assertRaises(dns.ControllerError):self.send('recovery')
        self.assertEqual(self.f.wire.calls,['recovery'])

    def test_uncertain_write_never_acknowledged(self):
        self.f.wire.fail='desec'
        for _ in range(2):
            with self.assertRaises(dns.ControllerError):self.send('desec')
        self.ack.assert_not_called()
        self.assertEqual(self.f.wire.calls,['desec'])

    def test_private_normal_parallel_and_reduction(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        f=self.f
        f.controls["32"]=dict(mode="START",revision=fixture.BASE)
        f.modify_ordinary()
        self.r=Capture(f.coordinator.rpc,lambda:deepcopy(f.controls),f.provider).ordinary_normal()
        self.private=PrivatePlanner(f.coordinator.rpc,lambda:deepcopy(f.controls),self.p).ordinary_normal()
        f.wire.barrier=Barrier(2)
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(self.send,("recovery","desec")))
        self.assertCountEqual(f.wire.calls,["desec","recovery"])
        self.assertIn("8.8.8.8",f.wire.ds["A"])
        self.assertNotIn(fixture.fixtures.SwitchTests.ordinary_a,f.wire.ds["A"])

    def test_six_independent_plans_restore_both_providers(self):
        from concurrent.futures import ThreadPoolExecutor
        f=self.f
        rpc=f.coordinator.rpc
        before=bp.live_view(f.provider.source()),bp.pair(f.provider.bulk.snapshot_pair())
        for number in (32,4,25):
            for mode,stamp in (("STOP",fixture.STOP),("START",fixture.START)):
                f.controls[str(number)]=dict(mode=mode,revision=stamp)
                state=(dns.MaintenanceState("closed",closed_at=stamp,updated_at=stamp)
                       if mode=="STOP" else dns.MaintenanceState("open",updated_at=stamp))
                desired={4:fixture.fixtures.SwitchTests.cf,25:fixture.fixtures.SwitchTests.bunny}.get(number)
                def make(cls,providers):
                    return cls(rpc,lambda:deepcopy(f.controls),providers).switch(number,state,
                                    desired=desired if mode=="START" else None)
                self.r=make(Capture,f.provider)
                self.private=make(PrivatePlanner,self.p)
                rpc({"op":"observe","control":f.controls})
                epoch=rpc(self.r)["epoch"]
                request=dict(epoch=epoch,source=self.r["plan"]["source"])
                def step(stage):
                    cmd=dict(request,stage=stage)
                    self.assertTrue(rpc(dict(cmd,op="begin-stage"))["admitted"])
                    claim=dict(cmd,actor="actions",target=self.r["plan"]["targets"][stage])
                    value=self.private.execute(claim,owner="actions",reservation=self.r,
                            guard=lambda c:rpc(dict(cmd,op="guard"))["admitted"])
                    rpc(dict(cmd,op="receipt",readback=value))
                if number==32:
                    if mode=="STOP":step("recovery")
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        list(pool.map(step,("cloudflare","desec")))
                    if mode=="START":step("recovery")
                else:
                    step("cloudflare")
                    step("desec")
                rpc(dict(request,op="complete"))
            self.assertEqual((bp.live_view(f.provider.source()),bp.pair(f.provider.bulk.snapshot_pair())),before)
