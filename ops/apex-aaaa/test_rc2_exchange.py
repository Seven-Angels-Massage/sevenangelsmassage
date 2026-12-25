"""Paired VM and private Node witness interoperability, no network or enrolled keys."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import replace
import json
from pathlib import Path
import subprocess
from threading import Barrier
from time import monotonic
from unittest import TestCase
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption

import parallel_witness as w
import rc2_readers as reader
import rc2_exchange as x
import vm_batch
from test_vm_batch import A, AAAA

NODE = """
const {rc2Run}=require('./cloud-run-witness/rc2.cjs');
const c=require('node:crypto'),input=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const caller=c.createPublicKey({format:'jwk',key:{kty:'OKP',crv:'Ed25519',x:Buffer.from(input.caller,'hex').toString('base64url')}});
const signer=c.createPrivateKey({format:'der',type:'pkcs8',key:Buffer.from(input.key,'hex')});
let calls=0,claimed=false;
const invoke=rc2Run({deployment:'run-shadow',caller,signer,
 authorize:b=>JSON.stringify(b.addresses)===JSON.stringify(input.expected) && input.mode!=='revoked',
 consume:()=>{if (claimed) return false;claimed=true;return true},
 probe:async(label,host,ip,required)=>{
  if(label!==input.label || host!=='sevenangelsmassage.com'||required!==true) throw Error();
  calls++;return {ip,passed:true,forced_http:{passed:input.mode!=='bad'}};
 }});
(async()=>{
 let data=null,replayed=false;
 try{data=await invoke(input.request);await invoke(input.request);replayed=true;}catch{}
 process.stdout.write(JSON.stringify({data,calls,replayed}));
})();
"""


def public(key):
    return key.public_key().public_bytes_raw()


class Integration(TestCase):
    def setUp(self):
        self.caller,self.vm,self.run,self.ph = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.g = w.Grant("northflank",5,"rev",4,"grant")
        self.a = w.Batch(self.g,"b"*48,"vm4","A",A)
        self.b = w.Batch(self.g,"b"*48,"vm6","AAAA",AAAA)
        self.c = replace(self.b,route="cloud-run6")
        self.pair = dict(A=A,AAAA=AAAA)
        self.enterContext(patch.object(vm_batch.os,"geteuid",return_value=10001))
        self.enterContext(patch.object(w,"no_route",return_value=False))
        self.head = self.enterContext(patch.object(vm_batch,"_head",return_value=None))
        self.mode = ""
        self.claim = Mock(side_effect=lambda *_:nullcontext(True))
        self.node_calls = []
        self.sync = None
        self.proofs = {}
        self.post = Mock(deployment="run-shadow",side_effect=self.node)
        self.prepared = vm_batch.PreparedVM()

    def node(self,raw,seconds):
        if self.sync:
            self.sync.wait()
        if self.mode=="edit":
            raw=raw.replace(b"rev",b"new")
        args = dict(request=raw.decode(),expected=list(AAAA),mode=self.mode,
                    label="cloudflare" if self.g.issue==4 else "bunny",caller=public(self.caller).hex(),
                    key=self.run.private_bytes(Encoding.DER,PrivateFormat.PKCS8,NoEncryption()).hex())
        out=json.loads(subprocess.check_output(["node","-e",NODE],cwd=Path(__file__).parent,
                      input=json.dumps(args).encode(),timeout=seconds))
        self.assertFalse(out["replayed"])
        self.node_calls.append(out["calls"])
        return (out["data"] or "{}").encode()

    def on_vm(self,batches,job,seconds):
        if self.sync:
            self.sync.wait()
        result=x.accept_vm(self.prepared,batches,job,caller=public(self.caller),
                deployment="vm-shadow",authorize=lambda a,b:a.grant==self.g and
                a.addresses==A and b.addresses==AAAA,www_ready=lambda:True,
                reserve=self.claim,sign=self.vm.sign)
        self.proofs.update(result)
        return result

    def test_real_wire_signatures_and_paired_dispatch(self):
        for owner,issue in (("actions",4),("northflank",25)):
            self.g=replace(self.g,owner=owner,issue=issue)
            self.prepared=vm_batch.PreparedVM()
            self.sync=Barrier(3,timeout=3)
            def local(batch,guard,deadline):
                self.sync.wait()
                self.local=w.Receipt(batch,tuple((ip,"pass") for ip in batch.addresses))
                return self.local
            def region(b,s):
                rows=tuple((ip,"ph-pass") for ip in b.addresses)
                self.proofs["ph"]=rows,self.ph.sign(reader.message(b,"ph",rows))
                return self.proofs["ph"]
            def send(*args):
                r=x.run_wire(self.post)(*args)
                self.proofs.update(r)
                return r
            self.proofs={}
            opts=dict(current=lambda _:self.g,
                vm=x.PairedVM("vm-shadow",public(self.vm),self.caller.sign,self.on_vm).binding,
                cloud_run=x.private_run("run-shadow",public(self.run),self.caller.sign,send),
                regional=reader.Binding("ph",public(self.ph),region))
            live=reader.compose(actor=owner,reserve=lambda *_:nullcontext(True),
                                source_ready=lambda:True,local=local,**opts)
            with patch.object(w,"cloudflare_pair",return_value=self.pair), \
                 patch.object(w,"bunny_pair",return_value=self.pair), \
                 patch.object(w.edge,"require_membership",return_value=True):
                self.assertEqual(live.qualify(self.g),self.pair)
            control={str(issue):dict(mode="START",revision="rev")}
            state=dict(owner=owner,active=None,epoch=self.g.epoch,observed=control)
            check=reader.PrivateRound(grant=self.g,request=self.local.batch.request,control=control,
                  pair=self.pair,consume=lambda *_:True,**opts)
            self.assertEqual(check.verify(state,issue,local=self.local,authenticated_actor=owner,
                                         signed=self.proofs),self.pair)
        self.assertEqual(self.node_calls,[2,2])
        self.assertEqual(self.head.call_count,16)
        self.assertEqual(self.claim.call_count,2)

    def test_holds_before_endpoint_work(self):
        for self.mode in ("edit","revoked","bad"):
            binding=x.private_run("run-shadow",public(self.run),self.caller.sign,x.run_wire(self.post))
            with self.assertRaises(w.dns.ControllerError):
                binding.exchange(self.c,3)
        self.assertEqual(self.node_calls,[0,0,2])

    def test_wrong_identity_or_expired_challenge(self):
        pair=(self.a,self.b)
        job=x.Challenge(100,200,self.caller.sign(x.payload(pair,"vm-shadow",100,200)))
        for at in (99,200):
            self.assertRaises(w.dns.ControllerError,job.verify,pair,"vm-shadow",public(self.caller),now=lambda:at)
        for name,k in (("run-shadow",self.caller),("vm-shadow",self.run)):
            self.assertRaises(InvalidSignature,job.verify,pair,name,public(k),now=lambda:101)
        self.assertRaises(w.dns.ControllerError,x.payload,(self.a,replace(self.b,request="c"*48)),"vm",100,200)

    def test_partial_or_stale_vm_pair_never_accepted(self):
        for flag in ("partial","wrong"):
            self.prepared=vm_batch.PreparedVM()
            def bad(*args):
                data=self.on_vm(*args)
                if flag=="partial":
                    del data["vm6"]
                else:
                    data["vm4"]=data["vm6"]
                return data
            pair=x.PairedVM("vm-shadow",public(self.vm),self.caller.sign,bad)
            with ThreadPoolExecutor(2) as pool:
                fs=[pool.submit(pair.exchange,b,2) for b in (self.a,self.b)]
                for f in fs:
                    self.assertRaises((w.dns.ControllerError,InvalidSignature),f.result)
            self.assertRaises(w.dns.ControllerError,pair.exchange,self.a,1)

    def test_missing_vm_leg_never_sends(self):
        send=Mock()
        pair=x.PairedVM("vm-shadow",public(self.vm),self.caller.sign,send)
        self.assertRaises(w.dns.ControllerError,pair.exchange,self.a,.01)
        self.assertRaises(w.dns.ControllerError,pair.exchange,self.b,1)
        send.assert_not_called()

    def test_legacy_health_reply_never_qualifies(self):
        post=Mock(deployment="run-shadow",return_value=b'{"passed":true}')
        r=x.private_run("run-shadow",public(self.run),self.caller.sign,x.run_wire(post))
        self.assertRaises(w.dns.ControllerError,r.exchange,self.c,2)

    def test_tagged_client_has_fixed_audience_and_no_redirect_or_fallback(self):
        from unittest.mock import MagicMock
        issue=Mock(return_value="t"*50)
        self.assertRaises(w.dns.ControllerError,x.TaggedRun,"sam-apex-ipv6-witness-prod-03",issue)
        client=x.TaggedRun("sam-apex-ipv6-witness-rc2check-t1",issue)
        with patch("httpx.stream") as post:
            reply=MagicMock(status_code=200,headers={"content-type":"application/json"})
            reply.iter_raw.return_value=[b"ok"]
            post.return_value.__enter__.return_value=reply
            self.assertEqual(client(b"{}",2),b"ok")
            issue.assert_called_once_with(x.TaggedRun.audience,2)
            self.assertEqual(post.call_args.args,("POST",x.TaggedRun.url))
            self.assertFalse(post.call_args.kwargs["trust_env"])
            self.assertFalse(post.call_args.kwargs["follow_redirects"])
            for status in (301,307,401,403,500):
                reply.status_code=status
                self.assertRaises(RuntimeError,client,b"{}",2)
            reply.status_code=200
            reply.iter_raw.return_value=[b"x"*16385]
            self.assertRaises(RuntimeError,client,b"{}",2)
            self.assertEqual(post.call_count,7)

    def test_host_rebuilds_pair_and_submits_only_verified_evidence(self):
        from rc2_host import Host
        for actor in ("actions", "northflank"):
            self.g = replace(self.g,owner=actor)
            submit = Mock(return_value=True)
            region = reader.Binding("ph", public(self.ph), Mock(side_effect=AssertionError))
            host = Host(actor=actor,current=lambda n:self.g,reserve=lambda *_:nullcontext(True),
                source_ready=lambda:True,sign=self.caller.sign,vm_deployment="vm-shadow",
                vm_key=public(self.vm),vm_send=self.on_vm,post=self.post,run_key=public(self.run),
                regional=region,submit=submit)
            def local(batch,guard,end):
                guard()
                return w.Receipt(batch,tuple((ip,"pass") for ip in batch.addresses))
            with patch("rc2_host.native",local),patch.object(w,"cloudflare_pair",return_value=self.pair):
                for _ in range(2):
                    self.prepared=vm_batch.PreparedVM()
                    self.assertEqual(host.qualify(self.g),self.pair)
                a,b=submit.call_args_list
                self.assertNotEqual(a.args[1].batch.request,b.args[1].batch.request)
                self.assertEqual(set(b.args[2]),{"vm4","vm6","cloud-run6"})
                self.prepared=vm_batch.PreparedVM()
                submit.return_value=False
                self.assertRaises(w.dns.ControllerError,host.qualify,self.g)
                self.assertRaises(w.dns.ControllerError,host.qualify,replace(self.g,epoch=6))
                self.assertEqual(submit.call_count,3)
