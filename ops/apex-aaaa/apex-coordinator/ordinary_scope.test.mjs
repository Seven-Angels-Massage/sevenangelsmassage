import test from 'node:test';
import assert from 'node:assert/strict';
import {providerScope} from './managed_permit.mjs';
import {ordinaryVault} from './ordinary_recovery.mjs';
import {recoveryBinding,path} from './recovery_binding.mjs';
import {blobSha,digest,domain,encode,labels,protectedA} from './native_inventory.mjs';
import {recoveryService} from './recovery_service.mjs';

const managed='104.21.11.22',extra='1.1.1.1';
const row=(content,comment)=>({content,name:domain,type:content.includes(':')?'AAAA':'A',ttl:900,proxied:false,...(comment?{comment}:{})});
const ordinary=[row('216.24.57.1'),row('2604:2dc0:100:307b::1')];
const stamp='2026-12-19T01:00:00Z';
const snapshot=paused=>({records:ordinary,version:3,retired:[],phase:paused?'paused':'active',closed_at:paused?stamp:null});
const sha=v=>blobSha(new TextEncoder().encode(encode(v)));
function sample(stop=true){
  const rows=on=>[row(protectedA),row('99.83.231.61'),row(managed,labels['4'].A),...(on?ordinary:[])];
  const mirror=on=>({A:{ttl:900,records:[extra,protectedA,'99.83.231.61',managed,...(on?[ordinary[0].content]:[])].sort()},
    AAAA:on?{ttl:900,records:[ordinary[1].content]}:null});
  const before=Object.fromEntries(rows(stop).map((r,i)=>[r.content,[String(i).repeat(32),r]]));
  const targets={cloudflare:Object.fromEntries(rows(!stop).map(r=>[r.content,r])),desec:mirror(!stop),recovery:snapshot(stop)};
  const cp={digest:'d'.repeat(64),records:ordinary.map(r=>r.content)};
  return structuredClone({ordinaryCheckpoint:cp,active:{kind:'switch',issue:'32',mode:stop?'STOP':'START',
    stages:{cloudflare:'reserved',desec:'reserved',recovery:'reserved'},plan:{ordinaryCheckpoint:cp,
    targets:{cloudflare:'a',desec:'b',recovery:cp.digest},journal:{before,initial:mirror(stop),
      targets,detail:{event_at:stamp,prior_recovery:[snapshot(!stop),'prior']}}}}});
}
test('ordinary capability must be explicit and cannot change managed, protected or foreign records',()=>{
  for(const stop of [true,false]){
    const s=sample(stop);
    assert.throws(()=>providerScope(s,false));
    providerScope(s,true);
    for(const ip of [managed,protectedA,'99.83.231.61',extra]){
      const copy=structuredClone(s),a=copy.active.plan.journal.targets.desec.A;
      a.records=a.records.filter(v=>v!==ip);
      assert.throws(()=>providerScope(copy,true));
    }
    delete s.active.plan.journal.targets.cloudflare[managed];
    assert.throws(()=>providerScope(s,true));
  }
});
test('snapshot must precede STOP and both provider receipts must precede START finalization',()=>{
  const s=sample(),a=sample(false);
  for(const stage of ['cloudflare','desec'])assert.throws(()=>providerScope(s,true,stage));
  s.active.stages.recovery='verified';
  for(const stage of ['cloudflare','desec']){
    providerScope(s,true,stage);
    assert.throws(()=>providerScope(a,true,'recovery'));
    a.active.stages[stage]='verified';
  }
  providerScope(a,true,'recovery');
});
test('ordinary Vault hides general writes and rejects wrong role, stale blob and altered target before consumption',async()=>{
  let used=0,writes=0;
  const prior=[snapshot(false),await sha(snapshot(false))],target=snapshot(true),grant='f'.repeat(64);
  const issuer={identify:async()=>grant,read:async()=>null,replace:async(g,data)=>{
    writes++;assert.equal(data.sha,prior[1]);assert.equal(g,grant);
    return {content:{path,sha:await sha(target)}};
  }};
  const kv=new Map();kv.put=kv.set;
  const rpc=ordinaryVault({issuer,storage:{kv,transactionSync:f=>f()},role:'rollback',consume:async()=>++used===1});
  const vault=recoveryBinding({APEX_ORDINARY_ADMISSION:'enabled',APEX_RECOVERY_SERVICE:rpc});
  assert.equal(vault.replace,undefined);
  const msg={grant,role:'rollback',claim:{actor:'actions',epoch:1,source:'a'.repeat(64),
    target:await digest(target),stage:'recovery'},prior,target};
  for(const edit of [{role:'enrollment'},{prior:[prior[0],'a'.repeat(40)]},{target:snapshot(false)},
    {grant:'a'.repeat(64)},{path:'other.json'}])await assert.rejects(vault.replaceClaim({...msg,...edit}));
  assert.equal(used,0);
  await vault.replaceClaim(msg);
  await assert.rejects(vault.replaceClaim(msg));
  assert.equal(writes,1);
});
test('neither installed identity accepts a substitute issuer key or attempts a request',async()=>{
  const pair=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',hash:'SHA-256',
    modulusLength:2048,publicExponent:new Uint8Array([1,0,1])},false,['sign','verify']);
  let calls=0;
  for(const role of ['enrollment','rollback'])await assert.rejects(recoveryService({role,
    key:pair.privateKey,publicKey:pair.publicKey,allowWrite:true,send:async()=>{calls++;}}));
  assert.equal(calls,0);
});
import {identifyStore} from './provider_binding.mjs';
test('ordinary broker and provider must agree on access before reserving a snapshot',async()=>{
  const proof={role:'enrollment',domain,expires:Date.now()+60000,cloudflare:'b'.repeat(64),desec:'c'.repeat(64)};
  const env={APEX_RECOVERY_ROLE:proof.role,APEX_PRIVATE_ADMISSION:'enabled',
    APEX_RECOVERY_KEY_PIN:'32ea6ba360d3234eed232dee8fb7fe618b92fa3771127921aa6cacbeb276fea2',
    APEX_PROVIDER_SERVICE:{identify:async()=>proof,read(){},dispatch(){}}};
  await identifyStore(env);
  env.APEX_ORDINARY_ADMISSION='enabled';
  await assert.rejects(identifyStore(env));
  proof.ordinary=true;
  await identifyStore(env);
  delete env.APEX_ORDINARY_ADMISSION;
  await assert.rejects(identifyStore(env));
});
