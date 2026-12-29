import {test} from 'node:test';
import {fork} from 'node:child_process';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {approvalHost,verificationHost} from './signing_hosts.mjs';
import {simulatedAccounts,random} from './account_test_fixture.mjs';
import {signingChannel} from './signing_channel.mjs';
import {accountContext,signedBytes,sha256} from './operator_handoff.mjs';
import {accessBinding,evidenceBinding} from './account_approval.mjs';

test('one role per process, no signing secrets cross either channel', {timeout:15000},async t=>{
  const {cfg,controls,verifier}=await simulatedAccounts();
  function child(role){
    const proc=fork(new URL('./signing_host_fixture.mjs',import.meta.url),[role],
      {env:{},execArgv:[],stdio:['ignore','ignore','inherit','ipc']});
    t.after(()=>{if(proc.exitCode===null)proc.kill();});
    const exit=once(proc,'exit');
    return {exit,pid:proc.pid,async call(input){
      const reply=once(proc,'message');
      proc.send(input);
      const [result]=await Promise.race([reply,exit.then(()=>{throw Error('early exit');})]);
      return result;
    }};
  }
  const a=child('approval'),b=child('verification'),init={id:cfg.objectId};
  assert.notEqual(a.pid,b.pid);
  const [owner,peer]=await Promise.all([a.call(init),b.call(init)]);
  for(const item of [owner,peer])assert.deepEqual(Object.keys(item),['pin']);
  assert.notEqual(owner.pin,peer.pin);
  verifier.approvalPin=cfg.pin=owner.pin;
  verifier.pin=peer.pin;
  cfg.bindings.APEX_OPERATOR_ACCESS_BINDING=await accessBinding(cfg);
  cfg.bindings.APEX_OPERATOR_EVIDENCE_BINDING=await evidenceBinding(verifier);
  const body=JSON.stringify({version:1,scope:'apex-a-aaaa-only',op:'enroll-actions',from:'actions',to:'actions',
    stamp:Date.now(),nonce:random().slice(0,32),manifestDigest:random()});
  let delivered;
  const pins={...cfg.bindings,APEX_OPERATOR_APPROVAL_PUBLIC_KEY:owner.pin,APEX_OPERATOR_VERIFIER_PUBLIC_KEY:peer.pin};
  const rows=new Map(),journal={transaction:fn=>fn(rowsAdapter(rows))};
  const channel=()=>signingChannel({pins,review:async()=>body,peer:{verify:p=>b.call(p)},journal,
    submit:async x=>{delivered=x;return true;}});

  assert.deepEqual(await b.call({settings:verifier,body}),{ready:true});
  const proof=await a.call({settings:cfg,controls,body});
  assert.equal(await channel().deliver({...proof,digest:random()}),false);
  assert.equal(rows.size,0);
  assert.ok(await channel().deliver(proof));
  assert.equal(await channel().deliver(proof),false);
  assert.deepEqual([...rows.values()],[{digest:proof.digest,state:'submitted'}]);
  assert.equal(delivered.body,body);
  for(const [role,pin] of [['approval',owner.pin],['verification',peer.pin]]){
    const key=await crypto.subtle.importKey('raw',Buffer.from(pin,'hex'),'Ed25519',false,['verify']);
    const message=Buffer.from(signedBytes(role,await sha256(body),accountContext(cfg.bindings)));
    assert.ok(await crypto.subtle.verify('Ed25519',key,Buffer.from(delivered[role],'hex'),message));
  }
  for(const proc of [a,b])assert.equal((await proc.exit)[0],0);
});

test('mixed bindings, installation privileges and cross-role settings rejected before key access',async()=>{
  const {cfg,verifier}=await simulatedAccounts();
  let reads=0;
  const storage={get:async()=>{reads++;}};
  const kek=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['unwrapKey']);
  const admin=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['wrapKey','unwrapKey']);
  const callback=async()=>{};
  const a={settings:cfg,kek,storage,review:callback,deliver:callback,observe:callback};
  const b={settings:verifier,kek,storage,review:callback};
  for(const [host,bindings,other] of [[approvalHost,a,verifier],[verificationHost,b,cfg]]){
    for(const extra of [{kek:admin},{storage:{...storage,put:callback}},{settings:other},
      {secondStore:storage},{settings:{...bindings.settings,bindings:{...cfg.bindings,APEX_PRIVATE_DESEC:'forbidden'}}}]){
      await assert.rejects(host({...bindings,...extra}));
    }
  }
  assert.equal(reads,0);
});

function rowsAdapter(rows){
  return {get:k=>rows.get(k),put:(k,v)=>rows.set(k,structuredClone(v))};
}
for(const fault of ['lost','drift','stale','wrong-peer','missing-peer']){
  test('coordinator holds across restart after '+fault,async()=>{
    const a=await simulatedAccounts(),stamp=Date.now();
    const body=JSON.stringify({version:1,scope:'apex-a-aaaa-only',op:'enroll-actions',from:'actions',to:'actions',
      stamp,nonce:random().slice(0,32),manifestDigest:random()});
    const envelope=await a.sign(body),digest=await sha256(body);
    const proof={role:'approval',digest,signature:envelope.approval};
    let submitted=0,lookups=0,now=stamp;
    const rows=new Map(),journal={transaction:fn=>fn(rowsAdapter(rows))};
    const launch=()=>signingChannel({pins:a.pins,clock:()=>now,journal,
      review:async()=>fault==='drift'&&lookups?body+' ':body,
      peer:{async verify(){
        lookups++;
        if(fault==='missing-peer')throw Error('disconnected');
        if(fault==='stale')now+=31000;
        return {role:'verification',digest,signature:fault==='wrong-peer'?proof.signature:envelope.verification};
      }},
      submit:async()=>{submitted++;throw Error('lost response');}});
    assert.equal(await launch().deliver(proof),false);
    now=stamp;
    assert.equal(await launch().deliver(proof),false);
    assert.equal(lookups,1);
    assert.equal(submitted,fault==='lost'?1:0);
    assert.deepEqual([...rows.values()],[{digest,state:'claimed'}]);
  });
}
