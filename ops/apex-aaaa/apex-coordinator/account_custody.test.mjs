import {test} from 'node:test';
import assert from 'node:assert/strict';
import {installRole,ownerSession,verificationSession} from './account_custody.mjs';
import {simulatedAccounts,inputs,random} from './account_test_fixture.mjs';
import {accessBinding,evidenceBinding} from './account_approval.mjs';
import {pairApprovals} from './account_pair.mjs';
import {signedBytes,accountContext,sha256} from './operator_handoff.mjs';

import {installWrapped,openWrapped,wrappedOwnerSession,wrappedVerificationSession} from './wrapped_custody.mjs';
const wrappingKey=()=>crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['wrapKey','unwrapKey']);

function store(map=new Map(),alarm=null){
  return {map,get:async k=>structuredClone(map.get(k)),transaction:async fn=>{
    const staged=structuredClone(map);
    await fn({list:async()=>staged,getAlarm:async()=>alarm,put:async(k,v)=>staged.set(k,structuredClone(v))});
    for(const [k,v] of staged)map.set(k,v);
  }};
}
async function setup(sealed=false){
  const f=await simulatedAccounts();
  const {cfg,verifier}=f;
  const a=store(),b=store();
  const create=sealed?installWrapped:installRole;
  const one=await wrappingKey(),two=await wrappingKey();
  verifier.approvalPin=cfg.pin=await create(a,'approval',cfg.objectId,one);
  verifier.pin=await create(b,'verification',cfg.objectId,two);
  cfg.bindings.APEX_OPERATOR_ACCESS_BINDING=await accessBinding(cfg);
  cfg.bindings.APEX_OPERATOR_EVIDENCE_BINDING=await evidenceBinding(verifier);
  return {...f,a,b,one,two};
}
test('no overwrite, pending alarm, unexpected data, missing key or swapped role',async()=>{
  const {a,b,cfg,verifier}=await setup();
  await assert.rejects(installRole(a,'approval',cfg.objectId));
  await assert.rejects(installRole(store(new Map(),1),'approval',cfg.objectId));
  await assert.rejects(installRole(store(new Map([['other',1]])),'verification',cfg.objectId));
  await assert.rejects(installRole(store(),'controller',cfg.objectId));
  await assert.rejects(ownerSession(store(),cfg,{}));
  await assert.rejects(ownerSession(b,cfg,{}));
  await assert.rejects(verificationSession(a,verifier,{}));
  const row=[...a.map.values()][0];
  await assert.rejects(crypto.subtle.exportKey('pkcs8',row.handle));
  row.handle=[...b.map.values()][0].handle;
  await assert.rejects(ownerSession(a,cfg,{review:async()=>{},observe:async()=>{}}));
});
for(const sealed of [false,true])test('reopened independent role stores require Access and fresh matching evidence, wrapped='+sealed,async()=>{
  const {a,b,cfg,verifier,ctx,observe,one,two}=await setup(sealed);
  const owner=sealed?wrappedOwnerSession:ownerSession,verifierHost=sealed?wrappedVerificationSession:verificationSession;
  const body=JSON.stringify({version:1,scope:'apex-a-aaaa-only',op:'enroll-actions',from:'actions',to:'actions',
    stamp:Date.now(),nonce:random().slice(0,32),manifestDigest:random()});
  const proof=accepted=>verifierHost(store(structuredClone(b.map)),verifier,
    {kek:two,review:async()=>({body,source:verifier.source,accepted})});
  let result;
  const pair=await pairApprovals(body,async envelope=>{result=envelope;return true;});
  const flow=await owner(store(structuredClone(a.map)),cfg,{kek:one,observe,review:async()=>body,
    deliver:async owner=>{
      await assert.rejects((await proof(false))(owner));
      const verify=await proof(true),other=await verify(owner);
      await assert.rejects(verify(owner));
      return await pair.approval(owner)&&await pair.verification(other);
    }});
  const origin=cfg.origin;
  const login=await flow(new Request(origin),ctx);
  const cookie=login.headers.get('Set-Cookie').split(';')[0];
  const post=(path,fields)=>flow(new Request(origin+path,{method:'POST',headers:{origin,cookie},
    body:new URLSearchParams(fields)}),ctx);
  const preview=await post('/preview',inputs(await login.text()));
  const confirmed=await post('/confirm',{...inputs(await preview.text()),decision:'approve'});
  assert.equal(confirmed.status,200);
  assert.equal(result.body,body);
  for(const [role,pin] of [['approval',cfg.pin],['verification',verifier.pin]]){
    const key=await crypto.subtle.importKey('raw',Buffer.from(pin,'hex'),'Ed25519',false,['verify']);
    const data=signedBytes(role,await sha256(body),accountContext(cfg.bindings));
    assert.ok(await crypto.subtle.verify('Ed25519',key,Buffer.from(result[role],'hex'),Buffer.from(data)));
  }
});

test('wrapped key storage rejects wrong identity, changed ciphertext and key replacement',async()=>{
  const {a,cfg,one,two}=await setup(true);
  const read=(store,key)=>openWrapped(store,'approval',cfg.objectId,cfg.pin,key);
  const key=await read(a,one);
  assert.equal(key.extractable,false);
  await assert.rejects(crypto.subtle.exportKey('pkcs8',key));
  await assert.rejects(read(a,two));
  await assert.rejects(installWrapped(a,'approval',cfg.objectId,one));
  await assert.rejects(openWrapped(a,'verification',cfg.objectId,cfg.pin,one));
  await assert.rejects(openWrapped(a,'approval',random(),cfg.pin,one));
  await assert.rejects(openWrapped(a,'approval',cfg.objectId,random(),one));
  for(const field of ['data','iv']){
    const copy=store(structuredClone(a.map)),row=[...copy.map.values()][0];
    assert.equal(Object.hasOwn(row,'handle'),false);
    if(field==='data')new Uint8Array(row.data)[1]^=1;
    else row.iv[1]^=1;
    await assert.rejects(read(copy,one));
  }
});

test('wrapped install withholds the pin if the saved row is unreadable and never overwrites it',async()=>{
  const id=random(),key=await wrappingKey(),a=store();
  const corrupt={...a,get:async k=>({...await a.get(k),pin:random()})};
  await assert.rejects(installWrapped(corrupt,'approval',id,key));
  assert.equal(a.map.size,1);
  await assert.rejects(installWrapped(a,'approval',id,key));
  await assert.rejects(installWrapped(store(new Map(),1),'verification',id,key));
});
test('reject decrypt-capable and exportable handles before reading either store',async()=>{
  for(const [extractable,usages] of [[true,['wrapKey','unwrapKey']],[false,['wrapKey','unwrapKey','decrypt']]]){
    const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},extractable,usages);
    const a=store();
    await assert.rejects(installWrapped(a,'approval',random(),key));
    let read=false;
    await assert.rejects(openWrapped({async get(){read=true;}},'verification',random(),random(),key));
    assert.equal(read,false);
    assert.equal(a.map.size,0);
  }
});
