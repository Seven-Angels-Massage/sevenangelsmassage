import {test} from 'node:test';
import assert from 'node:assert/strict';
import {installRole,ownerSession,verificationSession} from './account_custody.mjs';
import {simulatedAccounts,inputs,random} from './account_test_fixture.mjs';
import {accessBinding,evidenceBinding} from './account_approval.mjs';
import {pairApprovals} from './account_pair.mjs';
import {signedBytes,accountContext,sha256} from './operator_handoff.mjs';

function store(map=new Map(),alarm=null){
  return {map,get:async k=>structuredClone(map.get(k)),transaction:async fn=>{
    const staged=structuredClone(map);
    await fn({list:async()=>staged,getAlarm:async()=>alarm,put:async(k,v)=>staged.set(k,structuredClone(v))});
    for(const [k,v] of staged)map.set(k,v);
  }};
}
async function setup(){
  const f=await simulatedAccounts();
  const {cfg,verifier}=f;
  const a=store(),b=store();
  verifier.approvalPin=cfg.pin=await installRole(a,'approval',cfg.objectId);
  verifier.pin=await installRole(b,'verification',cfg.objectId);
  cfg.bindings.APEX_OPERATOR_ACCESS_BINDING=await accessBinding(cfg);
  cfg.bindings.APEX_OPERATOR_EVIDENCE_BINDING=await evidenceBinding(verifier);
  return {...f,a,b};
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
test('reopened independent role stores require Access and fresh matching evidence',async()=>{
  const {a,b,cfg,verifier,ctx,observe}=await setup();
  const body=JSON.stringify({version:1,scope:'apex-a-aaaa-only',op:'enroll-actions',from:'actions',to:'actions',
    stamp:Date.now(),nonce:random().slice(0,32),manifestDigest:random()});
  const proof=accepted=>verificationSession(store(structuredClone(b.map)),verifier,
    {review:async()=>({body,source:verifier.source,accepted})});
  let result;
  const pair=await pairApprovals(body,async envelope=>{result=envelope;return true;});
  const flow=await ownerSession(store(structuredClone(a.map)),cfg,{observe,review:async()=>body,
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
