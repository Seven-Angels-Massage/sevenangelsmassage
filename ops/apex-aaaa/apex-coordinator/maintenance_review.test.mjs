import test from 'node:test';
import assert from 'node:assert/strict';
import pack from '../cloud-run-witness/pack.cjs';
import {digest} from './native_inventory.mjs';
import {observerIdentity} from './observer_runtime.mjs';
import {maintenancePlan,reviewMaintenance,inspectEnrollment,inspectObserver} from './maintenance_review.mjs';

const identity=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
const {x,y}=await crypto.subtle.exportKey('jwk',identity.publicKey);
const profile={observer:'1'.repeat(64),witness:'2'.repeat(64),authority:2,
  jwk:{kty:'EC',crv:'P-256',x,y,kid:'example',alg:'ES256',use:'sig'},
  deployment:{resolver:'3'.repeat(64),revision:'a'.repeat(40),release:'sam-apex-ipv6-witness-prod-03',version:1}};
const input={revision:'b'.repeat(40),profile,source:pack.bundle()};
const review=await maintenancePlan(input),{plan}=review;
const future=JSON.parse(plan.observer.APEX_WITNESS_PROFILE);
const id={equals:x=>x===id,toString:()=>'4'.repeat(64)};
test('one reviewed revision, separate role pins, no default traffic or minimum scale',async()=>{
  const result=await reviewMaintenance(input,plan,review.digest);
  assert.equal(result.installed,false);
  assert.notEqual(plan.enrollment.APEX_RECOVERY_KEY_PIN,plan.rollback.APEX_RECOVERY_KEY_PIN);
  assert.equal(plan.witness.traffic[plan.witness.release],0);
  assert.deepEqual(plan.witness.instances,{min:0,max:2});
  assert.deepEqual(plan.witness.service,{min:0,max:2});
  for(const change of [
    p=>p.witness.instances.max=1,p=>p.witness.service.max=1,p=>p.witness.service.min=1,
    p=>p.witness.concurrency=2,p=>p.witness.traffic[p.witness.release]=1,
    p=>p.regional.APEX_REVIEWED_REVISION=profile.deployment.revision,
    p=>p.observer.APEX_WITNESS_PROFILE=JSON.stringify(profile),
    p=>p.rollback=p.enrollment,p=>p.enrollment.APEX_PRIVATE_ADMISSION='enabled'
  ]){
    const copy=structuredClone(plan);change(copy);
    await assert.rejects(reviewMaintenance(input,copy,review.digest));
  }
  await assert.rejects(maintenancePlan({...input,source:input.source+' '}));
  assert.equal(profile.deployment.release,'sam-apex-ipv6-witness-prod-03');
});
test('inspection requires the intended object, independent history pin and physical emptiness',async()=>{
  const storage={kv:{list:()=>[]},sql:{exec:()=>({toArray:()=>[]})},getAlarm:async()=>null};
  const env={...plan.enrollment,APEX_PRIVATE_BROKER:{idFromName:()=>id},APEX_OPERATOR_OBJECT_ID:String(id)};
  const check=async(history,pin,overrides={},fields={})=>inspectEnrollment({id,storage:{...storage,...overrides}},
    {...env,...fields},{profile:future,readHistory:async()=>history,historyPin:pin});
  const first=await digest([]);
  const old=[{version:1,release:profile.deployment.release,witness:profile.witness}];
  assert.equal((await check([],first)).installed,false);
  await assert.rejects(check([],await digest(old)));
  await assert.rejects(check(old,await digest(old)));
  await assert.rejects(check(undefined,first));
  await assert.rejects(check([],first,{}, {APEX_OPERATOR_OBJECT_ID:'5'.repeat(64)}));
  for(const failure of [{getAlarm:async()=>1},{kv:{list:()=>['any']}},{sql:{exec:()=>({toArray:()=>['schema']})}}])
    await assert.rejects(check([],first,failure));
});
test('observer upgrade reads existing replay entries and never prepares a replacement',async()=>{
  const store=new Map(),ctx={id,storage:{kv:{get:k=>store.get(k)},getAlarm:async()=>null}};
  const next={...plan.observer,APEX_OBSERVER_STORE:{idFromName:()=>id},
    APEX_REGIONAL_STORE:{idFromName:()=>profile.deployment.resolver},
    APEX_REQUEST_PUBLIC_KEY:'5'.repeat(64),APEX_AUDIT_PUBLIC_KEY:'6'.repeat(64)};
  const old={...next,APEX_WITNESS_PROFILE:JSON.stringify(profile),APEX_REVIEWED_REVISION:profile.deployment.revision};
  const pin=await observerIdentity(ctx,old),claims={last:10,entries:[{nonce:'a'.repeat(64),until:30010}]};
  store.set('observer-installation-v2',pin);store.set('observer-claims-v1',claims);
  const before=structuredClone(store);
  const result=await inspectObserver(ctx,old,next,pin);
  assert.equal(result.replayDigest,await digest(claims));
  assert.deepEqual(store,before);
  await assert.rejects(inspectObserver(ctx,old,{...next,APEX_AUDIT_PUBLIC_KEY:'7'.repeat(64)},pin));
  store.delete('observer-claims-v1');
  await assert.rejects(inspectObserver(ctx,old,next,pin));
});
