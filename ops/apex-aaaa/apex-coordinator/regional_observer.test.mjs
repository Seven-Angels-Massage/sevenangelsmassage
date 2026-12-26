import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes,sign} from 'node:crypto';
import {mountedWitness} from '../cloud-run-witness/probe.cjs';
import {digest} from './native_inventory.mjs';
import {regionalHost,regionalName,regionalResolver} from './regional_observer.mjs';
import {rotationReview} from './regional_enrollment.mjs';

const random=()=>randomBytes(32).toString('hex');
const deployment={resolver:random(),revision:random().slice(0,40),version:3,release:'sam-apex-ipv6-witness-current'};
const signal=new AbortController().signal;
const answers={A:['104.21.65.87'],AAAA:['2606:4700::1']};
function fixture(){
  const calls=[],requests=[];
  let now=10000;
  const clock=()=>now,id={equals:x=>x===id,toString:()=>deployment.resolver};
  const store={idFromName:n=>{assert.equal(n,regionalName);return id;},
    get(obj,options){
      assert.equal(obj,id);assert.deepEqual(options,{locationHint:'enam'});
      return {lookup(q){requests.push(q);return Promise.resolve({ ...q,finished:now,answers:structuredClone(answers)});}};
    }};
  const env={APEX_REGIONAL_STORE:store,APEX_REVIEWED_REVISION:deployment.revision};
  const send=async(url,{body,redirect,method})=>{
    calls.push(url);
    assert.equal(method,'POST');assert.equal(redirect,'manual');
    const k=body.at(-14);
    const data=k===1?[104,21,65,87]:[38,6,71,0,...Array(11).fill(0),1];
    const bytes=Uint8Array.from([...body.slice(0,2),128,0,0,1,0,1,0,0,0,0,...body.slice(12,-11),
      192,12,0,k,0,1,0,0,0,60,0,data.length,...data]);
    return new Response(bytes,{headers:{'content-type':'application/dns-message'}});
  };
  return {env,store,id,clock,calls,requests,send,tick:ms=>now+=ms};
}
test('private resolver sends exactly six fixed DNS questions and has no caller-selected targets',async()=>{
  const {env,id,store,send,clock,calls}=fixture();
  const rpc=regionalHost({id},env,{send,clock});
  const original=store.get;
  store.get=(...args)=>{original(...args);return rpc;};
  const resolve=regionalResolver(env,deployment,clock);
  assert.deepEqual(await resolve(signal),answers);
  const servers=['dns.google','dns.quad9.net','dns.opendns.com'].map(x=>'https://'+x+'/dns-query');
  assert.deepEqual(calls,[...servers,...servers]);
  await assert.rejects(rpc.lookup({url:'https://example.invalid/'}));
  assert.equal(calls.length,6);
  assert.throws(()=>regionalHost({id},{...env,EXTRA:random()}));
  assert.throws(()=>regionalHost({id:{equals:()=>false}},env));
  for(const field of ['resolver','revision'])assert.throws(()=>regionalResolver(env,{...deployment,[field]:random().slice(0,deployment[field].length)}));
});
for(const [fault,change] of [
  ['nonce',r=>r.nonce=random()],['object',r=>r.identity.object=random()],
  ['placement',r=>r.identity.hint='weur'],['revision',r=>r.identity.revision='2'.repeat(40)],
  ['future',r=>r.finished++],['expired',(r,f)=>f.tick(8000)],['extra',r=>r.url=''],
  ['missing family',r=>delete r.answers.AAAA],['private',r=>r.answers.A=['10.0.0.1']],
  ['duplicate',r=>r.answers.A.push(r.answers.A[0])],['unavailable',()=>{throw Error();}]
]){
  test('no regional fallback on '+fault,async()=>{
    const f=fixture(),get=f.store.get;
    f.store.get=(...args)=>({async lookup(q){const r=await get(...args).lookup(q);change(r,f);return r;}});
    await assert.rejects(regionalResolver(f.env,deployment,f.clock)(signal));
    assert.equal(f.requests.length,1);
  });
}
test('regional requests are fresh and cancellation cannot initiate another lookup',async()=>{
  const f=fixture(),resolve=regionalResolver(f.env,deployment,f.clock);
  await resolve(signal);await resolve(signal);
  assert.notEqual(f.requests[0].nonce,f.requests[1].nonce);
  await assert.rejects(resolve(AbortSignal.abort()));
  f.store.get=()=>({lookup:()=>new Promise(()=>{})});
  const controller=new AbortController(),pending=resolve(controller.signal);
  controller.abort();await assert.rejects(pending);
  assert.equal(f.requests.length,2);
});

function mounted(){
  const observer=generateKeyPairSync('ed25519'),key=generateKeyPairSync('ed25519');
  const pin=k=>Buffer.from(k.publicKey.export({format:'jwk'}).x,'base64url').toString('hex');
  const der=key.privateKey.export({format:'der',type:'pkcs8'});
  const env={SAM_OBSERVER_PIN:pin(observer),SAM_WITNESS_PIN:pin(key),SAM_WITNESS_VERSION:'3',
    SAM_DUAL_WITNESS:'enabled',SAM_AUTHORITY_DNS:'enabled',K_SERVICE:'sam-apex-ipv6-witness',K_REVISION:deployment.release};
  return {observer,env,der};
}
test('numeric key mount clears bytes and refuses legacy unsigned-authority mode',async()=>{
  const {env,der,observer}=mounted();
  const witness=mountedWitness(env,path=>{assert.equal(path,'/var/run/sam-witness/3');return der;});
  assert.ok(der.every(x=>x===0));
  const body=JSON.stringify({request:random(),at:Date.now()});
  const signature=sign(null,Buffer.from('sam-apex-witness-request-v1\n'+body),observer.privateKey).toString('hex');
  await assert.rejects(witness({body,signature}));
});
for(const [name,patch] of [
  ['alias',{SAM_WITNESS_VERSION:'latest'}],['path',{SAM_WITNESS_VERSION:'../3'}],
  ['raw key',{SAM_WITNESS_PKCS8:random()}],['ambient grant',{OTHER_TOKEN:random()}],
  ['other service',{K_SERVICE:'other'}],['downgrade',{SAM_AUTHORITY_DNS:'disabled'}],
  ['broker',{APEX_PRIVATE_DESEC:random()}],['wrong pin',{SAM_WITNESS_PIN:random()}]
]){
  test('mounted witness rejects '+name,()=>{
    const {env,der}=mounted();
    let loaded=false;
    assert.throws(()=>mountedWitness({...env,...patch},()=>{loaded=true;return der;}),/^Error: witness configuration held$/);
    if(loaded)assert.ok(der.every(x=>x===0));
    assert.equal(loaded,name==='wrong pin');
  });
}
test('failed volume read is redacted and trailing private material is erased on failure',()=>{
  const {env,der}=mounted();
  assert.throws(()=>mountedWitness(env,()=>{throw Error(random());}),/^Error: witness configuration held$/);
  const mixed=Buffer.concat([der,der]);
  assert.throws(()=>mountedWitness(env,()=>mixed));
  assert.ok(mixed.every(x=>x===0));
});
test('rotation accepts explicit first use, the exact current key and a strictly newer independent replacement',async()=>{
  const witness=random(),profile={deployment,witness};
  const prior=[1,2].map(version=>({version,witness:random(),release:deployment.release+version}));
  const current={witness,release:deployment.release,version:3};
  const history=[...prior,current];
  assert.equal(await rotationReview([],await digest([]),profile),await digest([current]));
  assert.equal(await rotationReview(prior,await digest(prior),profile),await digest(history));
  assert.equal(await rotationReview(history,await digest(history),profile),await digest(history));
  for(const change of [{version:1},{version:2},{witness:prior[0].witness},
    {witness:prior[1].witness},{release:prior[0].release},{version:0}]){
    const {witness,...d}={...deployment,witness:profile.witness,...change};
    await assert.rejects(rotationReview(prior,await digest(prior),{deployment:d,witness}));
  }
  await assert.rejects(rotationReview([],await digest(prior),profile));
  const reverse=prior.slice().reverse();
  await assert.rejects(rotationReview(reverse,await digest(reverse),profile));
  assert.equal(prior.length,2);
});
