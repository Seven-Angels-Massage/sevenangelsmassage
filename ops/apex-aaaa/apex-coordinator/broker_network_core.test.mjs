import test from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import {authenticate,invoke,invokeResident,gateway} from './broker_network_core.mjs';
const env={APEX_ADMISSION_ACTIONS_KEY:'a'.repeat(64),APEX_ADMISSION_NORTHFLANK_KEY:'b'.repeat(64),
 APEX_OPERATOR_APPROVAL_PUBLIC_KEY:'c'.repeat(64),APEX_OPERATOR_VERIFIER_PUBLIC_KEY:'d'.repeat(64),SHADOW_BROKER_KEY:'e'.repeat(64),
 SHADOW_RUN:'1'.repeat(32),SHADOW_EXPIRES:String(Date.now()+600000)};
const cryptoNonce=()=>crypto.randomUUID().replaceAll('-','');
function sign(op,data,overrides={},key=env.SHADOW_BROKER_KEY){
  const body=JSON.stringify({stamp:Date.now(),nonce:cryptoNonce(),run:env.SHADOW_RUN,case:'switches',op,data,...overrides});
  return {body,signature:createHmac('sha256',Buffer.from(key,'hex')).update('sam-private-broker-network-v1\n'+body).digest('hex')};
}
function storage(){
  const db=new Map();return {kv:{get:k=>structuredClone(db.get(k)),put:(k,v)=>db.set(k,structuredClone(v))},transactionSync:fn=>fn()};
}
const control=Object.fromEntries(['4','25','32'].map(n=>[n,{mode:'START',revision:'2000-01-01T00:00:01Z'}]));
const cp={digest:'f'.repeat(64),records:[]};
test('private run, case, expiry, separate key and freshness',async()=>{
  assert.ok(await authenticate(sign('inspect',null),env));
  for(const x of [sign('inspect',null,{case:'production'}),sign('inspect',null,{run:'2'.repeat(32)}),sign('inspect',null,{stamp:Date.now()-31000}),sign('inspect',null,{},env.APEX_ADMISSION_ACTIONS_KEY)])assert.equal(await authenticate(x,env),null);
  assert.equal(await authenticate(sign('inspect',null),{...env,SHADOW_EXPIRES:String(Date.now()-1)}),null);
});
test('persistent nonce and enrollment across a new instance, fixed budget',async()=>{
 const s=storage();const go=(x,id='first')=>invoke(s,env,x,id,()=>{throw Error('restart')});
 const e=sign('inspect',null);assert.equal((await go(e)).accepted,true);
 assert.equal((await go(e,'second')).accepted,false);
 const a=await go(sign('bootstrap',{control,ordinaryCheckpoint:cp}));assert.equal(a.accepted,true);
 assert.equal(a.state.owner,'actions');
 assert.equal((await go(sign('bootstrap',{control,ordinaryCheckpoint:cp}))).accepted,false);
 assert.deepEqual((await go(sign('inspect',null),'second')).state,a.state);
 await assert.rejects(go(sign('restart',null)));
 assert.deepEqual((await go(sign('inspect',null),'third')).state,a.state);
});
test('gate authenticates before routing and selects only run-bound synthetic object',async()=>{
 const called=[];const e={...env,SHADOW_LOCK:{getByName(name){called.push(name);return {brokerNetwork:async()=>({accepted:true})};}}};
 const request=(body,path='/v1/private-broker-network-shadow')=>new Request('https://shadow.example'+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 assert.equal((await gateway(request(sign('inspect',null),'/v1/apex-writer'),e)).status,404);
 assert.equal((await gateway(request(sign('inspect',null,{},env.APEX_ADMISSION_ACTIONS_KEY)),e)).status,403);
 assert.equal(called.length,0);
 assert.equal((await gateway(request(sign('inspect',null)),e)).status,200);
 assert.deepEqual(called,['broker-network-shadow-v1-'+env.SHADOW_RUN+'-switches']);
});
test('known-zero spend fixture unavailable outside fresh isolated integrated case',async()=>{
 const s=storage();const go=(op,data,caseName)=>invoke(s,env,sign(op,data,{case:caseName}),'first',()=>{});
 assert.equal((await go('fixture-known-zero-spend',null,'switches')).accepted,false);
 assert.equal((await go('bootstrap',{control,ordinaryCheckpoint:cp},'switches')).accepted,true);
 assert.equal((await go('fixture-known-zero-spend',null,'switches')).accepted,false);
 const x=storage(),call=(op,data)=>invoke(x,env,sign(op,data,{case:'service-manual'}),'first',()=>{});
 assert.equal((await call('bootstrap',{control,ordinaryCheckpoint:cp})).state.owner,'northflank');
 assert.equal((await call('fixture-known-zero-spend',null)).accepted,false);
 x.kv.put('routine-checkpoint-v1',{generation:1,verified:false});
 x.kv.put('globalping-budget-v1',{lastNow:Date.now(),minutes:{[Math.floor(Date.now()/60000)]:250}});
 assert.equal((await call('fixture-known-zero-spend',null)).accepted,true);
 assert.equal((await call('fixture-known-zero-spend',null)).accepted,false);
 assert.deepEqual(x.kv.get('globalping-budget-v1').minutes,{});
});


test('only the local resident entrypoint extends the temporary call lifetime; replay and time bounds remain',async()=>{
 const s=storage(),key='broker-network-v1', now=Date.now();
 const command=(stamp=now,nonce=cryptoNonce())=>sign('inspect',null,{case:'service',stamp,nonce});
 const network=e=>invoke(s,env,e,'remote-instance',()=>{},()=>now);
 const resident=(e,t=now)=>invokeResident(s,env,e,()=>t);
 assert.equal((await network(command())).accepted,true);
 const row=s.kv.get(key);row.calls=399;s.kv.put(key,row);
 assert.equal((await network(command())).accepted,true);
 assert.equal((await network(command())).accepted,false);
 const once=command();assert.equal((await resident(once)).accepted,true);
 assert.equal(s.kv.get(key).calls,401);
 assert.equal((await resident(once)).accepted,false);
 assert.equal((await resident(command(now-31000))).accepted,false);
 assert.equal((await network(command())).accepted,false);
 // Both retained and new nonces obey a finite window, even for the local fixture.
 const busy=s.kv.get(key);busy.privateNonces.entries=Array.from({length:2048},(_,i)=>({nonce:i.toString(16).padStart(32,'0'),until:now+30000}));
 s.kv.put(key,busy);
 assert.equal((await resident(command())).accepted,false);
 assert.equal((await resident(command(now+31001),now+31001)).accepted,true);
 assert.equal(s.kv.get(key).privateNonces.entries.length,1);
});
