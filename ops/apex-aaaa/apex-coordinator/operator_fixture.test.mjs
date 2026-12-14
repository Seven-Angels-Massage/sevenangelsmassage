// Local Worker wrapper rehearsal with explicit mock runtime and durable map.
// This does not claim a Cloudflare deployment or real provider mutation.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {createHmac,createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
const hooks=registerHooks({resolve(specifier,context,next){
  if(specifier==='cloudflare:workers')return {url:'data:text/javascript,export class DurableObject { constructor(ctx,env) { this.ctx=ctx; this.env=env; } }',shortCircuit:true};
  return next(specifier,context);
}});
const {default:worker,ApexCoordinator}=await import('./operator_fixture.mjs');
hooks.deregister();
const {canonical,PATH}=await import('./writer_admission.mjs');
const {signedBytes}=await import('./operator_handoff.mjs');
const H=x=>x.repeat(64),sha=x=>createHash('sha256').update(x).digest('hex');
const mac=(key,raw)=>createHmac('sha256',Buffer.from(key,'hex')).update(raw).digest('hex');
const env={SHADOW_TEST_EXPIRES_MS:String(Date.now()+120000),SHADOW_SIGNED_ADMIN_KEY:H('e'),
  APEX_OPERATOR_APPROVAL_KEY:H('a'),APEX_OPERATOR_VERIFIER_KEY:H('b'),
  APEX_ADMISSION_ACTIONS_KEY:H('c'),APEX_ADMISSION_NORTHFLANK_KEY:H('d')};
function fixture(){
  let data=new Map(),instance,seq=0;
  const db=new DatabaseSync(':memory:');
  const storage={kv:{get:k=>structuredClone(data.get(k)),put:(k,v)=>data.set(k,structuredClone(v))},
    sql:{exec(query,...args){const st=db.prepare(query);if(query.startsWith('SELECT'))return {toArray:()=>st.all(...args)};st.run(...args);}},
    transactionSync:fn=>{const before=structuredClone(data);db.exec('BEGIN');try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');data=before;throw e;}}};
  const runtime={...env,SHADOW_LOCK:{getByName(name){assert.equal(name,'qualification-operator-v1');return instance;}}};
  function restart(){instance=new ApexCoordinator({storage,blockConcurrencyWhile:fn=>fn(),abort(){restart();throw Error('aborted');}},runtime);}
  restart();
  async function call(path,options,expected){
    const r=await worker.fetch(new Request('https://shadow.example'+path,{method:'POST',...options}),runtime);
    assert.equal(r.status,expected);return r.json();
  }
  const auth={Authorization:'Bearer '+env.SHADOW_SIGNED_ADMIN_KEY};
  const admin=(op,expected=200,token=env.SHADOW_SIGNED_ADMIN_KEY)=>call('/v1/operator-fixture-admin',{headers:{Authorization:'Bearer '+token,'X-SAM-Fixture-Op':op}},expected);
  function writer(command,role='actions',expected=200){
    const body=JSON.stringify(command),stamp=String(Date.now()),nonce=(++seq).toString(16).padStart(32,'0');
    const key=role==='actions'?env.APEX_ADMISSION_ACTIONS_KEY:env.APEX_ADMISSION_NORTHFLANK_KEY;
    return call(PATH,{body,headers:{'Content-Type':'application/json','X-SAM-Actor':role,'X-SAM-Stamp':stamp,'X-SAM-Nonce':nonce,
      'X-SAM-Signature':mac(key,canonical(role,stamp,nonce,sha(body)))}},expected);
  }
  function sign(b,key=env.APEX_OPERATOR_APPROVAL_KEY){
    const body=JSON.stringify(b),digest=sha(body);
    return {body,approval:mac(key,signedBytes('approval',digest)),verification:mac(env.APEX_OPERATOR_VERIFIER_KEY,signedBytes('verification',digest))};
  }
  const handoff=(e,expected=200)=>call('/v1/operator-fixture-handoff',{body:JSON.stringify(e),headers:{...auth,'Content-Type':'application/json'}},expected);
  return {admin,writer,sign,handoff,runtime};
}
test('full isolated Worker wrapper, dual signatures, sink fence, restart and handoff',async()=>{
  const {admin,writer,sign,handoff}=fixture();
  const s=(await admin('bootstrap')).state,c=s.observed;
  assert.equal((await admin('old-attempt')).admitted,true);
  await admin('status',401,env.APEX_ADMISSION_ACTIONS_KEY);
  const reserve={op:'reserve',epoch:s.epoch,kind:'ordinary-normal',issue:null,mode:null,control:c,
    previousOrdinaryCheckpoint:s.ordinaryCheckpoint.digest,plan:{source:H('b'),targets:{recovery:H('1'),desec:H('2')},
      ordinaryCheckpoint:{digest:H('c'),records:['192.0.2.20','2001:db8::20']},
      journal:{before:{'192.0.2.10':['fixture-id',{content:'192.0.2.10'}]},initial:{A:{records:['192.0.2.10'],ttl:900},AAAA:null},
        targets:{recovery:{fixture:'recovery'},desec:{fixture:'desec'}},detail:{test:'signed-admission'}}}};
  const e=(await writer(reserve)).result.epoch;
  const begin={op:'begin-stage',epoch:e,stage:'desec',source:H('b')};
  await writer(begin,'northflank',409);await writer(begin,'actions',409);
  await admin('accept-late');await admin('revoke');await admin('old-attempt',409);
  const read=()=>admin('evidence').then(x=>x.body);
  const pending=await read();assert.equal(pending.settlement.desec.pending,1);
  await handoff(sign(pending),409);
  pending.settlement.desec.pending=0;pending.settlement.desec.terminal=true;
  await handoff(sign(pending),409);
  const old=await admin('status');await admin('restart',503);
  const fresh=await admin('status');assert.notEqual(old.instance,fresh.instance);assert.deepEqual(old.fake,fresh.fake);
  await handoff(sign(await read()),409);await admin('settle');
  const recovered=await read();await handoff(sign(recovered,env.APEX_ADMISSION_ACTIONS_KEY),409);
  await handoff(sign(recovered),409);
  assert.equal((await admin('status')).state.active.stages.desec,'in-flight');
});
test('clean drained worker handoff survives restart',async()=>{
  const {admin,writer,sign,handoff}=fixture();
  const c=(await admin('bootstrap')).state.observed;
  await admin('revoke');
  const read=()=>admin('evidence').then(x=>x.body);
  const signed=sign(await read()),frozen=await handoff(signed);assert.equal(frozen.state.owner,null);
  await handoff(signed,409);await handoff(sign(await read()),409);await admin('propose');
  const a=await admin('status');await admin('restart',503);const b=await admin('status');assert.deepEqual(a.ledger,b.ledger);
  const active=await handoff(sign(await read()));assert.equal(active.state.owner,'northflank');
  await admin('old-attempt',409);assert.equal((await admin('current-attempt')).admitted,true);
  await writer({op:'observe',control:c},'actions',409);await writer({op:'observe',control:c},'northflank');
  await admin('revoke');const final=await handoff(sign(await read()));assert.equal(final.state.owner,null);
});
test('no expired or nonfixture ingress',async()=>{
  const {runtime,admin}=fixture();
  await admin('status');
  const r=await worker.fetch(new Request('https://shadow.example/unexpected',{method:'POST'}),runtime);assert.equal(r.status,404);
  runtime.SHADOW_TEST_EXPIRES_MS='0';
  await admin('status',404);
});
