import {temporaryOperators} from './operator_test_keys.mjs';
import {DatabaseSync} from 'node:sqlite';
import {exercise} from './native_fixture.mjs';
import {randomBytes} from 'node:crypto';
import {transferCustody} from './private_custody.mjs';
import {settledMirror} from './native_schedule.mjs';
import {enrollActions} from './first_enrollment.mjs';
import {prepareBaseline} from './initial_baseline.mjs';
import {sha256,snapshot} from './operator_handoff.mjs';
import assert from 'node:assert/strict';

// Exercise the actual one-shot installer before the Python-generated
// switch sequence. Sign synthetic settlement and debit history in memory.
async function install(storage,admission,grants,input){
  const random=()=>randomBytes(32).toString('hex'),objectId=random(),stamp=Date.now();
  const id={equals:x=>x===objectId,toString:()=>objectId};
  const {pins,sign}=await temporaryOperators();
  const env={...admission,APEX_PRIVATE_BROKER:{idFromName:()=>objectId},
    ...pins};
  const map=f=>Object.fromEntries(Object.keys(grants).map(k=>[k,f(k)]));
  const {manifest:m}=await prepareBaseline(input);
  const scope='apex-a-aaaa-only',evidence=()=>({at:stamp,receipt:random()});
  const minutes=Object.fromEntries(Array.from({length:64},(_,i)=>[Math.floor(stamp/60000)-i,i===2?130:0]));
  const manifest={...m,objectId,grants,oldGrants:map(random),
    probeHistory:{...evidence(),scope:'globalping-all-reservations-v1',minutes}};
  const body=JSON.stringify({version:1,scope,op:'enroll-actions',from:'actions',to:'actions',
    manifestDigest:await sha256(snapshot(manifest)),stamp,nonce:random().slice(0,32),
    drain:{writer:'actions',schedulerDisabled:true,runningJobs:0,activeProcesses:0,clientRequests:0,evidence:evidence()},
    fences:map(k=>({scope,oldGrant:manifest.oldGrants[k],oldGrantDenied:true,newGrant:grants[k],
      newGrantScoped:true,evidence:evidence()})),
    settlement:map(k=>({stage:'not-in-plan',terminal:true,pending:0,disposition:'settled',
      baseline:m.baselines[k],readback:m.baselines[k],evidence:evidence()}))});
  const envelope=await sign(body);
  const enroll=e=>enrollActions({id,storage},env,manifest,e,Date.now,input);
  assert.equal(await enroll({...envelope,approval:envelope.verification}),false);
  assert.equal(await enroll({...envelope,verification:envelope.approval}),false);
  assert.equal(await enroll({...envelope,approval:random(),verification:random()}),false);
  assert.equal(await enroll(envelope),true);
  assert.equal(await enroll(envelope),false);
  assert.deepEqual(Object.values(storage.kv.get('globalping-budget-v1').minutes),[130]);
  // Retain the same database after all six switches, Bunny reconciliation,
  // an ordinary address change, notification delivery and an idle check.
  return async (current,at)=>{
    const {manifest:next,sets}=await prepareBaseline(current);
    const read=()=>storage.kv.get('apex-v1');
    const original=read(),budget=storage.kv.get('globalping-budget-v1');
    assert.deepEqual(await settledMirror(storage,original),sets);
    assert.notDeepEqual(next.ordinaryCheckpoint,m.ordinaryCheckpoint);
    let old=grants;
    for(const [from,to] of [['actions','northflank'],['northflank','actions']]){
      const fresh=map(random),proof=()=>({at,receipt:random()});
      for(const op of ['freeze','activate']){
        const s=read(),active=op==='activate';
        const raw=JSON.stringify({version:1,scope,op,from,to,epoch:s.epoch,
          stateDigest:await sha256(snapshot(s)),stamp:at,nonce:random().slice(0,32),
          drain:{writer:from,schedulerDisabled:true,runningJobs:0,activeProcesses:0,clientRequests:0,evidence:proof()},
          fences:map(k=>({scope,oldGrant:old[k],oldGrantDenied:true,newGrant:active?fresh[k]:null,
            newGrantScoped:active,evidence:proof()})),
          settlement:map(k=>({stage:'not-in-plan',terminal:true,pending:0,disposition:'settled',
            baseline:next.baselines[k],readback:next.baselines[k],evidence:proof()})),
          ...(active?{seedDigest:next.seedDigest}:{}),control:active?current.control:null,
          ordinaryCheckpoint:active?next.ordinaryCheckpoint:null});
        assert.equal(await transferCustody(storage,await sign(raw),env,()=>at,active?current:undefined),true);
        assert.equal(read().owner,active?to:null);
        if(!active)await assert.rejects(settledMirror(storage,read()));
      }
      assert.deepEqual(await settledMirror(storage,read()),sets);
      assert.deepEqual(read().ordinaryCheckpoint,next.ordinaryCheckpoint);
      assert.deepEqual(read().last,original.last);
      assert.deepEqual(storage.kv.get('globalping-budget-v1'),budget);
      old=fresh;
    }
  };
}
let raw='';
for await(const part of process.stdin)raw+=part;
const v=JSON.parse(raw);
const protectedRuns=v.managed?[...['enrollment','rollback'].flatMap(role=>
  ['','wrong-seal','expired','retired','handoff','lost','throttle','rpc-drop','proof-mismatch'].map(fault=>[role,fault]))]:[];
const ordinaryRuns=v.dual?['enrollment','rollback'].flatMap(role=>
  ['','rpc-drop','proof-mismatch','wrong-seal','expired','retired','handoff','lost','mismatch','wrong-receipt','wrong-path','missing-file','tamper','wake','wake-restart']
    .map(fault=>[role,fault,true])):[];
for(const actor of ['actions','northflank'])for(const [role,fault,full] of [...protectedRuns,...ordinaryRuns,...['','tamper','lost','mismatch','wrong-path','missing-file','wrong-receipt',...(actor==='actions'&&v.wakes?['wake']:[])].map(f=>[null,f])]){
  if(full&&fault.startsWith('wake')&&actor!=='actions')continue;
  const db=new DatabaseSync(':memory:');
  db.exec('CREATE TABLE _cf_KV(k TEXT PRIMARY KEY,v TEXT) WITHOUT ROWID');
  const storage={getAlarm:async()=>null,kv:{
    list:({limit})=>db.prepare('SELECT k FROM _cf_KV LIMIT ?').all(limit),
    get:k=>{const row=db.prepare('SELECT v FROM _cf_KV WHERE k=?').get(k);return row&&JSON.parse(row.v);},
    put:(k,v)=>db.prepare('INSERT OR REPLACE INTO _cf_KV VALUES(?,?)').run(k,JSON.stringify(v))
  },sql:{exec(q,...args){const stmt=db.prepare(q);if(!q.startsWith('SELECT'))stmt.run(...args);return {toArray:()=>stmt.all(...args)};}},
  transactionSync(fn){db.exec('BEGIN');try{const v=fn();db.exec('COMMIT');return v;}catch(e){db.exec('ROLLBACK');throw e;}}};
  const result=await exercise(storage,full?(fault.startsWith('wake')?v:v.dual):role?v.managed:fault==="wake"?v:(v.independent??v),actor,fault,!role&&actor==='northflank'?5:0,full?null:install,role,full);
  if(full){
    if(!fault)assert.equal(result.ordinarySync,true);
    if(fault.startsWith('wake'))assert.equal(result.scheduled.length,3);
    console.log('ordinary-store',role,actor,fault||'dual-stack');
    db.close();continue;
  }
  if(role){
    console.log('managed-store',role,actor,fault||'restored',result.sends);
    db.close();continue;
  }
  if(fault==='wake'){
    const used=Object.values(storage.kv.get('globalping-budget-v1').minutes).reduce((a,b)=>a+b,0);
    assert.ok(used>130&&used<=250);
  }
  if(!fault&&actor==='northflank'&&result.reads>=156)throw Error('no concurrent reads shared');
  if(result.scheduled)console.log('scheduled '+JSON.stringify(result.scheduled));
  if(fault==='wake')console.log('receipts '+JSON.stringify(result.receipts));
  else console.log(result);
  db.close();
}
console.log('native verified');
