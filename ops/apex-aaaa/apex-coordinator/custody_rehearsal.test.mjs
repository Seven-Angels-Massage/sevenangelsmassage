import {temporaryOperators} from './operator_test_keys.mjs';
const operators=await temporaryOperators();
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes,createHmac} from 'node:crypto';
import {bindCustody,transferCustody} from './private_custody.mjs';
import {initialState,transition} from './state.mjs';
import {createPrivateBroker,privateCoordinatorClass} from './private_broker.mjs';
import {canonical,BROKER_PATH,PRIVATE_PATH,PATH,privateGateway} from './writer_admission.mjs';
import {accountContext,snapshot,sha256} from './operator_handoff.mjs';

const random=()=>randomBytes(32).toString('hex');
const stages=['cloudflare','desec','recovery'];
const map=f=>Object.fromEntries(stages.map(k=>[k,f(k)]));
const now=1797123200000;
const control=Object.fromEntries(['4','25','32'].map(k=>[k,{mode:'START',revision:'2000-01-01T00:00:00Z'}]));
const cp={digest:random(),records:['192.0.2.1']};
const ledger=()=>({lastNow:0,entries:[]});
function fixture(t,empty=false){
  const dir=mkdtempSync(join(tmpdir(),'apex-rehearse-'));
  let db;
  const reopen=()=>{
    db?.close();db=new DatabaseSync(join(dir,'state.db'));
    db.exec('PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS _cf_KV(k TEXT PRIMARY KEY,v TEXT) WITHOUT ROWID');
  };
  reopen();t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});
  const kv={
    list:({limit})=>db.prepare('SELECT k,v FROM _cf_KV LIMIT ?').all(limit),
    get:k=>{const row=db.prepare('SELECT v FROM _cf_KV WHERE k=?').get(k);return row&&JSON.parse(row.v);},
    put:(k,v)=>db.prepare('INSERT OR REPLACE INTO _cf_KV VALUES(?,?)').run(k,JSON.stringify(v))
  };
  const sql={exec(query,...args){
    const st=db.prepare(query);
    if(!query.startsWith('SELECT'))st.run(...args);
    return {toArray:()=>st.all(...args)};
  }};
  const storage={kv,sql,getAlarm:async()=>null,transactionSync(fn){
    db.exec('BEGIN IMMEDIATE');
    try{const r=fn();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}
  }};
  const state=()=>kv.get('apex-v1');
  const put=s=>kv.put('apex-v1',s);
  const change=(actor,c)=>put(transition(state(),actor,c).state);
  if(!empty)put(transition(initialState(),'operator',{op:'activate',owner:'actions',control,epoch:0,
    ordinaryCheckpoint:cp,evidence:random()}).state);
  if(!empty)kv.put('apex-auth-v1',ledger());

  const admission={APEX_ADMISSION_ACTIONS_KEY:random(),APEX_ADMISSION_NORTHFLANK_KEY:random()};
  const env={...admission,...operators.pins};
  const calls=[],reads=[],fault={},values=map(random);
  const capabilities=map(()=>Symbol());
  function sink(stage,cap,target){
    if(cap!==capabilities[stage])throw Error('not broker');
    calls.push(stage);values[stage]=target;
  }
  const providers=map(stage=>({stage,scope:'apex-a-aaaa-only',grantId:random(),
    async prepare(c){
      if(fault[stage]==='before')throw Error('before send');
      return {kind:'write',target:c.target,async sendOnce(){
        sink(stage,capabilities[stage],c.target);
        if(fault[stage]==='lost')throw Error('response lost');
        return {committed:true,target:c.target,receipt:random()};
      }};
    },
    async readDigest(){
      reads.push(stage);
      if(fault[stage]==='read')throw Error('read unavailable');
      return values[stage];
    }
  }));
  let trusted;
  const bind=()=>bindCustody(storage,{providers,admission,clock:()=>now,verifyPlan:async(s,c)=>{
    if(snapshot(s.active.plan)!==snapshot(trusted))throw Error('different intent');
    return {state:s,stage:c.stage,target:trusted.targets[c.stage]};
  }});
  function reserve(ordinary=false){
    const s=state();
    trusted={source:random(),targets:{cloudflare:random(),desec:random()},ordinaryCheckpoint:null,
      journal:{before:{},initial:{A:null,AAAA:null},targets:{cloudflare:{},desec:{}},detail:{}}};
    if(empty&&!ordinary)trusted.targets={cloudflare:values.cloudflare,desec:values.desec};
    if(ordinary){
      for(const obj of [trusted.targets,trusted.journal.targets]){obj.recovery=obj.cloudflare;delete obj.cloudflare;}
      trusted.ordinaryCheckpoint=cp;
    }
    change(s.owner,{op:'reserve',epoch:s.epoch,kind:ordinary?'ordinary-normal':'routine',issue:null,mode:null,
      control,previousOrdinaryCheckpoint:s.ordinaryCheckpoint.digest,plan:trusted});
  }
  async function sign(actor,stage,extra={}){
    const s=state(),stamp=String(now),nonce=random().slice(0,32);
    const body=JSON.stringify({op:'dispatch',stage,epoch:s.epoch,source:s.active.plan.source,...extra});
    const key=admission['APEX_ADMISSION_'+actor.toUpperCase()+'_KEY'];
    const signature=createHmac('sha256',Buffer.from(key,'hex')).update(
      canonical(actor,stamp,nonce,await sha256(body),BROKER_PATH)).digest('hex');
    return {actor,body,nonce,stamp,signature};
  }
  // Seed only the SQLite fixture. No production grant is installed here.
  let old=map(s=>providers[s].grantId);
  if(!empty)kv.put('operator-ledger-v1',{...ledger(),handoff:null,enrolled:{owner:'actions',grants:old}});
  async function transfer(op,from,to,fresh=map(random),sample,edit=x=>{}){
    const at=fault.time??now,s=state(),activate=op==='activate';
    const evidence=()=>({at,receipt:random()});
    const m=activate&&sample?(await prepareBaseline(sample)).manifest:null;
    const data={version:1,scope:'apex-a-aaaa-only',op,from,to,epoch:s.epoch,
      stateDigest:await sha256(snapshot(s)),stamp:at,nonce:random().slice(0,32),
      drain:{writer:from,schedulerDisabled:true,runningJobs:0,activeProcesses:0,clientRequests:0,evidence:evidence()},
      fences:map(k=>({scope:'apex-a-aaaa-only',oldGrant:old[k],oldGrantDenied:true,
        newGrant:activate?fresh[k]:null,newGrantScoped:activate,evidence:evidence()})),
      settlement:map(k=>({stage:s.active?.stages[k]??'not-in-plan',terminal:true,pending:0,
        disposition:'settled',baseline:values[k],readback:values[k],evidence:evidence()})),
      ...(m?{seedDigest:m.seedDigest}:{}),
      control:activate?control:null,ordinaryCheckpoint:activate?(m?.ordinaryCheckpoint??cp):null};
    edit(data);
    const body=JSON.stringify(data);
    const ok=await transferCustody(storage,await operators.sign(body),env,()=>at,activate?sample:undefined);
    if(ok&&activate){
      old=fresh;
      for(const s of stages)providers[s].grantId=fresh[s];
    }
    return ok;
  }
  return {env,storage,state,reopen,bind,sign,reserve,transfer,calls,reads,fault,values,providers,kv,sink,admission,
    complete:()=>change(state().owner,{op:'complete',epoch:state().epoch,source:trusted.source})};
}

test('two signed handoffs, SQLite reopen, old controller rejected on both sides',async t=>{
  const f=fixture(t);
  for(const [from,to] of [['actions','northflank'],['northflank','actions']]){
    assert.equal(await f.transfer('freeze',from,to),true);
    f.reopen();assert.equal(f.state().owner,null);
    assert.equal(await f.transfer('activate',from,to),true);
    f.reserve();
    const broker=f.bind();
    for(const stage of ['cloudflare','desec']){
      assert.equal((await broker.dispatch(await f.sign(from,stage))).accepted,false);
      assert.equal((await broker.dispatch(await f.sign(to,stage))).status,'verified');
    }
    f.complete();
  }
  assert.equal(f.state().owner,'actions');
  assert.deepEqual(f.calls,['cloudflare','desec','cloudflare','desec']);
});

for(const stage of stages)for(const fault of ['before','lost','read','drift','rotated','wrong epoch']){
  test(stage+' restart: '+fault,async t=>{
    const f=fixture(t);f.reserve(stage==='recovery');
    f.fault[stage]=['before','lost'].includes(fault)?fault:'read';
    const envelope=await f.sign('actions',stage);
    assert.equal((await f.bind().dispatch(envelope)).status,'held');
    assert.equal(await f.transfer('recover','actions','northflank'),false);
    f.reopen();delete f.fault[stage];
    if(fault==='drift')f.values[stage]=random();
    if(fault==='rotated')f.providers[stage].grantId=random();
    if(fault==='wrong epoch'){
      const k='apex-private-ack-v1:'+stage,row=f.kv.get(k);
      row.claim.epoch--;f.kv.put(k,row);
    }
    const broker=f.bind();
    assert.equal((await broker.dispatch(envelope)).accepted,false);
    assert.equal((await broker.dispatch(await f.sign('actions',stage))).accepted,false);
    const count=f.reads.length;
    const results=await Promise.all([broker.recoverAcknowledged(stage),broker.recoverAcknowledged(stage)]);
    assert.equal(results.filter(x=>x.status==='verified').length,fault==='read'?1:0);
    if(fault!=='read'&&fault!=='drift')assert.equal(f.reads.length,count);
    assert.equal(f.state().active.stages[stage],fault==='read'?'verified':fault==='drift'?'uncertain':'in-flight');
    assert.equal(await f.transfer('recover','actions','northflank'),fault==='read');
    assert.deepEqual(f.calls,fault==='before'?[]:[stage]);
    assert.equal(f.state().owner,fault==='read'?null:'actions');
  });
}

test('writer identities, other sink and observer cannot exercise private provider grants',async t=>{
  const f=fixture(t);f.reserve();
  for(const k of stages)for(const role of [...Object.values(f.admission),'observer',Symbol()]){
    assert.throws(()=>f.sink(k,role,random()),/not broker/);
  }
  const b=f.bind();
  for(const extra of [{op:'receipt'},{op:'recover-to-frozen'},{op:'guard'},{grantId:random()},{target:random()}]){
    assert.equal((await b.dispatch(await f.sign('actions','desec',extra))).accepted,false);
  }
  f.providers.desec.grantId=f.providers.cloudflare.grantId;
  assert.throws(f.bind,/custody/);
  f.providers.desec.grantId=random();f.providers.desec.scope='zone-wide';
  assert.throws(f.bind,/custody/);
  assert.deepEqual(f.calls,[]);
});

for(const fault of ['missing','frozen','different owner','other provider changed']){
  test('no dispatch with invalid custody after restart: '+fault,async t=>{
    const f=fixture(t);f.reserve();const row=f.kv.get('operator-ledger-v1');
    if(fault==='missing')delete row.enrolled;
    if(fault==='frozen')row.handoff={};
    if(fault==='different owner')row.enrolled.owner='northflank';
    if(fault==='other provider changed')row.enrolled.grants.recovery=random();
    f.kv.put('operator-ledger-v1',row);f.reopen();
    assert.equal((await f.bind().dispatch(await f.sign('actions','cloudflare'))).accepted,false);
    assert.deepEqual(f.calls,[]);
    assert.equal(f.state().active.stages.cloudflare,'reserved');
  });
}
test('enrollment drift during preparation prevents even one send',async t=>{
  const f=fixture(t);f.reserve();
  const prepare=f.providers.cloudflare.prepare;
  f.providers.cloudflare.prepare=async c=>{
    const op=await prepare(c);
    const row=f.kv.get('operator-ledger-v1');row.enrolled.grants.desec=random();f.kv.put('operator-ledger-v1',row);
    return op;
  };
  assert.equal((await f.bind().dispatch(await f.sign('actions','cloudflare'))).status,'held');
  assert.deepEqual(f.calls,[]);
});
test('changed enrollment blocks acknowledged recovery without another read or send',async t=>{
  const f=fixture(t);f.reserve();f.fault.cloudflare='read';
  assert.equal((await f.bind().dispatch(await f.sign('actions','cloudflare'))).status,'held');
  const count=f.reads.length;
  const row=f.kv.get('operator-ledger-v1');row.enrolled.grants.recovery=random();f.kv.put('operator-ledger-v1',row);
  f.reopen();delete f.fault.cloudflare;
  assert.equal((await f.bind().recoverAcknowledged('cloudflare')).status,'held');
  assert.equal(f.reads.length,count);assert.deepEqual(f.calls,['cloudflare']);
});
test('valid signatures never bootstrap an empty or substituted operator ledger',async t=>{
  const f=fixture(t);
  for(const value of [ledger(),{...ledger(),handoff:null,enrolled:{owner:'actions',grants:map(random)}}]){
    f.kv.put('operator-ledger-v1',value);
    assert.equal(await f.transfer('freeze','actions','northflank'),false);
    assert.equal(f.state().owner,'actions');
    assert.deepEqual(f.kv.get('operator-ledger-v1'),value);
  }
});

async function privateEnvelope(f,command,path=PRIVATE_PATH,actor='actions'){
  const stamp=String(now),nonce=random().slice(0,32),body=JSON.stringify(command);
  const key=f.admission['APEX_ADMISSION_'+actor.toUpperCase()+'_KEY'];
  const signature=createHmac('sha256',Buffer.from(key,'hex'))
    .update(canonical(actor,stamp,nonce,await sha256(body),path)).digest('hex');
  return {actor,body,stamp,nonce,signature};
}

test('private switch admits an overlapping wake during a send, persists proof and blocks replays',async t=>{
  const f=fixture(t);
  const next={...control,'4':{mode:'STOP',revision:'2000-01-01T00:00:01Z'}};
  const plan={source:random(),targets:{cloudflare:random(),desec:random()},ordinaryCheckpoint:null,
    journal:{before:{},initial:{A:null,AAAA:null},targets:{cloudflare:{},desec:{}},detail:{}}};
  const reserve={op:'reserve',epoch:f.state().epoch,kind:'switch',issue:'4',mode:'STOP',
    control:next,previousOrdinaryCheckpoint:cp.digest,plan};
  const open=()=>createPrivateBroker(f.storage,{providers:f.providers,admission:f.admission,clock:()=>now,
    authorize:async a=>a.command.op!=='reserve'||snapshot(a.command)===snapshot(reserve),
    verifyPlan:async(s,c)=>{
      assert.equal(snapshot(s.active.plan),snapshot(plan));
      return {state:s,stage:c.stage,target:plan.targets[c.stage]};
    }});
  let broker=open();
  const send=async c=>broker.request(await privateEnvelope(f,c));
  f.kv.put('actions-wakes-v1',{last:0,entries:[]});
  const wake=()=>broker.consume('2','a'.repeat(32),now/1000);
  for(const path of [PATH,BROKER_PATH])
    assert.equal((await broker.request(await privateEnvelope(f,{op:'status'},path))).accepted,false);
  assert.equal((await send({op:'observe',control:next})).accepted,true);
  assert.equal((await send({...reserve,plan:{...plan,source:random()}})).accepted,false);
  const {epoch}=(await send(reserve)).result;
  const original=f.providers.cloudflare.prepare;
  let admitted=false;
  f.providers.cloudflare.prepare=async claim=>{
    const op=await original(claim);
    return {...op,async sendOnce(){
      const before=f.state();
      assert.equal(before.active.stages.cloudflare,'in-flight');
      admitted=wake();
      assert.equal(wake(),false);
      assert.deepEqual(f.state(),before);
      return op.sendOnce();
    }};
  };
  const source=plan.source;
  const packet=await privateEnvelope(f,{op:'dispatch',epoch,source,stage:'cloudflare'});
  assert.equal((await broker.request(packet)).result.status,'verified');
  assert.equal(admitted,true);
  f.reopen();broker=open();
  assert.equal(wake(),false);
  assert.equal((await broker.request(packet)).accepted,false);
  assert.equal((await send({op:'complete',epoch,source})).accepted,false);
  assert.equal((await send({op:'receipt',epoch,stage:'desec',readback:plan.targets.desec})).accepted,false);
  assert.equal((await send({op:'dispatch',epoch,source,stage:'desec'})).result.status,'verified');
  assert.equal((await send({op:'complete',epoch,source})).accepted,true);
  f.reopen();broker=open();
  assert.deepEqual((await send({op:'report-list',after:0})).result.epochs,[epoch]);
  assert.deepEqual(f.calls,['cloudflare','desec']);
  assert.deepEqual(f.state().applied,next);
});

test('private broker blocks owner or grant drift while independent checks await',async t=>{
  for(const field of ['owner','grant','handoff','ledger']){
    const f=fixture(t);
    const broker=createPrivateBroker(f.storage,{providers:f.providers,admission:f.admission,clock:()=>now,
      verifyPlan:async()=>null,authorize:async()=>{
        const ledger=f.kv.get('operator-ledger-v1');
        if(field==='owner')ledger.enrolled.owner='northflank';
        if(field==='grant')ledger.enrolled.grants.desec=random();
        if(field==='handoff')ledger.handoff={};
        if(field==='ledger')f.kv.put('apex-auth-v1',null);
        f.kv.put('operator-ledger-v1',ledger);
        return true;
      }});
    const before=f.state();
    assert.equal((await broker.request(await privateEnvelope(f,{op:'observe',control}))).accepted,false);
    assert.deepEqual(before,f.state());
    assert.deepEqual(f.calls,[]);
  }
});

test('private ingress verifies the signed audience before reaching the exclusive broker',async t=>{
  const f=fixture(t);
  t.mock.method(Date,'now',()=>now);
  const Bound=privateCoordinatorClass(class {},()=>({providers:f.providers,
    verifyPlan:async()=>null,authorize:async a=>a.command.op==='status'}));
  let calls=0;
  const env={...f.admission,APEX_PRIVATE_BROKER:{idFromName:n=>n,getByName(name){
    assert.equal(name,'sam-apex-private-v1');
    calls++;
    return new Bound({storage:f.storage,id:{equals:n=>n===name}},env);
  }}};
  assert.throws(()=>new Bound({storage:f.storage,id:{equals:()=>false}},env),/unexpected/);
  const send=(e,path=PRIVATE_PATH)=>privateGateway(new Request('https://example.invalid'+path,{
    method:'POST',body:e.body,headers:{'Content-Type':'application/json','X-SAM-Actor':e.actor,
    'X-SAM-Stamp':e.stamp,'X-SAM-Signature':e.signature,'X-SAM-Nonce':e.nonce}}),env);
  const packet=await privateEnvelope(f,{op:'status'});
  assert.equal((await send(packet,PATH)).status,404);
  assert.equal((await send(await privateEnvelope(f,{op:'status'},BROKER_PATH))).status,401);
  assert.equal(calls,0);
  const response=await send(packet);
  assert.equal(response.status,200);
  assert.equal((await response.json()).result.owner,'actions');
  assert.equal((await send(packet)).status,409);
  assert.equal(calls,2);
  assert.deepEqual(f.calls,[]);
});

import {enrollActions} from './first_enrollment.mjs';
async function installation(t){
  const f=fixture(t,true),objectId=random();
  const id={equals:x=>x===objectId,toString:()=>objectId};
  const env={...f.env,APEX_PRIVATE_BROKER:{idFromName:k=>k==='sam-apex-private-v1'?objectId:null}};
  const manifest={objectId,control,ordinaryCheckpoint:cp,oldGrants:map(random),
    grants:map(s=>f.providers[s].grantId),baselines:{...f.values}};
  const sample=baselineSample(),seed=await prepareBaseline(sample);
  Object.assign(manifest,seed.manifest);
  Object.assign(f.values,seed.manifest.baselines);
  const evidence=()=>({at:now,receipt:random()});
  async function signFirst(edit=()=>{}){
    const b={version:1,scope:'apex-a-aaaa-only',op:'enroll-actions',from:'actions',to:'actions',
      manifestDigest:await sha256(snapshot(manifest)),stamp:now,nonce:random().slice(0,32),
      drain:{writer:'actions',schedulerDisabled:true,runningJobs:0,activeProcesses:0,clientRequests:0,evidence:evidence()},
      fences:map(k=>({scope:'apex-a-aaaa-only',oldGrant:manifest.oldGrants[k],oldGrantDenied:true,
        newGrant:manifest.grants[k],newGrantScoped:true,evidence:evidence()})),
      settlement:map(k=>({stage:'not-in-plan',terminal:true,pending:0,disposition:'settled',
        baseline:f.values[k],readback:f.values[k],evidence:evidence()}))};
    edit(b);
    return operators.sign(JSON.stringify(b),manifest.custody?.accounts);
  }
  const install=(e,clock=()=>now,input=sample)=>enrollActions({id,storage:f.storage},env,manifest,e,clock,input);
  const transfer=(op,from,to,fresh,input=sample,edit)=>f.transfer(op,from,to,fresh,input,edit);
  return {...f,installerEnv:env,id,manifest,signFirst,install,transfer};
}
test('empty store to Actions once, reopen and reverse a full handoff',async t=>{
  const f=await installation(t),e=await f.signFirst();
  assert.deepEqual((await Promise.all([f.install(e),f.install(e)])).sort(),[false,true]);
  f.reopen();
  assert.equal(f.bind().enrolled('actions'),true);
  assert.equal(f.bind().enrolled('northflank'),false);
  const b=createPrivateBroker(f.storage,{admission:f.admission,providers:f.providers,
    verifyPlan:async()=>null,authorize:async()=>false,clock:()=>now});
  const wake=()=>b.consume('123','1'.repeat(32),now/1000);
  assert.equal(wake(),true);f.reopen();assert.equal(wake(),false);
  for(const [from,to] of [['actions','northflank'],['northflank','actions']]){
    assert.equal(await f.transfer('freeze',from,to),true);
    assert.equal(await f.install(e),false);
    assert.equal(await f.transfer('activate',from,to),true);
    f.reopen();assert.equal(f.bind().enrolled(to),true);
    f.reserve();
    for(const stage of ['cloudflare','desec']){
      assert.equal((await f.bind().dispatch(await f.sign(from,stage))).accepted,false);
      assert.equal((await f.bind().dispatch(await f.sign(to,stage))).status,'verified');
    }
    f.complete();
  }
  assert.equal(await f.install(await f.signFirst()),false);
});
test('any interrupted setup rolls back all ten records, even after reopen',async t=>{
  for(let i=1;i<=10;i++){
    const f=await installation(t),put=f.kv.put,e=await f.signFirst();
    let n=0;
    f.kv.put=(k,v)=>{put(k,v);if(++n===i)throw Error('disk');};
    await assert.rejects(f.install(e),/disk/);
    f.reopen();assert.equal(f.kv.list({limit:1}).length,0);
    f.kv.put=put;assert.equal(await f.install(e),true);
  }
});
test('prior unrelated KV or SQL state cannot be silently adopted',async t=>{
  for(const sql of [false,true]){
    const f=await installation(t);
    if(sql)f.storage.sql.exec('CREATE TABLE prior(x INTEGER)');
    else f.kv.put('unrelated',false);
    assert.equal(await f.install(await f.signFirst()),false);
    assert.equal(f.state(),undefined);
  }
});
test('first enrollment recognizes cleared alarm metadata without adopting any other schema',async t=>{
  const f=await installation(t);
  f.storage.sql.exec('CREATE TABLE _cf_METADATA(key INTEGER PRIMARY KEY,value BLOB)');
  f.storage.sql.exec('CREATE VIEW prior AS SELECT 1');
  assert.equal(await f.install(await f.signFirst()),false);
  f.storage.sql.exec('DROP VIEW prior');
  f.storage.sql.exec('CREATE TABLE _cf_other(value BLOB)');
  assert.equal(await f.install(await f.signFirst()),false);
  f.storage.sql.exec('DROP TABLE _cf_other');
  f.reopen();
  assert.equal(await f.install(await f.signFirst()),true);
  f.reopen();
  assert.equal(await f.install(await f.signFirst()),false);
});
test('a pending or unverifiable alarm prevents first enrollment before any write',async t=>{
  for(const getAlarm of [async()=>now+1000,async()=>0,async()=>undefined,undefined]){
    const f=await installation(t);
    f.storage.getAlarm=getAlarm;
    assert.equal(await f.install(await f.signFirst()),false);
    f.reopen();
    assert.equal(f.kv.list({limit:1}).length,0);
  }
  const f=await installation(t);
  f.storage.getAlarm=async()=>{throw Error('alarm storage unavailable');};
  await assert.rejects(f.install(await f.signFirst()),/alarm storage unavailable/);
  f.reopen();
  assert.equal(f.kv.list({limit:1}).length,0);
});
test('the alarm check cannot hide a concurrent write or expired enrollment',async t=>{
  for(const change of ['kv','sql','clock']){
    const f=await installation(t);
    let time=now;
    f.storage.getAlarm=async()=>{
      if(change==='kv')f.kv.put('concurrent',true);
      if(change==='sql')f.storage.sql.exec('CREATE TABLE concurrent(k TEXT)');
      if(change==='clock')time+=30001;
      return null;
    };
    assert.equal(await f.install(await f.signFirst(),()=>time),false);
    f.reopen();
    assert.equal(f.state(),undefined);
    assert.equal(f.kv.list({limit:2}).length,change==='kv'?1:0);
  }
});
test('first enrollment requires exact evidence, object, fresh clock and signatures',async t=>{
  const f=await installation(t),e=await f.signFirst();
  for(const edit of [b=>b.to='northflank',b=>b.drain.runningJobs++,b=>b.fences.cloudflare.oldGrantDenied=false,
      b=>b.fences.recovery.newGrant=random(),b=>b.settlement.desec.pending++,
      b=>b.settlement.cloudflare.evidence.at--,b=>b.settlement.recovery.readback=random(),
      b=>b.settlement.desec.readback=b.settlement.desec.baseline=random(),b=>b.scope='www']){
    assert.equal(await f.install(await f.signFirst(edit)),false);
  }
  for(const delta of [-1,30001]){
    let i=0;assert.equal(await f.install(e,()=>i++?now+delta:now),false);
  }
  assert.equal(await f.install({...e,verification:random()}),false);
  f.manifest.control={};assert.equal(await f.install(e),false);
  assert.equal(await f.install(await f.signFirst()),false);
  f.manifest.control=control;f.manifest.objectId=random();
  assert.equal(await f.install(await f.signFirst()),false);
  assert.equal(f.state(),undefined);
});
test('rollback cannot recycle the direct or a prior broker grant across sinks',async t=>{
  const f=await installation(t);
  assert.equal(await f.install(await f.signFirst()),true);
  assert.equal(await f.transfer('freeze','actions','northflank'),true);
  assert.equal(await f.transfer('activate','actions','northflank'),true);
  assert.equal(await f.transfer('freeze','northflank','actions'),true);
  f.reopen();
  for(const retired of [f.manifest.oldGrants,f.manifest.grants]){
    assert.equal(await f.transfer('activate','northflank','actions',
      {...map(random),recovery:retired.cloudflare}),false);
    assert.equal(f.state().owner,null);
  }
  assert.equal(await f.transfer('activate','northflank','actions'),true);
});

import {prepareBaseline} from './initial_baseline.mjs';
import {domain,protectedA,labels,inventory} from './native_inventory.mjs';
import {settledMirror,scheduledReceiver} from './native_schedule.mjs';

function baselineSample(){
  const record=(content,type)=>({name:domain,type,content,ttl:900,proxied:false});
  const saved={version:3,phase:'active',closed_at:null,retired:[],
    records:[record('2606:4700:4700::1111','AAAA'),record('8.8.8.8','A')]};
  const cloudflare=[record(protectedA,'A'),record('99.83.231.61','A'),...saved.records,
    {...record('1.1.1.1','A'),comment:labels['4'].A},
    {...record('9.9.9.9','A'),comment:labels['25'].A}]
    .map((v,i)=>({...v,id:i.toString(16).padStart(32,'0')}));
  const desec=['A','AAAA'].map(type=>({type,ttl:900,domain,subname:'',touched:'2026-12-15T00:00:00Z',
    records:cloudflare.filter(r=>r.type===type).map(r=>r.content)}));
  const payload={A:{desec_managed:['1.1.1.1']},AAAA:{desec_managed:null},alerts:[],
    bunny:{eligibility_version:3,published:{'9.9.9.9':{failures:0,incident:false}},
      reported_publication:{A:['9.9.9.9']}}};
  return {control:structuredClone(control),cloudflare,desec,saved,payload};
}

async function seededFixture(t){
  const f=await installation(t),input=baselineSample(),seed=await prepareBaseline(input);
  Object.assign(f.manifest,seed.manifest);
  Object.assign(f.values,seed.manifest.baselines);
  return {...f,input,seed,signature:await f.signFirst()};
}

test('signed baseline survives reopen and first idle wake without deSEC or a synthetic switch',async t=>{
  const f=await seededFixture(t);
  f.input.cloudflare.reverse();f.input.desec.reverse();f.input.desec[1].records.reverse();
  assert.equal(await f.install(f.signature,undefined,f.input),true);
  f.reopen();
  assert.equal(f.state().last,null);
  assert.equal(f.kv.get('routine-checkpoint-v1').verified,false);
  assert.deepEqual(Object.values(f.kv.get('globalping-budget-v1').minutes),[250]);
  assert.deepEqual(await settledMirror(f.storage,f.state()),f.seed.sets);
  let samples=0;
  const issueSet={control};
  const wake=scheduledReceiver({storage:f.storage,read:f.state,clock:()=>now,
    cloud:()=>{samples++;return inventory(f.input.cloudflare);},controls:()=>issueSet,
    evidence:()=>({retire:[],add:[],mirror:[],checkpoint:f.kv.get('routine-checkpoint-v1')})});
  assert.equal(await wake({issueSet,kind:'bunny',permitted:()=>true,call:()=>assert.fail('unexpected dispatch')}),true);
  assert.equal(samples,1);
  assert.equal(f.kv.get('routine-checkpoint-v1').verified,true);
  assert.equal(f.state().last,null);
  assert.equal(await f.install(f.signature,undefined,f.input),false);
  const s=f.state();
  for(const patch of [{epoch:2},{owner:'northflank'},{active:{}},{handoff:null},{last:{}}])
    await assert.rejects(settledMirror(f.storage,{...s,...patch}));
  const row=f.kv.get('native-mirror-v1');
  row.sets.A.records.pop();f.kv.put('native-mirror-v1',row);
  await assert.rejects(settledMirror(f.storage,s));
});

test('missing, stale or substituted signed seed leaves object blank',async t=>{
  const f=await seededFixture(t);
  assert.equal(await f.install(f.signature,undefined,null),false);
  assert.equal(await f.install(f.signature,()=>now+31000,f.input),false);
  for(const mutate of [v=>v.payload.alerts.push({}),v=>v.desec[0].touched='different',
    v=>v.cloudflare[0].tags=['changed'],v=>v.control['4'].revision='2020-01-01T00:00:00Z']){
    const changed=structuredClone(f.input);mutate(changed);
    assert.equal(await f.install(f.signature,undefined,changed),false);
  }
  assert.deepEqual(f.kv.list({limit:1}),[]);
});

test('baseline rejects provider, ordinary, managed ownership and TTL drift',async()=>{
  for(const mutate of [v=>v.desec[0].records.pop(),v=>v.desec[1].ttl=300,
    v=>v.desec[0].records.push('8.8.8.8'),v=>v.cloudflare[1].proxied=true,
    v=>v.saved.records.pop(),v=>v.control['32'].mode='STOP',v=>v.control['25'].mode='STOP',
    v=>v.payload.A.desec_managed=['8.8.8.8'],v=>v.payload.bunny.published={},
    v=>v.payload.bunny.reported_publication.A.push('1.1.1.1'),v=>v.cloudflare[0].name='www.'+domain]){
    const input=baselineSample();mutate(input);await assert.rejects(prepareBaseline(input));
  }
});

test('interrupted install rolls back budget, mirror, checkpoint and custody together',async t=>{
  const f=await seededFixture(t),put=f.kv.put;
  f.kv.put=(k,v)=>{if(k==='apex-v1')throw Error('interrupted');put(k,v);};
  await assert.rejects(f.install(f.signature,undefined,f.input),/interrupted/);
  f.reopen();
  assert.deepEqual(f.kv.list({limit:1}),[]);
});

test('all eight initial switch combinations survive reversed provider order',async()=>{
  for(let mask=0;mask<8;mask++){
    const x=baselineSample();
    if(!(mask&1)){
      x.control['4'].mode='STOP';
      x.cloudflare=x.cloudflare.filter(r=>r.comment!==labels['4'].A);
      x.payload.A.desec_managed=null;
    }
    if(!(mask&2)){
      x.control['25'].mode='STOP';
      x.cloudflare=x.cloudflare.filter(r=>r.comment!==labels['25'].A);
      x.payload.bunny.published={};x.payload.bunny.reported_publication={};
    }
    if(!(mask&4)){
      x.control['32'].mode='STOP';
      x.saved.phase='paused';x.saved.closed_at=x.control['32'].revision;
      x.cloudflare=x.cloudflare.filter(r=>r.content===protectedA||r.content==='99.83.231.61'||r.comment);
    }
    for(const r of x.desec)r.records=x.cloudflare.filter(v=>v.type===r.type).map(v=>v.content);
    x.desec=x.desec.filter(r=>r.records.length);
    const expected=await prepareBaseline(x);
    x.cloudflare.reverse();x.desec.reverse();
    for(const r of x.desec)r.records.reverse();
    assert.deepEqual(await prepareBaseline(x),expected);
    assert.equal(expected.manifest.ordinaryCheckpoint.records.length,2);
  }
});

import {privateObserver,refresh} from './signed_observer.mjs';
import {localEvidence} from './native_policy.mjs';

function history(used=130){
  const end=Math.floor(now/60000);
  return {at:now,receipt:random(),scope:'globalping-all-reservations-v1',
    minutes:Object.fromEntries(Array.from({length:64},(_,i)=>[end-i,i===1?used:0]))};
}

for(const accelerated of [true,false])test('signed observer across both transfers, imported history='+accelerated,async t=>{
  const f=await seededFixture(t);
  if(accelerated){
    f.manifest.probeHistory=history();
    f.signature=await f.signFirst();
  }
  assert.equal(await f.install(f.signature,undefined,f.input),true);
  const keys=()=>crypto.subtle.generateKey('Ed25519',false,['sign','verify']);
  const pub=async k=>Buffer.from(await crypto.subtle.exportKey('raw',k.publicKey)).toString('hex');
  const broker=await keys(),observer=await keys();
  const clock=()=>f.fault.time;
  let calls=0,samples=0,prior,forceReplay=false;
  const binding={async observe({body,signature},reserve){
    calls++;
    assert.ok(await crypto.subtle.verify('Ed25519',broker.publicKey,Buffer.from(signature,'hex'),
      Buffer.from('sam-apex-observer-request-v1\n'+body)));
    const {challenge,initial,sample}=JSON.parse(body);
    assert.equal(challenge.owner,f.state().owner);
    assert.equal(challenge.epoch,f.state().epoch);
    assert.deepEqual(initial,f.seed.sets);
    assert.deepEqual(sample,inventory(f.input.cloudflare));
    if(forceReplay)return prior;
    assert.equal(reserve(1),true);
    const {generation,payload}=f.kv.get('routine-checkpoint-v1');
    const result={sourceReady:true,publicationVerified:true,
      routine:{add:[],retire:[],mirror:[],checkpoint:{generation,payload}}};
    const raw=JSON.stringify({challenge,result});
    prior={body:raw,signature:Buffer.from(await crypto.subtle.sign('Ed25519',observer.privateKey,
      Buffer.from('sam-apex-observation-v1\n'+raw))).toString('hex')};
    return prior;
  }};
  const client=await privateObserver({binding,key:broker.privateKey,pin:await pub(observer),
    brokerPin:await pub(broker),auditPin:await pub(await keys())});
  const issueSet={control},wake={issueSet,kind:'bunny',permitted:()=>true,call:()=>assert.fail('write')};
  const receiver=actor=>scheduledReceiver({actor,storage:f.storage,read:f.state,clock,controls:()=>issueSet,
    cloud:()=>{samples++;return inventory(f.input.cloudflare);},evidence:async i=>{
      try{return await localEvidence(f.storage,i,clock());}
      catch{return refresh(f.storage,i,client,clock);}
    }});
  // The audited run begins immediately. Exercise unknown usage separately.
  f.fault.time=accelerated?now:now+65*60000;
  for(const [from,to] of [['actions','northflank'],['northflank','actions']]){
    const budget=f.kv.get('globalping-budget-v1');
    assert.equal(await f.transfer('freeze',from,to),true);
    f.reopen();
    await assert.rejects(receiver(from)(wake));
    assert.equal(await f.transfer('activate',from,to),true);
    f.reopen();
    assert.deepEqual(f.kv.get('globalping-budget-v1'),budget);
    await assert.rejects(receiver(from)(wake));
    const next=receiver(to);
    if(prior){
      forceReplay=true;
      await assert.rejects(next(wake));
      assert.equal(f.kv.get('routine-checkpoint-v1').verified,false);
      forceReplay=false;
      f.fault.time+=60000;
    }
    assert.equal(await next(wake),true);
    assert.equal(f.kv.get('routine-checkpoint-v1').verified,true);
    assert.equal(f.state().last,null);
    f.fault.time+=60000;
  }
  assert.equal(samples,3);assert.equal(calls,3);
  const spend=Object.values(f.kv.get('globalping-budget-v1').minutes).reduce((a,b)=>a+b,0);
  assert.equal(spend,accelerated?132:2);
  assert.deepEqual(f.calls,[]);assert.deepEqual(f.reads,[]);
});

test('drift, missing proof and interrupted handoff keep custody frozen',async t=>{
  const f=await seededFixture(t);
  assert.equal(await f.install(f.signature),true);
  assert.equal(await f.transfer('freeze','actions','northflank'),true);
  const activate=(input,edit)=>f.transfer('activate','actions','northflank',undefined,input,edit);
  assert.equal(await activate(null),false);
  assert.equal(await activate(f.input,b=>delete b.seedDigest),false);
  assert.equal(await activate(f.input,b=>b.seedDigest=random()),false);
  const drift=structuredClone(f.input);drift.payload.alerts.push({});
  assert.equal(await activate(drift),false);
  const put=f.kv.put;
  for(const stage of ['routine-checkpoint-v1','native-mirror-v1','operator-ledger-v1','apex-v1']){
    f.kv.put=(k,v)=>{put(k,v);if(k===stage)throw Error('disk');};
    await assert.rejects(activate(f.input),/disk/);
    f.kv.put=put;f.reopen();
    assert.equal(f.state().owner,null);
    assert.equal(f.kv.get('routine-checkpoint-v1').epoch,1);
    assert.equal(f.kv.get('native-mirror-v1').actor,'actions');
  }
  assert.equal(await activate(f.input),true);
});

import {routineOperation} from './routine_store.mjs';
test('initial unknown probe spend holds through bucket 63, transfer cannot reset it',async t=>{
  const f=await seededFixture(t);
  assert.equal(await f.install(f.signature),true);
  const probe=minute=>f.storage.transactionSync(()=>{
    const s=f.state();
    return routineOperation(f.kv,s,{op:'probe-reserve',epoch:s.epoch,control,
      scope:'routine',count:1},s.owner,(Math.floor(now/60000)+minute)*60000+1);
  });
  assert.equal(probe(1).reserved,false);
  assert.equal(await f.transfer('freeze','actions','northflank'),true);
  assert.equal(await f.transfer('activate','actions','northflank'),true);
  f.reopen();
  assert.equal(probe(63).reserved,false);
  const history=await localEvidence(f.storage,{kind:'switch',mode:'STOP',issue:'25'},now);
  assert.deepEqual(history.history,['9.9.9.9']);
  assert.equal(probe(64).reserved,true);
});

test('signed debit ages in original minute, restart cannot refund or spend routine unit 221',async t=>{
  const f=await seededFixture(t);
  f.manifest.probeHistory=history(216);
  const sig=await f.signFirst();
  assert.equal(await f.install(sig),true);
  const probe=(count,at)=>f.storage.transactionSync(()=>routineOperation(f.kv,f.state(),
    {op:'probe-reserve',epoch:1,control,scope:'routine',count},'actions',at));
  assert.equal(probe(4,now).used,220);
  f.reopen();
  assert.equal(await f.install(sig),false);
  assert.equal(probe(1,now).reserved,false);
  assert.equal(probe(1,now+62*60000).reserved,false);
  assert.equal(probe(1,now+63*60000).used,5);
  assert.equal(probe(1,now),null);
  for(const minutes of [null,[],{'-1':2},{[Math.floor(now/60000)]:-50}]){
    f.kv.put('globalping-budget-v1',{lastNow:now,minutes});
    assert.equal(probe(1,now),null);
  }
});

test('missing minute, wrong scope, malformed, stale or unsigned spend never seeds the broker',async t=>{
  const f=await seededFixture(t),end=Math.floor(now/60000);
  for(const change of [h=>delete h.minutes[end-63],h=>h.minutes[end+1]=0,
      h=>h.minutes[end]=-1,h=>h.minutes[end]=121,h=>h.minutes[end]=true,
      h=>h.minutes[end]=0.5,h=>h.scope='bunny-only',h=>h.receipt='unverified',
      h=>h.at--,h=>h.at++,h=>h.extra=true]){
    const h=history();change(h);f.manifest.probeHistory=h;
    assert.equal(await f.install(await f.signFirst()),false);
  }
  f.manifest.probeHistory=history();
  const signature=await f.signFirst();
  f.manifest.probeHistory.minutes[end-1]=0;
  assert.equal(await f.install(signature),false);
  assert.equal(await f.install(f.signature),false);
  assert.deepEqual(f.kv.list({limit:1}),[]);
});

test('checkpoint contradicting a signed lower count blocks import',async t=>{
  const f=await seededFixture(t),end=Math.floor(now/60000);
  f.input.payload.bunny.probe_minutes={[end-1]:131};
  Object.assign(f.manifest,(await prepareBaseline(f.input)).manifest,{probeHistory:history()});
  assert.equal(await f.install(await f.signFirst(),undefined,f.input),false);
  assert.deepEqual(f.kv.list({limit:1}),[]);
  f.manifest.probeHistory=history(131);
  assert.equal(await f.install(await f.signFirst(),undefined,f.input),true);
});

test('interrupted optimized enrollment rolls back at every transaction write',async t=>{
  for(let i=1;i<=11;i++){
    const f=await seededFixture(t),put=f.kv.put;
    f.manifest.probeHistory=history();
    const sig=await f.signFirst();
    let writes=0;
    f.kv.put=(k,v)=>{put(k,v);if(++writes===i)throw Error('interruption');};
    await assert.rejects(f.install(sig),/interruption/);
    f.reopen();
    assert.deepEqual(f.kv.list({limit:1}),[]);
  }
});

import {recoveryGrant} from './recovery_binding.mjs';
import {prepareCustody,boundObserver} from './native_custody.mjs';
import {nativeCoordinatorClass} from './native_providers.mjs';

import {enrollmentReview} from './enrollment_review.mjs';
import {simulatedAccounts} from './account_test_fixture.mjs';
async function deployableFixture(t,accountFlow=false){
  const f=await seededFixture(t);
  const pair=async()=>crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
  const pub=async k=>Buffer.from(await crypto.subtle.exportKey('raw',k.publicKey)).toString('hex');
  const request=await pair(),observer=await pair(),env=f.installerEnv;
  const ec=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const {x,y}=await crypto.subtle.exportKey('jwk',ec.publicKey);
  const config={authority:2,observer:await pub(observer),witness:await pub(await pair()),
    jwk:{x,y,kty:'EC',crv:'P-256',use:'sig',kid:'isolated',alg:'ES256'}};
  const {input}=f;
  for(const [issue,ip] of [['4','2606:4700:3034::1'],['25','2400:52e0:1500::1']]){
    input.cloudflare.push({id:issue.padStart(32,'a'),content:ip,name:domain,ttl:900,
      proxied:false,type:'AAAA',comment:labels[issue].AAAA});
    input.desec.find(r=>r.type==='AAAA').records.push(ip);
    if(issue==='4')input.payload.AAAA.desec_managed=[ip];
    else{
      input.payload.bunny.published[ip]={failures:0,incident:false};
      input.payload.bunny.reported_publication.AAAA=[ip];
    }
  }
  for(const rr of input.desec){
    const payload=input.payload[rr.type];
    payload.providers={cloudflare:payload.desec_managed,desec:rr.records.slice().sort()};
  }
  input.payload.bunny.probe_minutes={};
  f.seed=await prepareBaseline(input);
  Object.assign(f.values,f.seed.manifest.baselines);
  Object.assign(f.manifest,f.seed.manifest,{probeHistory:history()});
  Object.assign(env,{
    APEX_REQUEST_SIGNING_PKCS8:Buffer.from(await crypto.subtle.exportKey('pkcs8',request.privateKey)).toString('base64'),
    APEX_REQUEST_PUBLIC_KEY:await pub(request),APEX_OBSERVER_PUBLIC_KEY:config.observer,
    APEX_WITNESS_PROFILE:JSON.stringify(config),
    APEX_AUDIT_PUBLIC_KEY:await pub(await pair()),APEX_REVIEWED_REVISION:'3'.repeat(40),
    APEX_OPERATOR_OBJECT_ID:f.manifest.objectId,APEX_OPERATOR_ACCESS_BINDING:random(),APEX_OPERATOR_EVIDENCE_BINDING:random(),
    APEX_ACTIONS_WAKE_KEY:random(),APEX_PRIVATE_ISSUE_READER:random(),APEX_PRIVATE_CLOUDFLARE:random(),
    APEX_PRIVATE_DESEC:random(),APEX_RECOVERY_KEY_PIN:random(),
    APEX_RECOVERY_SERVICE:{identify:()=>recoveryGrant(env.APEX_RECOVERY_KEY_PIN),read(){assert.fail();},replace(){assert.fail();}},APEX_PRIVATE_ADMISSION:'disabled',
    APEX_PRIVATE_CHAT:'https://chat.googleapis.com/v1/spaces/test/messages?key=mock&token=mock',
    APEX_PRIVATE_HEARTBEAT:'https://sm.hetrixtools.net/hb/?s=mock',
    APEX_PRIVATE_OBSERVER:{observe(){assert.fail('unexpected observation');},async attest(nonce){
      const message='sam-apex-observer-profile-v1\n'+nonce+'\n'+profile.custody.access.witness;
      return Buffer.from(await crypto.subtle.sign('Ed25519',observer.privateKey,Buffer.from(message))).toString('hex');
    }}});
  const managed=accountFlow?await simulatedAccounts(f.manifest.objectId,()=>now):null;
  if(managed)Object.assign(env,managed.pins);
  const profile=await prepareCustody(env);
  Object.assign(f.manifest,profile);
  const signature=await f.signFirst();
  const start=async overrides=>{
    let ready;
    const Class=nativeCoordinatorClass(class {},localEvidence);
    const instance=new Class({storage:f.storage,id:f.id,blockConcurrencyWhile:fn=>{ready=fn();}},
      {...env,APEX_PRIVATE_ADMISSION:'enabled',...overrides});
    await ready;
    return instance;
  };
  const install=(e,clock,seed=input)=>f.install(e,clock,seed);
  return {...f,signature:managed?await managed.sign(signature.body):signature,managed,start,env,install};
}

test('private provisioning stores fingerprints atomically, starts locked and rejects substitutions after restart',async t=>{
  t.mock.method(Date,'now',()=>now);
  const f=await deployableFixture(t),{env,signature}=f;
  const status=()=>privateEnvelope(f,{op:'status'});
  assert.equal((await (await f.start()).brokerRequest(await status())).accepted,false);
  for(const [name,value] of Object.entries({
    APEX_PRIVATE_ISSUE_READER:random(),APEX_ACTIONS_WAKE_KEY:env.APEX_ADMISSION_ACTIONS_KEY,
    APEX_PRIVATE_RECOVERY:env.APEX_PRIVATE_DESEC,APEX_REQUEST_PUBLIC_KEY:random(),
    APEX_RECOVERY_KEY_PIN:random(),APEX_RECOVERY_SERVICE:{...env.APEX_RECOVERY_SERVICE,identify:random},
    APEX_PRIVATE_ADMISSION:'enabled',APEX_PRIVATE_OBSERVER:null,APEX_REQUEST_SIGNING_PKCS8:'bad',
    APEX_OBSERVER_PUBLIC_KEY:env.APEX_AUDIT_PUBLIC_KEY,APEX_REVIEWED_REVISION:'2'.repeat(40)})){
    const original=env[name];env[name]=value;
    assert.equal(await f.install(signature),false,name);
    env[name]=original;
    assert.equal(f.kv.list({limit:1}).length,0);
  }
  const roles=f.manifest.custody.roles,old=roles.broker;
  roles.broker=random();
  assert.equal(await f.install(signature),false);
  assert.equal(await f.install(await f.signFirst()),false);
  roles.broker=old;
  assert.equal(await f.install(signature),true);
  f.reopen();
  assert.deepEqual(f.kv.get('native-pins-v1'),{...f.manifest.grants,issues:f.manifest.custody.access.issues});
  assert.equal(f.kv.get('native-actions-policy-v1').enabled,false);
  const serialized=JSON.stringify(f.kv.list({limit:100}));
  for(const key of ['APEX_REQUEST_SIGNING_PKCS8','APEX_PRIVATE_DESEC','APEX_PRIVATE_CLOUDFLARE',
    'APEX_RECOVERY_KEY_PIN','APEX_PRIVATE_CHAT','APEX_PRIVATE_HEARTBEAT','APEX_PRIVATE_ISSUE_READER',
    'APEX_ACTIONS_WAKE_KEY','APEX_ADMISSION_ACTIONS_KEY','APEX_ADMISSION_NORTHFLANK_KEY'])
    assert.ok(!serialized.includes(env[key]),key);
  const started=await f.start({APEX_PRIVATE_OBSERVER:undefined});
  assert.equal((await started.brokerRequest(await status())).accepted,true);
  assert.equal((await started.brokerRequest(await privateEnvelope(f,{op:'status'},PRIVATE_PATH,'northflank'))).accepted,false);
  for(const overrides of [{APEX_PRIVATE_ADMISSION:'disabled'},{APEX_PRIVATE_DESEC:random()},
    {APEX_AUDIT_PUBLIC_KEY:random()},{APEX_OPERATOR_ACCESS_BINDING:random()},{APEX_OPERATOR_EVIDENCE_BINDING:random()},{APEX_ADMISSION_NORTHFLANK_KEY:random()}]){
    assert.equal((await (await f.start(overrides)).brokerRequest(await status())).accepted,false);
  }
  await assert.rejects(boundObserver({...env,APEX_REQUEST_SIGNING_PKCS8:'bad'},roles));
  const saved=f.kv.get('native-custody-v1');
  f.kv.put('native-custody-v1',{...saved,revision:'f'.repeat(40)});
  assert.equal((await (await f.start()).brokerRequest(await status())).accepted,false);
});

test('managed account approvals require two signatures and the pinned account policy at enrollment and restart',async t=>{
  t.mock.method(Date,'now',()=>now);
  const f=await deployableFixture(t),{signature,manifest,env}=f;
  const initial=structuredClone(manifest.custody);
  assert.equal(initial.version,4);
  assert.equal(initial.operatorPolicy,'cloudflare-access-evidence-v1');
  assert.deepEqual(initial.accounts,accountContext(env));
  assert.equal(await f.install(await operators.sign(signature.body)),false);
  for(const change of [{APEX_OPERATOR_ACCESS_BINDING:random()},{APEX_OPERATOR_EVIDENCE_BINDING:random()}]){
    assert.equal(await f.install(await operators.sign(signature.body,accountContext({...env,...change}))),false);
  }
  await assert.rejects(prepareCustody({...env,APEX_OPERATOR_OBJECT_ID:random()}));
  await assert.rejects(prepareCustody({...env,APEX_OPERATOR_EVIDENCE_BINDING:undefined}));
  await assert.rejects(prepareCustody({...env,APEX_OPERATOR_EVIDENCE_BINDING:env.APEX_OPERATOR_ACCESS_BINDING}));
  for(const role of ['approval','verification']){
    const other=role==='approval'?'verification':'approval';
    assert.equal(await f.install({...signature,[role]:signature[other]}),false);
    assert.equal(await f.install({...signature,[role]:undefined}),false);
  }
  await assert.rejects(prepareCustody({...env,APEX_OPERATOR_VERIFIER_PUBLIC_KEY:initial.roles.approval}));
  for(const policy of [undefined,'single-key','github-google-managed-v1','two-person','single-owner-two-devices-v1']){
    if(policy===undefined)delete manifest.custody.operatorPolicy;
    else manifest.custody.operatorPolicy=policy;
    assert.equal(await f.install(signature),false);
    assert.equal(await f.install(await f.signFirst()),false);
    assert.equal(f.kv.list({limit:1}).length,0);
  }
  manifest.custody=initial;
  assert.equal(await f.install(signature),true);
  f.reopen();
  const saved=f.kv.get('native-custody-v1');
  assert.equal(saved.operatorPolicy,initial.operatorPolicy);
  f.kv.put('native-custody-v1',{...saved,operatorPolicy:'single-key'});
  assert.equal((await (await f.start()).brokerRequest(await privateEnvelope(f,{op:'status'}))).accepted,false);
});

test('a failed pin write rolls back ownership, checkpoints and signing metadata',async t=>{
  const f=await deployableFixture(t),put=f.kv.put;
  f.kv.put=(key,value)=>{if(key==='native-pins-v1')throw Error('fixture disk');put(key,value);};
  await assert.rejects(f.install(f.signature),/fixture disk/);
  f.reopen();
  assert.equal(f.kv.list({limit:1}).length,0);
});

// Fault the SQLite transaction immediately after each individual write.
// A new approval is prepared on every attempt. Never retry a live operation.
async function interruptWrites(f,writeCount,attempt){
  const rows=()=>f.storage.sql.exec('SELECT k,v FROM _cf_KV ORDER BY k').toArray();
  const before=rows(),put=f.kv.put;
  for(let point=1;point<=writeCount;point++){
    let n=0;
    f.kv.put=(k,v)=>{
      put(k,v);
      if(++n===point)throw Error('simulated write failure');
    };
    try{await assert.rejects(attempt,/simulated write failure/);}
    finally{f.kv.put=put;}
    f.reopen();
    assert.deepEqual(rows(),before,'partial durable state after write '+point);
  }
  let actual=0;
  f.kv.put=(k,v)=>{actual++;put(k,v);};
  try{assert.equal(await attempt(),true);}
  finally{f.kv.put=put;}
  assert.equal(actual,writeCount,'update the interruption matrix for all transaction writes');
  f.reopen();
}

for(const accountFlow of [false,true])test('dual-signed transfer rotates provider fingerprints in both directions, simulated Access='+accountFlow,async t=>{
  t.mock.method(Date,'now',()=>now);
  const f=await deployableFixture(t,accountFlow);
  if(accountFlow){
    await interruptWrites(f,14,async()=>f.install(await f.managed.sign((await f.signFirst()).body)));
  }else assert.equal(await f.install(f.signature),true);
  assert.equal(await f.install(f.signature),false);
  const ledger=f.kv.get('globalping-budget-v1');
  const {env}=f;
  for(const [from,to] of [['actions','northflank'],['northflank','actions']]){
    const current=f.kv.get('native-pins-v1');
    const transfer=async(op,grants,e=env)=>{
      const s=f.state(),activate=op==='activate',ev=()=>({at:now,receipt:random()});
      const b={version:1,scope:'apex-a-aaaa-only',op,from,to,epoch:s.epoch,stateDigest:await sha256(snapshot(s)),
        stamp:now,nonce:random().slice(0,32),drain:{writer:from,schedulerDisabled:true,runningJobs:0,
          activeProcesses:0,clientRequests:0,evidence:ev()},
        fences:map(k=>({scope:'apex-a-aaaa-only',oldGrant:current[k],oldGrantDenied:true,
          newGrant:activate?grants[k]:null,newGrantScoped:activate,evidence:ev()})),
        settlement:map(k=>({stage:'not-in-plan',terminal:true,pending:0,disposition:'settled',
          baseline:f.values[k],readback:f.values[k],evidence:ev()})),
        ...(activate?{seedDigest:f.seed.manifest.seedDigest}:{}),control:activate?control:null,
        ordinaryCheckpoint:activate?f.seed.manifest.ordinaryCheckpoint:null};
      const proof=accountFlow?await f.managed.sign(JSON.stringify(b)):await operators.sign(JSON.stringify(b),accountContext(env));
      return transferCustody(f.storage,proof,e,()=>now,activate?f.input:undefined);
    };
    if(accountFlow)await interruptWrites(f,6,()=>transfer('freeze'));
    else assert.equal(await transfer('freeze'),true);
    for(const k of ['cloudflare','desec'])env['APEX_PRIVATE_'+k.toUpperCase()]=random();
    env.APEX_RECOVERY_KEY_PIN=random();
    const {grants}=await prepareCustody(env);
    f.reopen();
    assert.equal(f.state().owner,null);
    assert.equal(await transfer('activate',grants,{...env,APEX_PRIVATE_ADMISSION:'enabled'}),false);
    assert.equal(await transfer('activate',grants,{...env,APEX_PRIVATE_OBSERVER:{
      ...env.APEX_PRIVATE_OBSERVER,attest:async()=> '0'.repeat(128)}}),false);
    assert.equal(await transfer('activate',grants,{...env,APEX_RECOVERY_SERVICE:{...env.APEX_RECOVERY_SERVICE,identify:random}}),false);
    assert.equal(await transfer('activate',map(random)),false);
    assert.equal(await transfer('activate',grants,{...env,APEX_OBSERVER_PUBLIC_KEY:random()}),false);
    assert.equal(f.state().owner,null);
    if(accountFlow)await interruptWrites(f,6,()=>transfer('activate',grants));
    else assert.equal(await transfer('activate',grants),true);
    f.reopen();
    assert.equal(f.state().owner,to);
    assert.deepEqual(f.kv.get('native-pins-v1'),{...grants,issues:current.issues});
    assert.equal(f.kv.get('native-actions-policy-v1').enabled,false);
    assert.equal((await (await f.start()).brokerRequest(await privateEnvelope(f,{op:'status'},PRIVATE_PATH,from))).accepted,false);
    assert.deepEqual(f.kv.get('globalping-budget-v1'),ledger);
    assert.equal((await (await f.start()).brokerRequest(await privateEnvelope(f,{op:'status'},PRIVATE_PATH,to))).accepted,true);
  }
});

test('native enrollment digest matches review and consumes the signed probe budget once',async t=>{
  const f=await deployableFixture(t),{objectId,oldGrants,probeHistory}=f.manifest;
  const report=await enrollmentReview({env:f.env,input:f.input,objectId,oldGrants,probeHistory,drained:now,clock:()=>now});
  assert.equal(report.manifestDigest,await sha256(snapshot(f.manifest)));
  assert.equal(f.kv.list({limit:1}).length,0);
  assert.equal(await f.install(f.signature),true);
  f.reopen();
  assert.equal(await f.install(f.signature),false);
  assert.deepEqual(Object.values(f.kv.get('globalping-budget-v1').minutes),[report.reserved]);
  assert.equal(report.reserved,130);
});
for(const fault of ['missing ledger','missing checkpoint history','incomplete minute','witness v1','no witness','provider mismatch','rollover']){
  test('native installer rejects newly signed '+fault+' before any ownership write',async t=>{
    const f=await deployableFixture(t),{manifest,env}=f;
    if(fault==='missing ledger')delete manifest.probeHistory;
    if(fault==='incomplete minute')delete manifest.probeHistory.minutes[Math.floor(now/60000)-2];
    if(fault==='no witness')delete env.APEX_WITNESS_PROFILE;
    if(fault==='witness v1'){
      const cfg=JSON.parse(env.APEX_WITNESS_PROFILE);delete cfg.authority;
      env.APEX_WITNESS_PROFILE=JSON.stringify(cfg);
    }
    if(fault==='missing checkpoint history'){
      delete f.input.payload.bunny.probe_minutes;
      Object.assign(manifest,(await prepareBaseline(f.input)).manifest);
    }
    if(fault==='provider mismatch'){
      f.input.payload.A.providers.desec=[];
      Object.assign(manifest,(await prepareBaseline(f.input)).manifest);
    }
    Object.assign(manifest,await prepareCustody(env));
    const stamp=fault==='rollover'?now-now%60000-1:now;
    if(fault==='rollover'){
      const h=manifest.probeHistory;
      h.at=stamp;
      const minute=Math.floor(now/60000);
      delete h.minutes[minute];h.minutes[minute-64]=0;
    }
    const signature=await f.signFirst(b=>{
      b.stamp=b.drain.evidence.at=stamp;
      for(const k of stages)b.fences[k].evidence.at=b.settlement[k].evidence.at=stamp;
    });
    if(fault==='rollover'){
      const review=await enrollmentReview({env,input:f.input,...manifest,drained:stamp,clock:()=>stamp});
      assert.equal(review.manifestDigest,await sha256(snapshot(manifest)));
    }
    assert.equal(await f.install(signature),false);
    f.reopen();assert.deepEqual(f.kv.list({limit:1}),[]);
  });
}

import {reviewSnapshot,reviewSignedSnapshot} from './release_review.mjs';
import {encode as canonicalFile} from './native_inventory.mjs';
import {reviewedPin,reviewedRecoveryGrant} from './recovery_binding.mjs';
test('release review binds both exact files and all signed minutes without installing',async t=>{
  const f=await deployableFixture(t,true),{env,input,manifest}=f;
  const pin=reviewedPin('enrollment');
  Object.assign(env,{APEX_RECOVERY_ROLE:'enrollment',APEX_RECOVERY_KEY_PIN:pin});
  env.APEX_RECOVERY_SERVICE.identify=()=>reviewedRecoveryGrant('enrollment',pin);
  Object.assign(input.payload.A,{pending:[],alert:null});
  input.payload.bunny.pending=[];
  Object.assign(manifest,(await prepareBaseline(input)).manifest,await prepareCustody(env));
  const file=canonicalFile(input.saved);
  const sign=async()=>f.managed.sign((await f.signFirst()).body);
  const options={env,input,manifest,ordinaryFile:file,recoveryFile:file,envelope:await sign(),clock:()=>now};
  const result=await reviewSignedSnapshot(options);
  assert.equal(result.buckets,64);
  assert.equal(result.reserved,130);
  assert.equal(result.installed,false);
  assert.equal(result.manifestDigest,await sha256(snapshot(manifest)));
  await assert.rejects(reviewSnapshot({...options,recoveryFile:file+'\n'}));
  await assert.rejects(reviewSignedSnapshot({...options,clock:()=>now+30001}));
  await assert.rejects(reviewSignedSnapshot({...options,env:{...env,APEX_PRIVATE_ADMISSION:'enabled'}}));
  for(const q of [input.payload.A.pending,input.payload.bunny.pending,input.payload.alerts]){
    q.push('unsettled');await assert.rejects(reviewSnapshot(options));q.pop();
  }
  input.payload.A.providers.desec=[];
  await assert.rejects(reviewSignedSnapshot(options));
  input.payload.A.providers.desec=input.desec.find(r=>r.type==='A').records.slice().sort();
  const first=Math.floor(now/60000)-63;
  manifest.probeHistory.minutes[first]=1;
  await assert.rejects(reviewSignedSnapshot(options));
  delete manifest.probeHistory.minutes[first];
  await assert.rejects(reviewSignedSnapshot({...options,envelope:await sign()}));
  assert.deepEqual(f.kv.list({limit:1}),[]);
});
