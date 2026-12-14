import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes,createHmac} from 'node:crypto';
import {bindCustody,transferCustody} from './private_custody.mjs';
import {initialState,transition} from './state.mjs';
import {canonical,BROKER_PATH} from './writer_admission.mjs';
import {snapshot,sha256,signedBytes} from './operator_handoff.mjs';

const random=()=>randomBytes(32).toString('hex');
const stages=['cloudflare','desec','recovery'];
const map=f=>Object.fromEntries(stages.map(k=>[k,f(k)]));
const now=1797123200000;
const control=Object.fromEntries(['4','25','32'].map(k=>[k,{mode:'START',revision:'2000-01-01T00:00:00Z'}]));
const cp={digest:random(),records:['192.0.2.1']};
const ledger=()=>({lastNow:0,entries:[]});
function fixture(t){
  const dir=mkdtempSync(join(tmpdir(),'apex-rehearse-'));
  let db;
  const reopen=()=>{
    db?.close();db=new DatabaseSync(join(dir,'state.db'));
    db.exec('PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT)');
  };
  reopen();t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});
  const kv={
    get:k=>{const row=db.prepare('SELECT v FROM kv WHERE k=?').get(k);return row&&JSON.parse(row.v);},
    put:(k,v)=>db.prepare('INSERT OR REPLACE INTO kv VALUES(?,?)').run(k,JSON.stringify(v))
  };
  const storage={kv,transactionSync(fn){
    db.exec('BEGIN IMMEDIATE');
    try{const r=fn();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}
  }};
  const state=()=>kv.get('apex-v1');
  const put=s=>kv.put('apex-v1',s);
  const change=(actor,c)=>put(transition(state(),actor,c).state);
  put(transition(initialState(),'operator',{op:'activate',owner:'actions',control,epoch:0,
    ordinaryCheckpoint:cp,evidence:random()}).state);
  kv.put('apex-auth-v1',ledger());

  const admission={APEX_ADMISSION_ACTIONS_KEY:random(),APEX_ADMISSION_NORTHFLANK_KEY:random()};
  const env={...admission,APEX_OPERATOR_APPROVAL_KEY:random(),APEX_OPERATOR_VERIFIER_KEY:random()};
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
    if(ordinary){
      for(const obj of [trusted.targets,trusted.journal.targets]){obj.recovery=obj.cloudflare;delete obj.cloudflare;}
      trusted.ordinaryCheckpoint=cp;
    }
    change(s.owner,{op:'reserve',epoch:s.epoch,kind:ordinary?'ordinary-normal':'routine',issue:null,mode:null,
      control,previousOrdinaryCheckpoint:cp.digest,plan:trusted});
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
  kv.put('operator-ledger-v1',{...ledger(),handoff:null,enrolled:{owner:'actions',grants:old}});
  async function transfer(op,from,to){
    const s=state(),fresh=map(random),activate=op==='activate';
    const evidence=()=>({at:now,receipt:random()});
    const body=JSON.stringify({version:1,scope:'apex-a-aaaa-only',op,from,to,epoch:s.epoch,
      stateDigest:await sha256(snapshot(s)),stamp:now,nonce:random().slice(0,32),
      drain:{writer:from,schedulerDisabled:true,runningJobs:0,activeProcesses:0,clientRequests:0,evidence:evidence()},
      fences:map(k=>({scope:'apex-a-aaaa-only',oldGrant:old[k],oldGrantDenied:true,
        newGrant:activate?fresh[k]:null,newGrantScoped:activate,evidence:evidence()})),
      settlement:map(k=>({stage:s.active?.stages[k]??'not-in-plan',terminal:true,pending:0,
        disposition:'settled',baseline:values[k],readback:values[k],evidence:evidence()})),
      control:activate?control:null,ordinaryCheckpoint:activate?cp:null});
    const digest=await sha256(body);
    const mac=(key,role)=>createHmac('sha256',Buffer.from(key,'hex')).update(signedBytes(role,digest)).digest('hex');
    const ok=await transferCustody(storage,{body,approval:mac(env.APEX_OPERATOR_APPROVAL_KEY,'approval'),
      verification:mac(env.APEX_OPERATOR_VERIFIER_KEY,'verification')},env,()=>now);
    if(ok&&activate){
      old=fresh;
      for(const s of stages)providers[s].grantId=fresh[s];
    }
    return ok;
  }
  return {state,reopen,bind,sign,reserve,transfer,calls,reads,fault,values,providers,kv,sink,admission,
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
