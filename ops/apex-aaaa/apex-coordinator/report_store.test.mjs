import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {initializeReports,enqueueReport,operateReport} from './report_store.mjs';
import {initialState,transition} from './state.mjs';
import {applyVerified} from './writer_admission.mjs';
const t=1797123200000, h=x=>x.repeat(64);
const control=Object.fromEntries(['4','25','32'].map(k=>[k,{revision:'2026-12-13T00:00:00Z',mode:'START'}]));
const cp={digest:h('c'),records:['8.8.8.8']};
const active=()=>transition(initialState(),'operator',{op:'activate',owner:'actions',epoch:0,control,evidence:h('e'),ordinaryCheckpoint:cp}).state;
const completion={kind:'switch',issue:'4',epoch:2,outcome:'verified',control,plan:{journal:{detail:{event_at:'2026-12-13T00:00:00Z'}}}};
function fixture(ctx){
  const dir=mkdtempSync(join(tmpdir(),'sam-report-')),file=join(dir,'db.sqlite');let db;
  const sql={exec(query,...args){const st=db.prepare(query);return {toArray:()=>st.all(...args),...(!query.startsWith('SELECT')?(st.run(...args),{}):{})};}};
  const reopen=()=>{db?.close();db=new DatabaseSync(file);initializeReports(sql);};
  reopen();ctx.after(()=>{db?.close();rmSync(dir,{recursive:true,force:true});});
  return {sql,reopen,transaction(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}};
}
test('receipt persists separately from subsequent last journal; delivery claim survives restart',ctx=>{
  const f=fixture(ctx);let state=active();
  f.transaction(()=>enqueueReport(f.sql,completion,t));
  const run=(c,actor='actions',id='actions:nonce')=>f.transaction(()=>operateReport(f.sql,state,c,actor,id,t));
  assert.deepEqual(run({op:'report-list',after:0}),{epochs:[2]});
  assert.equal(run({op:'report-begin',epoch:2,seconds:5,operational:false,stage:'full'}),null);
  assert.equal(run({op:'report-begin',epoch:2,seconds:5,operational:false,stage:'api'},'northflank'),null);
  const claim=run({op:'report-begin',epoch:2,seconds:5,operational:false,stage:'api'});
  f.reopen();state={...state,last:{kind:'routine'}};
  assert.equal(run({op:'report-get',epoch:2}).completed_at,t);
  assert.equal(run({op:'report-begin',epoch:2,seconds:5,operational:false,stage:'api'}),null);
  assert.equal(run({op:'report-ack',epoch:2,stage:'api',claim:'wrong'}),null);
  assert.equal(run({op:'report-ack',epoch:2,stage:'api',claim:claim.claim}).status,'acknowledged');
  const next=run({op:'report-begin',epoch:2,seconds:5,operational:false,stage:'full'},'actions','actions:other');
  assert.ok(next);
  assert.equal(run({op:'report-ack',epoch:2,stage:'full',claim:next.claim}).finished,true);
  assert.deepEqual(run({op:'report-list',after:0}),{epochs:[]});
  assert.equal(run({op:'report-get',epoch:2}).delivery.full.status,'acknowledged');
});
test('rollback leaves no report and no success on incomplete transaction',ctx=>{
  const f=fixture(ctx);
  assert.throws(()=>f.transaction(()=>{enqueueReport(f.sql,completion,t);throw Error('storage failure');}));
  assert.deepEqual(operateReport(f.sql,active(),{op:'report-list',after:0},'actions','x',t),{epochs:[]});
});
test('only enrolled authenticated writer can claim; stale success held; ordinary API finishes',ctx=>{
  const f=fixture(ctx);let state=active();
  f.transaction(()=>enqueueReport(f.sql,{...completion,issue:'32'},t));
  let nonces={lastNow:0,entries:[]},n=0;
  function request(command,actor='actions'){
    const result=f.transaction(()=>applyVerified(state,nonces,{actor,stamp:t,nonce:String(++n).padStart(32,'0'),command},t,
      (c,a,id,now)=>operateReport(f.sql,state,c,a,id,now)));
    nonces=result.nonces;assert.equal(result.state,state);return result;
  }
  assert.equal(request({op:'report-list',after:0},'northflank').accepted,false);
  assert.equal(request({op:'report-begin',epoch:2,seconds:5,operational:false,stage:'cloudflare'}).accepted,false);
  state={...state,observed:{...control,'32':{revision:'2026-12-13T00:01:00Z',mode:'STOP'}}};
  assert.equal(request({op:'report-begin',epoch:2,seconds:5,operational:false,stage:'api'}).accepted,false);
  state=active();const claim=request({op:'report-begin',epoch:2,seconds:5,operational:false,stage:'api'}).result.claim;
  assert.equal(request({op:'report-ack',epoch:2,stage:'api',claim}).result.finished,true);
});

test('real admitted complete commits exact report with state and nonce; failed enqueue rolls all back',async ctx=>{
  const {commitWriterRequest}=await import('./writer_transaction.mjs');
  const f=fixture(ctx);
  f.sql.exec('CREATE TABLE IF NOT EXISTS state_kv (key TEXT PRIMARY KEY,value TEXT NOT NULL)');
  const storage={sql:f.sql,transactionSync:f.transaction,kv:{
    get:k=>{const rows=f.sql.exec('SELECT value FROM state_kv WHERE key=?',k).toArray();return rows.length?JSON.parse(rows[0].value):undefined;},
    put:(k,v)=>f.sql.exec('INSERT OR REPLACE INTO state_kv VALUES (?,?)',k,JSON.stringify(v))
  }};
  let state=active();
  const changed={...control,'4':{mode:'STOP',revision:'2026-12-13T00:00:01Z'}};
  const apply=c=>{const next=transition(state,'actions',c);state=next.state;return next.result;};
  apply({op:'observe',control:changed});
  const plan={source:h('a'),targets:{cloudflare:h('1'),desec:h('2')},ordinaryCheckpoint:null,
    journal:{before:{},initial:{A:null,AAAA:null},targets:{cloudflare:{},desec:{}},detail:{event_at:'2026-12-13T00:00:01Z'}}};
  const epoch=apply({op:'reserve',epoch:state.epoch,kind:'switch',issue:'4',mode:'STOP',control:changed,
    previousOrdinaryCheckpoint:cp.digest,plan}).epoch;
  for(const stage of ['cloudflare','desec']){
    apply({op:'begin-stage',epoch,stage,source:plan.source});
    apply({op:'receipt',epoch,stage,readback:plan.targets[stage]});
  }
  storage.kv.put('apex-v1',state);
  const admitted={actor:'actions',stamp:t,nonce:'0'.repeat(32),command:{op:'complete',epoch,source:plan.source}};
  // Force SQL failure after entering the state machine's completion.
  f.sql.exec('DROP TABLE switch_reports');
  assert.throws(()=>commitWriterRequest(storage,admitted,t));
  assert.deepEqual(storage.kv.get('apex-v1'),state);
  assert.equal(storage.kv.get('apex-auth-v1'),undefined);
  initializeReports(f.sql);
  assert.equal(commitWriterRequest(storage,admitted,t).accepted,true);
  f.reopen();
  assert.equal(storage.kv.get('apex-v1').active,null);
  assert.equal(storage.kv.get('apex-auth-v1').entries.length,1);
  const got=operateReport(f.sql,storage.kv.get('apex-v1'),{op:'report-get',epoch},'actions','x',t);
  assert.equal(got.completed_at,t);assert.deepEqual(got.completion,storage.kv.get('apex-v1').last);
  assert.equal(commitWriterRequest(storage,admitted,t).accepted,false);
});
test('publication evidence proceeds with uncertain Chat claim and persists exact timings',ctx=>{
  const f=fixture(ctx);let state=active();enqueueReport(f.sql,completion,t);
  const run=(op,stage,seconds=5,operational=false,actor='actions')=>f.transaction(()=>
    operateReport(f.sql,state,{op,epoch:2,stage,seconds,operational},actor,'actions:fixture',t));
  assert.equal(run('report-observe','cloudflare',6,true),null);
  assert.equal(run('report-observe','api',5,false,'northflank'),null);
  assert.equal(run('report-observe','api').seconds,5);
  assert.equal(run('report-begin','api',6),null); // cannot rewrite original timing
  assert.equal(run('report-begin','api').status,'in-flight');
  assert.equal(run('report-observe','cloudflare',6,true).seconds,6);
  assert.equal(run('report-observe','full',8,true).seconds,8);
  f.reopen();
  assert.equal(run('report-observe','cloudflare',99,true).seconds,6);
  const item=operateReport(f.sql,state,{op:'report-get',epoch:2},'actions','x',t);
  assert.equal(item.delivery.api.status,'in-flight');
  assert.equal(item.observations.full.seconds,8);
  assert.equal(run('report-begin','cloudflare',6,true),null); // no duplicate/ambiguous Chat claim
  state={...state,observed:{...control,'4':{mode:'STOP',revision:'2026-12-13T00:01:00Z'}}};
  assert.equal(run('report-observe','pending',100,false),null);
  assert.equal(run('report-observe','superseded',100,false).seconds,100);
});
