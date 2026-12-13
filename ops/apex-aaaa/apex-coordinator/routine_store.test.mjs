import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {initialState,transition} from './state.mjs';
import {initializeReports} from './report_store.mjs';
import {commitWriterRequest} from './writer_transaction.mjs';
const t=1797123200000,h=x=>x.repeat(64);
const control=Object.fromEntries(['4','25','32'].map(k=>[k,{revision:'2026-12-13T00:00:00Z',mode:'START'}]));
const ordinaryCheckpoint={digest:h('c'),records:['8.8.8.8']};
const payload={A:{fake:'A'},AAAA:{fake:'AAAA'},bunny:{fake:'bunny'},alerts:[]};
function fixture(ctx){
  const dir=mkdtempSync(join(tmpdir(),'sam-routine-')),file=join(dir,'db.sqlite');let db,seq=0,now=t;
  const sql={exec(query,...args){const st=db.prepare(query);if(query.startsWith('SELECT'))return {toArray:()=>st.all(...args)};st.run(...args);}};
  const reopen=()=>{db?.close();db=new DatabaseSync(file);sql.exec('CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY,value TEXT NOT NULL)');initializeReports(sql);};
  reopen();ctx.after(()=>{db?.close();rmSync(dir,{recursive:true,force:true});});
  const kv={get:k=>{const r=sql.exec('SELECT value FROM kv WHERE key=?',k).toArray()[0];return r?JSON.parse(r.value):undefined;},
    put:(k,v)=>sql.exec('INSERT OR REPLACE INTO kv VALUES (?,?)',k,JSON.stringify(v))};
  const storage={kv,sql,transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}};
  const get=()=>kv.get('apex-v1');
  function operator(c){kv.put('apex-v1',transition(get()??initialState(),'operator',c).state);}
  operator({op:'activate',owner:'actions',epoch:0,control,evidence:h('e'),ordinaryCheckpoint});
  function request(c,actor=get().owner,nonce=String(++seq).padStart(32,'0')){
    return commitWriterRequest(storage,{actor,stamp:now,nonce,command:c},now);
  }
  const context=()=>({epoch:get().epoch,control:get().observed});
  const seed=()=>request({op:'checkpoint-seed',...context(),source:h('a'),payload});
  const cp=()=>kv.get('routine-checkpoint-v1');
  const advance=ms=>{now+=ms;};
  const reserve=(count,scope='routine',actor=get().owner)=>request({op:'probe-reserve',...context(),scope,count},actor);
  return {storage,request,get,operator,context,seed,cp,advance,reserve,reopen};
}
test('conservative bootstrap, 250 shared reservations, restart and ownership transfer',ctx=>{
  const f=fixture(ctx);
  assert.equal(f.reserve(1).accepted,false);
  assert.equal(f.seed().accepted,true);assert.equal(f.seed().accepted,false);
  assert.equal(f.reserve(1).result.reserved,false);
  f.advance(64*60000);
  for(let i=0;i<62;i++)assert.equal(f.reserve(4).result.reserved,true);
  assert.equal(f.reserve(2).result.used,250);
  f.reopen();assert.equal(f.reserve(1).result.reserved,false);
  f.operator({op:'freeze',epoch:f.get().epoch,evidence:h('f')});
  f.operator({op:'activate',owner:'northflank',epoch:f.get().epoch,control,evidence:h('d'),ordinaryCheckpoint});
  assert.equal(f.reserve(1,'routine','actions').accepted,false);
  assert.equal(f.reserve(1).result.reserved,false);
  assert.equal(f.seed().accepted,false);
  f.advance(64*60000);
  assert.equal(f.reserve(4).result.used,4);
});
test('stale control/STOP/standby/replayed reservations never spend again',ctx=>{
  const f=fixture(ctx);f.seed();f.advance(64*60000);
  const nonce='f'.repeat(32),c={op:'probe-reserve',...f.context(),scope:'routine',count:4};
  assert.equal(f.request(c,'actions',nonce).result.used,4);
  assert.equal(f.request(c,'actions',nonce).accepted,false);
  assert.equal(f.reserve(1,'routine','northflank').accepted,false);
  const stop={...control,'25':{mode:'STOP',revision:'2026-12-13T00:01:00Z'}};
  assert.ok(f.request({op:'observe',control:stop}).accepted);
  assert.equal(f.request(c).accepted,false);
  assert.equal(f.reserve(4).accepted,false);
  const start={...stop,'25':{mode:'START',revision:'2026-12-13T00:02:00Z'}};
  f.request({op:'observe',control:start});
  assert.equal(f.reserve(4).accepted,false);
  assert.equal(f.reserve(4,'start').result.used,8);
});
test('unchanged checkpoint CAS, append-only alerts and restart',ctx=>{
  const f=fixture(ctx);f.seed();
  const next={...payload,bunny:{surveyed:'new'},alerts:[{fixture:1}]};
  const c={op:'checkpoint-save',...f.context(),generation:1,source:h('b'),payload:next};
  assert.equal(f.request(c).result.generation,2);
  f.reopen();assert.deepEqual(f.cp().payload,next);
  assert.equal(f.request(c).accepted,false);
  assert.equal(f.request({...c,generation:2,payload}).accepted,false);
  assert.equal(f.request({...c,generation:2}).result.generation,2);
});
test('changed checkpoint only commits after both real state-machine receipts; atomic rollback',ctx=>{
  const f=fixture(ctx);f.seed();
  const next={...payload,A:{fake:'new'},alerts:[{fixture:'queued'}]};
  const plan={source:h('a'),targets:{cloudflare:h('1'),desec:h('2')},ordinaryCheckpoint:null,
    journal:{before:{},initial:{A:null,AAAA:null},targets:{cloudflare:{},desec:{}},
      detail:{routineCheckpoint:{generation:1,payload:next}}}};
  const command={op:'reserve',...f.context(),kind:'routine',issue:null,mode:null,
    previousOrdinaryCheckpoint:ordinaryCheckpoint.digest,plan};
  assert.equal(f.request({...command,plan:{...plan,journal:{...plan.journal,detail:{}}}}).accepted,false);
  const epoch=f.request(command).result.epoch;
  assert.equal(f.cp().generation,1);
  assert.equal(f.request({op:'complete',epoch,source:plan.source}).accepted,false);
  for(const stage of ['cloudflare','desec']){
    assert.ok(f.request({op:'begin-stage',epoch,stage,source:plan.source}).accepted);
    assert.ok(f.request({op:'receipt',epoch,stage,readback:plan.targets[stage]}).accepted);
  }
  f.reopen();assert.equal(f.cp().generation,1);
  const put=f.storage.kv.put;
  f.storage.kv.put=(k,v)=>{if(k==='apex-v1')throw Error('state commit failure');return put(k,v);};
  assert.throws(()=>f.request({op:'complete',epoch,source:plan.source}));
  assert.equal(f.cp().generation,1);assert.equal(f.get().active.epoch,epoch);
  assert.deepEqual(f.request({op:'routine-report-list',after:0}).result.epochs,[]);
  f.storage.kv.put=put;
  assert.ok(f.request({op:'complete',epoch,source:plan.source}).accepted);
  f.reopen();assert.equal(f.get().active,null);assert.deepEqual(f.cp().payload,next);
  assert.equal(f.cp().source,plan.targets.cloudflare);
  assert.deepEqual(f.request({op:'routine-report-list',after:0}).result.epochs,[epoch]);
  const report=f.request({op:'routine-report-get',epoch}).result;
  assert.equal(report.completion.plan.targets.cloudflare,plan.targets.cloudflare);
  assert.equal(report.completion.plan.journal.detail.routineCheckpoint,undefined);
  assert.equal(f.request({op:'routine-report-get',epoch},'northflank').accepted,false);
});
test('Bunny START cannot reserve a provider write without prior durable probe charge',ctx=>{
  const f=fixture(ctx);f.seed();f.advance(64*60000);
  const start={...control,'25':{mode:'START',revision:'2026-12-13T00:01:00Z'}};
  f.request({op:'observe',control:start});
  const plan={source:h('a'),targets:{cloudflare:h('1'),desec:h('2')},ordinaryCheckpoint:null,
    journal:{before:{},initial:{A:null,AAAA:null},targets:{cloudflare:{},desec:{}},detail:{}}};
  const c={op:'reserve',...f.context(),kind:'switch',issue:'25',mode:'START',previousOrdinaryCheckpoint:ordinaryCheckpoint.digest,plan};
  assert.equal(f.request(c).accepted,false);
  assert.ok(f.reserve(4,'start').result.reserved);
  assert.ok(f.request(c).accepted);
});
