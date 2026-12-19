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
test('conservative bootstrap, 220 routine reservations, restart and ownership transfer',ctx=>{
  const f=fixture(ctx);
  assert.equal(f.reserve(1).accepted,false);
  assert.equal(f.seed().accepted,true);assert.equal(f.seed().accepted,false);
  assert.equal(f.reserve(1).result.reserved,false);
  f.advance(64*60000);
  for(let i=0;i<54;i++)assert.equal(f.reserve(4).result.reserved,true);
  assert.equal(f.reserve(4).result.used,220);
  f.reopen();assert.equal(f.reserve(1).result.reserved,false);
  f.operator({op:'freeze',epoch:f.get().epoch,evidence:h('f')});
  f.operator({op:'activate',owner:'northflank',epoch:f.get().epoch,control,evidence:h('d'),ordinaryCheckpoint});
  assert.equal(f.reserve(1,'routine','actions').accepted,false);
  assert.equal(f.reserve(1).result.reserved,false);
  assert.equal(f.seed().accepted,false);
  f.advance(64*60000);
  assert.equal(f.reserve(4).result.used,4);
});
test('last 30 require a pending Bunny START, survive restart and cannot exceed 250',ctx=>{
  const f=fixture(ctx);f.seed();f.advance(64*60000);
  for(let i=0;i<54;i++)assert.ok(f.reserve(4).result.reserved);
  assert.equal(f.reserve(3).result.used,219);
  assert.deepEqual(f.reserve(2).result,{used:219,limit:220,reserved:false});
  assert.equal(f.reserve(1).result.used,220);
  assert.equal(f.reserve(1,'start').accepted,false);
  const start={...control,'25':{mode:'START',revision:'2026-12-13T00:02:00Z'}};
  assert.ok(f.request({op:'observe',control:start}).accepted);
  assert.equal(f.reserve(1,'routine').accepted,false);
  for(const n of [...Array(6).fill(1),...Array(6).fill(4)])assert.ok(f.reserve(n,'start').result.reserved);
  f.reopen();
  assert.deepEqual(f.reserve(1,'start').result,{used:250,limit:250,reserved:false});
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
test('atomic notification collection, legacy ambiguity and restart-safe delivery claims',ctx=>{
  const f=fixture(ctx);f.seed();
  const payload={...f.cp().payload,A:{pending:['legacy message']},alerts:[{rrtype:'A',kind:'https_failure',records:['8.8.8.8'],added:[],removed:[]}]};
  f.request({op:'checkpoint-save',...f.context(),generation:1,source:h('b'),payload});
  const collect={op:'notification-collect',...f.context(),generation:2};
  assert.equal(f.request(collect,'northflank').accepted,false);
  const put=f.storage.kv.put;
  f.storage.kv.put=(k,v)=>{if(k==='routine-checkpoint-v1')throw Error('checkpoint unavailable');return put(k,v);};
  assert.throws(()=>f.request(collect));
  assert.equal(f.request({op:'notification-list',after:0}).result.items.length,0);
  f.storage.kv.put=put;
  assert.equal(f.request(collect).result.collected,2);
  f.reopen();assert.equal(f.cp().payload.alerts.length,0);assert.equal(f.cp().payload.A.pending.length,0);
  assert.equal(f.request(collect).accepted,false);
  const items=f.request({op:'notification-list',after:0}).result.items;
  const [pending,legacy]=items;
  assert.equal(pending.status,'pending');assert.equal(legacy.status,'held-legacy');
  assert.equal(f.request({op:'notification-begin',seq:legacy.seq}).accepted,false);
  const claim=f.request({op:'notification-begin',seq:pending.seq}).result.claim;
  f.reopen();assert.equal(f.request({op:'notification-begin',seq:pending.seq}).accepted,false);
  assert.equal(f.request({op:'notification-ack',seq:pending.seq,claim},'northflank').accepted,false);
  assert.equal(f.request({op:'notification-ack',seq:pending.seq,claim:'wrong'}).accepted,false);
  assert.equal(f.request({op:'notification-ack',seq:pending.seq,claim}).result.acknowledged,true);
  assert.equal(f.request({op:'notification-list',after:0}).result.items.length,1);
});
test('heartbeat admission requires a fresh, settled exact checkpoint and deduplicates minute across restart',ctx=>{
  const f=fixture(ctx);f.seed();
  const record={op:'cycle-record',status:'verified',duration_ms:2000,...f.context(),generation:1,saved_at:f.cp().savedAt};
  assert.equal(f.request(record).accepted,false); // seed is not a real scheduled verification
  assert.equal(f.request({...record,generation:2}).accepted,false);
  assert.equal(f.request(record,'northflank').accepted,false);
  f.advance(61000);assert.equal(f.request(record).accepted,false);
  assert.equal(f.request({op:'checkpoint-save',...f.context(),generation:1,source:h('a'),payload}).result.generation,1);
  const fresh={...record,saved_at:f.cp().savedAt};
  const first=f.request(fresh).result;
  assert.equal(first.heartbeat,true);
  f.reopen();assert.equal(f.request(fresh).result.heartbeat,false);
  f.advance(59000);assert.equal(f.request(fresh).result.heartbeat,false);
  assert.equal(f.request({op:'cycle-ack',minute:first.minute,claim:'bad'}).accepted,false);
  assert.equal(f.request({op:'cycle-ack',minute:first.minute,claim:first.claim}).result.acknowledged,true);
  const stop={...control,'25':{mode:'STOP',revision:'2026-12-13T00:01:00Z'}};
  f.request({op:'observe',control:stop});
  assert.equal(f.request(fresh).accepted,false);
});
test('monthly queue immutable per previous UTC month, survives crash',ctx=>{
  const f=fixture(ctx);const m=new Date(t);m.setUTCDate(1);m.setUTCMonth(m.getUTCMonth()-1);
  const month=m.toISOString().slice(0,7);
  assert.equal(f.request({op:'notification-monthly',month:'2020-01',message:'duplicate'}).accepted,false);
  assert.equal(f.request({op:'notification-monthly',month,message:'original'}).result.queued,true);
  f.reopen();assert.equal(f.request({op:'notification-monthly',month,message:'replacement'}).result.queued,true);
  const [item]=f.request({op:'notification-list',after:0}).result.items;
  assert.equal(f.request({op:'notification-get',seq:item.seq}).result.payload.message,'original');
  assert.equal(f.request({op:'notification-list',after:item.seq}).result.items.length,0);
});
test('monthly managed change counts exclude ordinary-only operations',async ctx=>{
  const f=fixture(ctx),{recordCompletion}=await import('./notification_store.mjs');
  const row={type:'A',comment:'SAM managed apex IPv4 backup'};
  const a={kind:'routine',epoch:99,plan:{journal:{before:{'1.2.3.4':['old',row]},
    initial:{A:{records:['1.2.3.4','8.8.8.8']}},
    targets:{cloudflare:{'2.3.4.5':row,'9.9.9.9':{type:'A',comment:'ordinary'}},
      desec:{A:{records:['2.3.4.5','9.9.9.9']}}}}}};
  recordCompletion(f.storage.sql,a,t);
  recordCompletion(f.storage.sql,{...a,kind:'ordinary-normal'},t);
  f.reopen();
  const d=f.storage.sql.exec('SELECT payload FROM warm_days').toArray().map(r=>JSON.parse(r.payload));
  assert.deepEqual(d[0].changes,{A:[2,2],AAAA:[0,0]});
  assert.equal(d[0].changed_runs,1);
  const [item]=f.request({op:'notification-list',after:0}).result.items;
  assert.equal(item.kind,'routine');
  assert.equal(f.request({op:'notification-get',seq:item.seq}).result.payload.delta.A.desec.added[0],'2.3.4.5');
});
test('separate legacy Chat artifact import is durable, deduplicated and never sent automatically',ctx=>{
  const f=fixture(ctx);const c={op:'notification-import',...f.context(),
    event_id:'12345678-1234-1234-1234-123456789abc',observed_at:t-1,message:'legacy pending'};
  assert.equal(f.request(c,'northflank').accepted,false);
  assert.equal(f.request(c).result.imported,true);
  f.reopen();assert.equal(f.request(c).result.imported,true);
  const items=f.request({op:'notification-list',after:0}).result.items;
  assert.equal(items.length,1);assert.equal(items[0].status,'held-legacy');
  assert.equal(f.request({op:'notification-begin',seq:items[0].seq}).accepted,false);
});

test('Python control property order matches canonical JS vector without accepting stale values',ctx=>{
  const f=fixture(ctx);
  const reversed=Object.fromEntries(Object.entries(control).map(([k,v])=>[k,{mode:v.mode,revision:v.revision}]));
  const request={op:'checkpoint-seed',epoch:f.get().epoch,control:reversed,source:h('a'),payload};
  assert.equal(f.request(request).accepted,true);
  f.advance(64*60000);
  assert.equal(f.request({op:'probe-reserve',epoch:f.get().epoch,control:reversed,scope:'routine',count:4}).result.used,4);
  const changed={...reversed,'4':{mode:'STOP',revision:reversed['4'].revision}};
  assert.equal(f.request({op:'probe-reserve',epoch:f.get().epoch,control:changed,scope:'routine',count:4}).accepted,false);
});

test('a late or superseded heartbeat cannot report a recovery after restart',ctx=>{
  for(const cause of ['late','rollback','changed-control','new-proof','later-held']){
    const f=fixture(ctx);f.seed();f.advance(1000);
    const save=()=>f.request({op:'checkpoint-save',...f.context(),generation:1,source:h('a'),payload});
    assert.ok(save().accepted);
    const c={op:'cycle-record',status:'verified',duration_ms:500,...f.context(),generation:1,saved_at:f.cp().savedAt};
    const first=f.request(c).result;
    assert.ok(first.heartbeat);
    f.reopen();
    if(cause==='late')f.advance(60000);
    if(cause==='rollback')f.advance(-1);
    if(cause==='changed-control'){
      const stop={...control,'25':{mode:'STOP',revision:'2026-12-13T00:01:00Z'}};
      assert.ok(f.request({op:'observe',control:stop}).accepted);
    }
    if(cause==='new-proof'){f.advance(1000);assert.ok(save().accepted);}
    if(cause==='later-held'){
      f.advance(50000);
      assert.ok(f.request({...c,status:'held'}).result.recorded);
    }
    assert.equal(f.request({op:'cycle-ack',minute:first.minute,claim:first.claim}).accepted,false,cause);
    assert.equal(f.storage.sql.exec('SELECT COUNT(*) AS n FROM warm_cycles WHERE proof IS NOT NULL').toArray()[0].n,1);
  }
});
