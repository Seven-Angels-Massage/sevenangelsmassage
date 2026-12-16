import {DatabaseSync} from 'node:sqlite';
import test from 'node:test';
import assert from 'node:assert/strict';
import {brokerFixture,receiverFixture} from './observer_rehearsal.mjs';
import {observerCapabilities} from './observer_runtime.mjs';
import {domain} from './native_inventory.mjs';
function database(t){
  const db=new DatabaseSync(':memory:');
  db.exec('CREATE TABLE _cf_KV(k TEXT PRIMARY KEY,v TEXT) WITHOUT ROWID');
  const storage={getAlarm:async()=>null,kv:{
    list:({limit})=>db.prepare('SELECT k FROM _cf_KV LIMIT ?').all(limit),
    get:k=>{const row=db.prepare('SELECT v FROM _cf_KV WHERE k=?').get(k);return row&&JSON.parse(row.v);},
    put:(k,v)=>db.prepare('INSERT OR REPLACE INTO _cf_KV VALUES(?,?)').run(k,JSON.stringify(v))
  },sql:{exec(q,...args){const stmt=db.prepare(q);if(!q.startsWith('SELECT'))stmt.run(...args);return {toArray:()=>stmt.all(...args)};}},
  transactionSync(fn){db.exec('BEGIN');try{const v=fn();db.exec('COMMIT');return v;}catch(e){db.exec('ROLLBACK');throw e;}}};

  t.after(()=>db.close());
  return storage;
}
test('observer accepts cleared alarm metadata but refuses pending work or previous state',async t=>{
  const storage=database(t),ctx={storage,id:{equals:x=>x===ctx.id,toString:()=>'8'.repeat(64)}};
  const install=()=>receiverFixture(ctx,'2'.repeat(64),'3'.repeat(64));
  storage.sql.exec('CREATE TABLE _cf_METADATA(key INTEGER PRIMARY KEY,value BLOB)');
  storage.getAlarm=async()=>123;
  await assert.rejects(install);
  storage.getAlarm=async()=>null;
  for(const table of ['prior','_cf_other']){
    storage.sql.exec('CREATE TABLE '+table+'(k TEXT)');
    await assert.rejects(install);
    storage.sql.exec('DROP TABLE '+table);
  }
  storage.sql.exec('CREATE VIEW previous AS SELECT 1');
  await assert.rejects(install);
  storage.sql.exec('DROP VIEW previous');
  storage.kv.put('prior',false);
  await assert.rejects(install);
  storage.sql.exec('DELETE FROM _cf_KV WHERE k=?','prior');
  assert.ok((await install()).config);
  await assert.rejects(install);
});
for(const actor of ['actions','northflank'])test(actor+' separated SQL replay claims and signed pre-spend',async t=>{
  const storage=database(t),ctx={storage:database(t),id:{equals:x=>x===ctx.id,toString:()=>'8'.repeat(64)}};
  let endpoint;
  const remote={async install(...args){endpoint=await receiverFixture(ctx,...args);return endpoint.config;},
    observe:(...args)=>endpoint.observe(...args),audit:()=>endpoint.audit()};
  const r=await brokerFixture(storage,remote,actor);
  assert.deepEqual(r,{owner:actor,used:234,posts:10,claims:1,replayDenied:true,passed:true});
  ctx.storage.kv.put('observer-claims-v1',null);
  await assert.rejects(remote.observe());
});
test('broker read capabilities are fixed, time limited and cannot be replayed',async t=>{
  const store=database(t),q={owner:'actions',epoch:5,generation:1,scope:'routine',at:1};
  const observed={'4':{mode:'START'}};
  const state={...q,observed,applied:observed,active:null};
  store.kv.put('apex-v1',state);store.kv.put('routine-checkpoint-v1',{generation:1});
  let calls=0,late;
  const cap=observerCapabilities(store,async name=>{
    assert.equal(name,'www.'+domain);
    return [{name,type:'CNAME',content:'sevenangelsmassage.pages.dev',proxied:++calls===1}];
  },async()=>({ok:true}),()=>1);
  await cap({body:JSON.stringify({challenge:q})},async(context,ready,confirm)=>{
    late=context;
    assert.equal(await ready(),true);
    assert.equal(await ready(),false);
    await assert.rejects(ready());
    assert.deepEqual(await confirm(),{ok:true});
    await assert.rejects(confirm());
    store.kv.put('apex-v1',{...state,owner:'northflank'});
    assert.throws(context);
  });
  store.kv.put('apex-v1',state);assert.throws(late);
});
