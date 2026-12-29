import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHmac,createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {verify,applyVerified,canonical,writerGateway,PATH,MAX_BODY} from './writer_admission.mjs';
import {initialState,transition} from './state.mjs';
const env={APEX_ADMISSION_ACTIONS_KEY:'a'.repeat(64),APEX_ADMISSION_NORTHFLANK_KEY:'b'.repeat(64)};
const now=1797123200000;
const h=x=>x.repeat(64);
const control=Object.fromEntries(['4','25','32'].map(k=>[k,{mode:'START',revision:'2026-12-13T00:00:00Z'}]));
const cp={digest:h('c'),records:['8.8.8.8']};
const activated=()=>transition(initialState(),'operator',{op:'activate',owner:'actions',epoch:0,control,evidence:h('e'),ordinaryCheckpoint:cp}).state;
function sign(command,{actor='actions',stamp=now,nonce='1'.repeat(32),key=env.APEX_ADMISSION_ACTIONS_KEY}={}){
  const body=JSON.stringify(command);stamp=String(stamp);
  const signature=createHmac('sha256',Buffer.from(key,'hex')).update(canonical(actor,stamp,nonce,createHash('sha256').update(body).digest('hex'))).digest('hex');
  return {actor,stamp,nonce,signature,body};
}
const blank=()=>({lastNow:0,entries:[]});
const plan={source:h('a'),targets:{recovery:h('1'),desec:h('2')},ordinaryCheckpoint:cp,
  journal:{before:{},initial:{A:null,AAAA:null},targets:{recovery:{},desec:{}},detail:{}}};
const reserve={op:'reserve',epoch:1,kind:'ordinary-normal',issue:null,mode:null,control,previousOrdinaryCheckpoint:cp.digest,plan};

test('exact bytes, differentiated identities, tamper and operator denied',async()=>{
  const ok=sign({op:'status'});
  assert.equal((await verify(ok,env,now)).actor,'actions');
  const nf=sign({op:'status'},{actor:'northflank',key:env.APEX_ADMISSION_NORTHFLANK_KEY});
  assert.equal((await verify(nf,env,now)).actor,'northflank');
  for(const envelope of [{...ok,body:'{"op":"status" }'},{...ok,actor:'northflank'},
    {...ok,stamp:String(now+1)},{...ok,nonce:'2'.repeat(32)},sign({op:'status',actor:'operator'}),
    sign({op:'activate',owner:'northflank'}),sign({op:'recover-to-frozen',epoch:1,evidence:h('e')}),
    sign({op:'status'},{actor:'operator'}),sign({op:'reserve',...reserve,plan:{...plan,journal:undefined}})]) {
    assert.equal(await verify(envelope,env,now),null);
  }
  assert.equal(await verify(ok,{...env,APEX_ADMISSION_NORTHFLANK_KEY:env.APEX_ADMISSION_ACTIONS_KEY},now),null);
  assert.equal(await verify(ok,{APEX_ADMISSION_ACTIONS_KEY:env.APEX_ADMISSION_ACTIONS_KEY},now),null);
});
test('old, far-future, oversized and invalid signatures denied',async()=>{
  for(const envelope of [sign({op:'status'},{stamp:now-30001}),sign({op:'status'},{stamp:now+5001}),
    {...sign({op:'status'}),signature:'0'.repeat(64)},sign({op:'status',extra:'x'.repeat(MAX_BODY)}),
    {...sign({op:'status'}),nonce:'bad'}]) assert.equal(await verify(envelope,env,now),null);
});
test('auth never enrolls writer and consumes denied valid commands',async()=>{
  const n=await verify(sign(reserve),env,now);assert.ok(n);
  const a=applyVerified(initialState(),blank(),n,now);
  assert.equal(a.accepted,false);assert.equal(a.nonces.entries.length,1);
  const b=applyVerified(activated(),a.nonces,n,now+1);
  assert.equal(b.accepted,false);assert.equal(b.state.active,null);
  const next=await verify(sign(reserve,{nonce:'2'.repeat(32)}),env,now);
  const c=applyVerified(activated(),b.nonces,next,now+1);
  assert.equal(c.accepted,true);assert.equal(c.result.epoch,2);
  assert.equal(c.state.active.actor,'actions');
});
test('nonce and in-flight reservation survive SQLite reopen and clock rollback',async ctx=>{
  const dir=mkdtempSync(join(tmpdir(),'sam-writer-admission-'));const file=join(dir,'db.sqlite');let db;
  function reopen(){db?.close();db=new DatabaseSync(file);db.exec('PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY, body TEXT NOT NULL)');}
  reopen();ctx.after(()=>{db?.close();rmSync(dir,{recursive:true,force:true});});
  function call(admitted,t) {
    db.exec('BEGIN IMMEDIATE');try{
      const row=db.prepare('SELECT body FROM state WHERE id=1').get();
      const before=row?JSON.parse(row.body):{state:activated(),nonces:blank()};
      const out=applyVerified(before.state,before.nonces,admitted,t);
      db.prepare('INSERT OR REPLACE INTO state VALUES(1,?)').run(JSON.stringify({state:out.state,nonces:out.nonces}));
      db.exec('COMMIT');return out;
    }catch(e){db.exec('ROLLBACK');throw e;}
  }
  const a=await verify(sign(reserve),env,now);assert.equal(call(a,now).accepted,true);
  const begin={op:'begin-stage',epoch:2,stage:'desec',source:plan.source};
  const b=await verify(sign(begin,{nonce:'2'.repeat(32)}),env,now);assert.equal(call(b,now+1).accepted,true);
  reopen();const replay=call(b,now+2);assert.equal(replay.accepted,false);assert.equal(replay.state.active.stages.desec,'in-flight');
  const newer=await verify(sign({op:'status'},{stamp:now+30002,nonce:'3'.repeat(32)}),env,now+30002);
  const pruned=call(newer,now+30002);assert.equal(pruned.accepted,true);assert.equal(pruned.nonces.entries.length,1);
  reopen();assert.equal(call(b,now+2).accepted,false);assert.equal(call(a,now+1).state.active.stages.desec,'in-flight');
});
test('separately signed standby cannot begin or guard active writer stages',async()=>{
  const a=applyVerified(activated(),blank(),await verify(sign(reserve),env,now),now);
  const command={op:'begin-stage',epoch:a.result.epoch,stage:'desec',source:plan.source};
  const b=await verify(sign(command,{actor:'northflank',key:env.APEX_ADMISSION_NORTHFLANK_KEY}),env,now);
  const result=applyVerified(a.state,a.nonces,b,now+1);
  assert.equal(result.accepted,false);assert.equal(result.state.active.stages.desec,'reserved');
});
test('gateway authenticates before private object call and rejects other paths',async()=>{
  let calls=0;const runtime={...env,APEX_WRITER_LOCK:{getByName(name){assert.equal(name,'sam-apex-exclusive-writer-v1');return {writerRequest(value){calls++;assert.equal(value.actor,'actions');return {accepted:true,result:{epoch:0}};}};}}};
  const signed=sign({op:'status'},{stamp:Date.now()});
  function req(path=PATH,e=signed){return new Request('https://private.example'+path,{method:'POST',body:e.body,headers:{'Content-Type':'application/json','X-SAM-Actor':e.actor,'X-SAM-Stamp':e.stamp,'X-SAM-Nonce':e.nonce,'X-SAM-Signature':e.signature}});}
  assert.equal((await writerGateway(req('/v1/operator'),runtime)).status,404);
  assert.equal((await writerGateway(req(PATH+'?next=1'),runtime)).status,404);
  assert.equal((await writerGateway(req(PATH,{...signed,signature:'0'.repeat(64)}),runtime)).status,401);
  assert.equal(calls,0);
  const r=await writerGateway(req(),runtime);assert.equal(r.status,200);assert.equal(calls,1);
  assert.deepEqual(await r.json(),{accepted:true,result:{epoch:0}});
});
