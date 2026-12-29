import {temporaryOperators} from './operator_test_keys.mjs';
const operators=await temporaryOperators();
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {operatorSigner} from './operator_signer.mjs';
import {initialState,transition} from './state.mjs';
import {applyHandoff,verifyHandoff,snapshot,sha256} from './operator_handoff.mjs';
const h=x=>x.repeat(64);
const env={...operators.pins,APEX_ADMISSION_ACTIONS_KEY:h('c'),APEX_ADMISSION_NORTHFLANK_KEY:h('d')};
const now=1797123200000;
const blank=()=>({lastNow:0,entries:[]});
const control=Object.fromEntries(['4','25','32'].map(k=>[k,{mode:'START',revision:'2000-01-01T00:00:00Z'}]));
const cp={digest:h('e'),records:['192.0.2.10','2001:db8::10']};
const initial=()=>transition(initialState(),'operator',{op:'activate',epoch:0,owner:'actions',control,ordinaryCheckpoint:cp,evidence:h('f')}).state;
const reserve=()=>transition(initial(),'actions',{op:'reserve',epoch:1,kind:'ordinary-normal',issue:null,mode:null,control,
 previousOrdinaryCheckpoint:cp.digest,plan:{source:h('1'),targets:{recovery:h('2'),desec:h('3')},ordinaryCheckpoint:cp}}).state;
const pending=()=>transition(reserve(),'actions',{op:'begin-stage',epoch:2,stage:'desec',source:h('1')}).state;
const unknown=()=>transition(pending(),'actions',{op:'receipt',epoch:2,stage:'desec',readback:null}).state;
const sinks=['cloudflare','desec','recovery'];
const evidence=()=>({at:now,receipt:h('4')});
async function body(s,op,{nonce='1'.repeat(32),from='actions',to='northflank'}={}){
  return {version:1,scope:'apex-a-aaaa-only',op,epoch:s.epoch,stateDigest:await sha256(snapshot(s)),from,to,stamp:now,nonce,
    drain:{writer:from,schedulerDisabled:true,runningJobs:0,activeProcesses:0,clientRequests:0,evidence:evidence()},
    fences:Object.fromEntries(sinks.map((k,i)=>[k,{scope:'apex-a-aaaa-only',oldGrant:h((from==='actions'?'123':'456')[i]),oldGrantDenied:true,newGrant:op==='activate'?h((from==='actions'?'456':'789')[i]):null,newGrantScoped:op==='activate',evidence:evidence()}])),
    settlement:Object.fromEntries(sinks.map(k=>[k,{stage:s.active?.stages[k]??'not-in-plan',terminal:true,pending:0,disposition:'settled',baseline:s.active?.stages[k]==='verified'?s.active.plan.targets[k]:h('7'),readback:s.active?.stages[k]==='verified'?s.active.plan.targets[k]:h('7'),evidence:evidence()}])),
    control:op==='activate'?control:null,ordinaryCheckpoint:op==='activate'?cp:null};
}
const sign=b=>operators.sign(JSON.stringify(b));
test('public pins cannot sign, each role covers its own domain and rotations invalidate approvals',async()=>{
  const state=initial(),ok=await sign(await body(state,'freeze'));
  const a=env.APEX_OPERATOR_APPROVAL_PUBLIC_KEY,v=env.APEX_OPERATOR_VERIFIER_PUBLIC_KEY;
  const rotated=(await temporaryOperators()).pins;
  for(const pins of [{APEX_OPERATOR_APPROVAL_PUBLIC_KEY:rotated.APEX_OPERATOR_APPROVAL_PUBLIC_KEY},
    {APEX_OPERATOR_VERIFIER_PUBLIC_KEY:rotated.APEX_OPERATOR_VERIFIER_PUBLIC_KEY},
    {APEX_OPERATOR_APPROVAL_PUBLIC_KEY:v,APEX_OPERATOR_VERIFIER_PUBLIC_KEY:a},
    {APEX_ADMISSION_ACTIONS_KEY:a},{APEX_OPERATOR_APPROVAL_PUBLIC_KEY:undefined}]){
    assert.equal(await verifyHandoff(ok,{...env,...pins},state,now),null);
  }
  const pair=await crypto.subtle.generateKey('Ed25519',false,['sign','verify']);
  await assert.rejects(operatorSigner('approval',pair.publicKey,a));
  await assert.rejects(operatorSigner('admin',pair.privateKey,a));
  await assert.rejects((await operatorSigner('approval',pair.privateKey,a))(ok.body));
  const pin=Buffer.from(await crypto.subtle.exportKey('raw',pair.publicKey)).toString('hex');
  const wrong=await operatorSigner('verification',pair.privateKey,pin);
  assert.equal(await verifyHandoff({...ok,approval:await wrong(ok.body)},
    {...env,APEX_OPERATOR_APPROVAL_PUBLIC_KEY:pin},state,now),null);
});
async function apply(s,b,l=blank(),t=now){return applyHandoff(s,l,await verifyHandoff(await sign(b),env,s,t),t);}
test('two independent signatures, fixed scope, exact snapshot, and freshness',async()=>{
  const s=initial(),b=await body(s,'freeze'),ok=await sign(b);
  assert.ok(await verifyHandoff(ok,env,s,now));
  for(const e of [{...ok,body:ok.body+' '},{...ok,approval:h('0')},{...ok,verification:h('0')},
    {...ok,approval:ok.verification}, {...ok,approval:ok.verification,verification:ok.approval},
    await (await temporaryOperators()).sign(ok.body)]){
    assert.equal(await verifyHandoff(e,env,s,now),null);
  }
  assert.equal(await verifyHandoff(ok,{...env,APEX_OPERATOR_VERIFIER_PUBLIC_KEY:env.APEX_OPERATOR_APPROVAL_PUBLIC_KEY},s,now),null);
  assert.equal(await verifyHandoff(ok,env,reserve(),now),null);
  assert.equal(await verifyHandoff(ok,env,s,now+30001),null);
  assert.equal(await verifyHandoff(await sign({...b,scope:'www'}),env,s,now),null);
});
test('cannot freeze an active plan or recover without independent settlement',async()=>{
  const s=transition(pending(),'actions',{op:'receipt',epoch:2,stage:'desec',readback:h('3')}).state;
  assert.equal((await apply(s,await body(s,'recover'))).accepted,true);
  assert.equal((await apply(s,await body(s,'freeze'))).accepted,false);
  const changes=[
    b=>{b.drain.schedulerDisabled=false;},b=>{b.drain.runningJobs=1;},b=>{b.drain.activeProcesses=1;},
    b=>{b.drain.clientRequests=1;},b=>{delete b.fences.recovery;},
    b=>{b.fences.desec.oldGrantDenied=false;},b=>{b.fences.cloudflare.scope='all-zone';},
    b=>{b.settlement.desec.pending=1;},b=>{b.settlement.desec.terminal=false;},
    b=>{b.settlement.desec.baseline=b.settlement.desec.readback=h('8');},b=>{b.settlement.desec.disposition='rejected';},
    b=>{b.settlement.desec.readback=h('8');},b=>{b.settlement.desec.disposition='never-submitted';},
    b=>{b.settlement.desec.evidence.at=now-30001;},b=>{b.settlement.desec.stage='reserved';},
  ];
  for(const mutate of changes){const b=await body(s,'recover');mutate(b);const a=await apply(s,b);assert.equal(a.accepted,false);assert.equal(a.state.active.stages.desec,'verified');}
});
test('a revoked grant does not settle a late accepted provider mutation',async()=>{
  const s=pending(),b=await body(s,'recover');
  // Model revocation racing an already accepted PATCH. GET happens to
  // match the baseline, yet the request can still complete afterward.
  b.settlement.desec.pending=1;b.settlement.desec.terminal=false;
  assert.equal((await apply(s,b)).accepted,false);
  b.settlement.desec.pending=0;b.settlement.desec.terminal=true;b.settlement.desec.disposition='committed';
  b.settlement.desec.readback=h('8');
  assert.equal((await apply(s,b)).accepted,false);
  b.settlement.desec.baseline=h('8');
  const a=await apply(s,b);assert.equal(a.accepted,false);assert.deepEqual(a.state,s);
});
test('separate recovery and enrollment; no same key or new custody before freeze',async()=>{
  const s=reserve();assert.equal((await apply(s,await body(s,'activate'))).accepted,false);
  const a=await apply(s,await body(s,'recover'));assert.equal(a.accepted,true);assert.equal(a.state.owner,null);
  const b=await body(a.state,'activate',{nonce:'2'.repeat(32)});
  const wrongOld=structuredClone(b);wrongOld.fences.cloudflare.oldGrant=h('9');
  assert.equal((await apply(a.state,wrongOld,a.ledger)).accepted,false);
  assert.equal((await apply(a.state,b,blank())).accepted,false);
  const reused=structuredClone(b);reused.fences.recovery.newGrant=reused.fences.recovery.oldGrant;
  assert.equal((await apply(a.state,reused,a.ledger)).accepted,false);
  const missing=structuredClone(b);missing.fences.desec.newGrantScoped=false;
  assert.equal((await apply(a.state,missing,a.ledger)).accepted,false);
  const stale=structuredClone(b);stale.control['4'].revision='1999-01-01T00:00:00Z';
  assert.equal((await apply(a.state,stale,a.ledger)).accepted,false);
  const c=await apply(a.state,b,a.ledger);assert.equal(c.accepted,true);assert.equal(c.state.owner,'northflank');
  assert.throws(()=>transition(c.state,'actions',{op:'observe',control}));
});
test('replay and intervening durable state changes fail closed',async()=>{
  const s=initial(),b=await body(s,'freeze');const admitted=await verifyHandoff(await sign(b),env,s,now);
  assert.equal(applyHandoff(reserve(),blank(),admitted,now).accepted,false);
  const a=applyHandoff(s,blank(),admitted,now);assert.equal(a.accepted,true);
  assert.equal(applyHandoff(a.state,a.ledger,admitted,now+1).accepted,false);
  assert.equal(applyHandoff(s,a.ledger,admitted,now+1).accepted,false);
  assert.equal(applyHandoff(s,{...blank(),lastNow:now+1},admitted,now).accepted,false);
});
test('completed idle handoff and rollback use fresh evidence from each previous owner',async()=>{
  const s=initial(),a=await apply(s,await body(s,'freeze'));assert.equal(a.accepted,true);
  const b=await apply(a.state,await body(a.state,'activate',{nonce:'2'.repeat(32)}),a.ledger);assert.equal(b.state.owner,'northflank');
  const c=await apply(b.state,await body(b.state,'freeze',{nonce:'3'.repeat(32),from:'northflank',to:'actions'}),b.ledger);assert.equal(c.state.owner,null);
  const d=await apply(c.state,await body(c.state,'activate',{nonce:'4'.repeat(32),from:'northflank',to:'actions'}),c.ledger);assert.equal(d.state.owner,'actions');
});

test('frozen pending handoff ledger survives serialization and requires matching evidence',async()=>{
  const a=await apply(initial(),await body(initial(),'freeze'));
  const durable=JSON.parse(JSON.stringify(a));
  const b=await body(durable.state,'activate',{nonce:'8'.repeat(32)});
  const mutated=structuredClone(b);mutated.settlement.recovery.evidence.at=now-1;
  assert.equal((await apply(durable.state,mutated,durable.ledger)).accepted,false);
  const out=await apply(durable.state,b,durable.ledger);assert.equal(out.accepted,true);assert.equal(out.ledger.handoff,null);
});
test('synthetic asynchronous provider: revocation blocks new writes but not an already accepted write',async()=>{
  const s=pending();
  let value=h('7'), oldAllowed=true, outstanding=0, release;
  const gate=new Promise(resolve=>{release=resolve;});
  // This fake sink accepts a write before revocation and deliberately
  // commits only when released. It is not a real provider transport.
  async function oldWrite(next){
    if(!oldAllowed)throw new Error('old grant denied');
    outstanding++;
    await gate;
    value=next;outstanding--;
  }
  const writing=oldWrite(h('8'));oldAllowed=false;
  await assert.rejects(oldWrite(h('9')),/old grant denied/);
  const first=await body(s,'recover');
  first.settlement.desec.readback=value;
  first.settlement.desec.pending=outstanding;
  first.settlement.desec.terminal=outstanding===0;
  assert.equal((await apply(s,first)).accepted,false);
  // Old grant denial plus a matching GET cannot clear the reservation.
  release();await writing;assert.equal(value,h('8'));
  const verified=await body(s,'recover',{nonce:'9'.repeat(32)});
  verified.settlement.desec={...verified.settlement.desec,pending:outstanding,terminal:outstanding===0,
    disposition:'committed',readback:value,baseline:value};
  const denied=await apply(s,verified);
  assert.equal(denied.accepted,false);assert.deepEqual(denied.state,s);
  await assert.rejects(oldWrite(h('9')),/old grant denied/);
});

for(const status of ['uncertain','in-flight']){
  test('signed labels cannot resolve '+status+' DNS after restart',async()=>{
    const s=JSON.parse(JSON.stringify(status==='uncertain'?unknown():pending()));
    for(const disposition of ['settled','committed','rejected']){
      const b=await body(s,'recover');
      b.settlement.desec.disposition=disposition;
      assert.equal(await verifyHandoff(await sign(b),env,s,now),null);
      assert.throws(()=>transition(s,'operator',{op:'recover-to-frozen',
        epoch:s.epoch,evidence:h('a')}),/unresolved DNS/);
    }
  });
}
test('actual verified receipt permits separate supervised freeze',async()=>{
  const s=transition(pending(),'actions',{op:'receipt',epoch:2,stage:'desec',readback:h('3')}).state;
  const b=await body(s,'recover');
  Object.assign(b.settlement.desec,{baseline:h('3'),readback:h('3'),disposition:'committed'});
  assert.equal((await apply(s,b)).accepted,true);
});

for(const sink of sinks)test('activation rejects a new matching baseline after freeze: '+sink,async()=>{
  const s=initial(),f=structuredClone(await apply(s,await body(s,'freeze')));
  const b=await body(f.state,'activate',{nonce:'2'.repeat(32)});
  Object.assign(b.settlement[sink],{baseline:h('8'),readback:h('8')});
  const result=await apply(f.state,b,f.ledger);
  assert.equal(result.accepted,false);
  assert.equal(result.state.owner,null);
  assert.deepEqual(result.ledger,f.ledger);
});
test('cross-provider grant reuse and later substituted denial are refused',async()=>{
  const s=initial(),f=await apply(s,await body(s,'freeze'));
  const b=await body(f.state,'activate',{nonce:'2'.repeat(32)});
  for(const id of [b.fences.recovery.oldGrant,b.fences.recovery.newGrant]){
    const reused=structuredClone(b);reused.fences.desec.newGrant=id;
    assert.equal((await apply(f.state,reused,f.ledger)).accepted,false);
  }
  const a=structuredClone(await apply(f.state,b,f.ledger));
  assert.equal(a.accepted,true);
  const reverse=await body(a.state,'freeze',{nonce:'3'.repeat(32),from:'northflank',to:'actions'});
  reverse.fences.desec.oldGrant=h('e');
  assert.equal((await apply(a.state,reverse,a.ledger)).accepted,false);
  delete a.ledger.enrolled;
  reverse.fences.desec.oldGrant=b.fences.desec.newGrant;
  assert.equal((await apply(a.state,reverse,a.ledger)).accepted,false);
});

test('each terminal readback must follow drain and grant denial in both directions',async()=>{
  const s=initial(),frozen=await apply(s,await body(s,'freeze'));
  const activated=await apply(frozen.state,await body(frozen.state,'activate',{nonce:'2'.repeat(32)}),frozen.ledger);
  for(const [state,op,options] of [
    [s,'freeze',{}],[reserve(),'recover',{}],[frozen.state,'activate',{nonce:'2'.repeat(32)}],
    [activated.state,'freeze',{from:'northflank',to:'actions',nonce:'3'.repeat(32)}]
  ]){
    for(const k of sinks){
      const b=await body(state,op,options);
      b.drain.evidence.at=now-2;
      b.fences[k].evidence.at=now-1;
      b.settlement[k].evidence.at=now-2;
      assert.equal(await verifyHandoff(await sign(b),env,state,now),null,k+' before grant denial');
      b.drain.evidence.at=now;
      b.settlement[k].evidence.at=now-1;
      assert.equal(await verifyHandoff(await sign(b),env,state,now),null,k+' before drain');
      b.settlement[k].evidence.at=now;
      assert.ok(await verifyHandoff(await sign(b),env,state,now));
    }
  }
});
