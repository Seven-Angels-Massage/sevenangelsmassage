import {test} from 'node:test';
import assert from 'node:assert/strict';
import {initialState,transition} from './state.mjs';
import {claimDispatch,finishDispatch,writerAllowed} from './broker_dispatch.mjs';
const h=x=>x.repeat(64);
const cp={digest:h('a'),records:['192.0.2.10']};
const control=Object.fromEntries(['4','25','32'].map(k=>[k,{mode:'START',revision:'2000-01-01T00:00:00Z'}]));
const down={...control,'32':{mode:'STOP',revision:'2000-01-02T00:00:00Z'}};
const activate=(s,owner,c=control)=>transition(s,'operator',{op:'activate',epoch:s.epoch,owner,control:c,ordinaryCheckpoint:cp,evidence:h('f')}).state;
function reserve(actor='actions',mode='STOP'){
  const s=activate(initialState(),actor,mode==='STOP'?control:down);
  const c=mode==='STOP'?down:{...control,'32':{mode:'START',revision:'2000-01-03T00:00:00Z'}};
  const observed=transition(s,actor,{op:'observe',control:c}).state;
  return transition(observed,actor,{op:'reserve',epoch:s.epoch,kind:'switch',issue:'32',mode,control:c,
    previousOrdinaryCheckpoint:cp.digest,plan:{source:h('1'),targets:{cloudflare:h('2'),desec:h('3'),recovery:h('4')},
    ordinaryCheckpoint:cp,journal:{before:{},initial:{A:null,AAAA:null},targets:{cloudflare:{},desec:{},recovery:{}},detail:{}}}}).state;
}
const cmd=(s,stage)=>({op:'dispatch',epoch:s.epoch,stage,source:s.active.plan.source});
const verified=(s,stage)=>({state:structuredClone(s),stage,target:s.active.plan.targets[stage]});
const claim=(s,stage,actor=s.owner)=>claimDispatch(s,actor,cmd(s,stage),verified(s,stage));
const good=c=>({terminal:true,disposition:'committed',readback:c.target});
const finish=(c,e=good(c.dispatch))=>finishDispatch(c.state,c.dispatch,e);

test('writer cannot directly admit, guard or manufacture receipt',()=>{
  for(const op of ['begin-stage','guard','receipt','dispatch','freeze','activate','recover-to-frozen','finish'])
    assert.equal(writerAllowed({op}),false);
  for(const op of ['status','observe','reserve','complete','cancel-unstarted'])assert.equal(writerAllowed({op}),true);
});
test('wrong owner, stage, epoch, source, stale independent snapshot and target rejected',()=>{
  const s=reserve(),c=cmd(s,'recovery'),v=verified(s,'recovery');
  assert.equal(claimDispatch(s,'northflank',c,v).accepted,false);
  for(const bad of [{...c,epoch:s.epoch-1},{...c,source:h('0')},{...c,url:'https://example.invalid'},
      {...c,stage:'www'}])assert.equal(claimDispatch(s,'actions',bad,v).accepted,false);
  for(const bad of [{...v,target:h('0')},{...v,stage:'desec'},{...v,state:{...s,epoch:s.epoch-1}}])
    assert.equal(claimDispatch(s,'actions',c,bad).accepted,false);
  const without=structuredClone(s);delete without.active.plan.journal;
  assert.equal(claim(without,'recovery').accepted,false);
  assert.equal(claim(s,'recovery').accepted,true);
});
test('STOP recovery first; parallel provider claims are independent but one-shot',()=>{
  const s=reserve();
  assert.equal(claim(s,'cloudflare').accepted,false);
  assert.equal(claim(s,'desec').accepted,false);
  const r=claim(s,'recovery');assert.equal(r.accepted,true);
  const saved=finish(r);assert.equal(saved.status,'verified');
  const cf=claim(saved.state,'cloudflare');assert.equal(cf.accepted,true);
  const ds=claim(cf.state,'desec');assert.equal(ds.accepted,true);
  assert.equal(claim(ds.state,'cloudflare').accepted,false);
  const c=finishDispatch(ds.state,cf.dispatch,good(cf.dispatch));
  const d=finishDispatch(c.state,ds.dispatch,good(ds.dispatch));
  assert.equal(d.status,'verified');
  assert.equal(transition(d.state,'actions',{op:'complete',epoch:s.epoch,source:h('1')}).state.active,null);
});
test('START writes before saved inventory activation',()=>{
  const s=reserve('northflank','START');
  assert.equal(claim(s,'recovery').accepted,false);
  const a=finish(claim(s,'cloudflare')),b=finish(claim(a.state,'desec'));
  assert.equal(claim(b.state,'recovery').accepted,true);
});
test('restart or lost claim response does not grant replay, cancellation, freeze or standby takeover',()=>{
  const r=claim(reserve(),'recovery'),restored=JSON.parse(JSON.stringify(r.state));
  assert.equal(claim(restored,'recovery').accepted,false);
  assert.equal(claim(restored,'recovery','northflank').accepted,false);
  for(const c of [{op:'cancel-unstarted',epoch:restored.epoch},{op:'complete',epoch:restored.epoch,source:h('1')}])
    assert.throws(()=>transition(restored,'actions',c));
  assert.throws(()=>transition(restored,'operator',{op:'freeze',epoch:restored.epoch,evidence:h('f')}));
});
test('matching readback alone, rejection, wrong target, and uncertain receipt never clear claim',()=>{
  for(const evidence of [{terminal:false,disposition:'committed',readback:h('4')},
    {terminal:true,disposition:'unknown',readback:h('4')},
    {terminal:true,disposition:'rejected',readback:h('4')},
    {terminal:true,disposition:'committed',readback:h('5')}]) {
    const a=claim(reserve(),'recovery'),b=finish(a,evidence);
    assert.equal(b.status,'uncertain');assert.equal(claim(b.state,'recovery').accepted,false);
    assert.equal(finishDispatch(b.state,a.dispatch,good(a.dispatch)).accepted,false);
  }
});
test('superseding STOP/START prevents further stages and stale completion but records terminal receipt',()=>{
  const r=claim(reserve(),'recovery');
  const newer={...down,'32':{mode:'START',revision:'2000-01-03T00:00:00Z'}};
  const changed=transition(r.state,'actions',{op:'observe',control:newer}).state;
  const after=finishDispatch(changed,r.dispatch,good(r.dispatch));
  assert.equal(after.status,'verified');assert.equal(claim(after.state,'cloudflare').accepted,false);
  assert.throws(()=>transition(after.state,'actions',{op:'complete',epoch:after.state.epoch,source:h('1')}));
});
test('same claim cannot settle twice or alter new owner after supervised recovery',()=>{
  const r=claim(reserve(),'recovery');
  const frozen=transition(finish(r).state,'operator',{op:'recover-to-frozen',epoch:r.state.epoch,evidence:h('f')}).state;
  const next=activate(frozen,'northflank',down);
  assert.equal(finishDispatch(next,r.dispatch,good(r.dispatch)).accepted,false);
  const f=finish(r);assert.equal(finishDispatch(f.state,r.dispatch,good(r.dispatch)).accepted,false);
});

test('private executor durably claims before I/O and denies concurrent or uncertain replay',async()=>{
  const {createBrokerExecutor}=await import('./broker_executor.mjs');
  let state=reserve(),sends=0,release;
  const pending=new Promise(resolve=>{release=resolve;});
  const store={kv:{get:()=>structuredClone(state),put:(_,value)=>{state=structuredClone(value);}},
    transactionSync:f=>f()};
  const run=createBrokerExecutor(store,{verifyPlan:async(s,c)=>verified(s,c.stage),
    executeStage:async()=>{assert.equal(state.active.stages.recovery,'in-flight');sends++;await pending;throw Error('timeout');}});
  const request={actor:'actions',command:cmd(state,'recovery')};
  const first=run(request);
  assert.equal((await run(request)).accepted,false);
  release();
  assert.equal((await first).status,'held');
  assert.equal((await run(request)).accepted,false);
  assert.equal((await run({...request,actor:'northflank'})).accepted,false);
  assert.equal(sends,1);
});

import {createProviderBroker} from './broker_executor.mjs';
for(const scenario of ['write','no-op','superseded','wrong target','unconfirmed','bad readback']){
  test('broker provider boundary: '+scenario,async()=>{
    let state=reserve(),writes=0,reads=0;
    const store={kv:{get:()=>structuredClone(state),put:(_,v)=>{state=structuredClone(v);}},
      transactionSync:f=>f()};
    const recovery={
      async prepare(c){
        if(scenario==='superseded'){
          const newer={...down,'32':{mode:'START',revision:'2000-01-03T00:00:00Z'}};
          state=transition(state,'actions',{op:'observe',control:newer}).state;
        }
        return {target:scenario==='wrong target'?h('0'):c.target,
          kind:scenario==='no-op'?'no-op':'write',
          async sendOnce(){writes++;return scenario!=='unconfirmed';}};
      },
      async readDigest(c){reads++;return scenario==='bad readback'?h('0'):c.target;}
    };
    const run=createProviderBroker(store,{verifyPlan:async(s,c)=>verified(s,c.stage),recovery});
    const request={actor:'actions',command:cmd(state,'recovery')};
    const outcome=await run(request);
    assert.equal(outcome.status,['write','no-op'].includes(scenario)?'verified':
      scenario==='bad readback'?'uncertain':'held');
    assert.equal((await run(request)).accepted,false);
    assert.equal(writes,Number(['write','bad readback','unconfirmed'].includes(scenario)));
    assert.equal(reads,Number(['write','no-op','bad readback'].includes(scenario)));
  });
}

test('ordinary STOP saves first, then both provider sends overlap',async()=>{
  let state=reserve();
  const store={kv:{get:()=>structuredClone(state),put:(_,v)=>{state=structuredClone(v);}},
    transactionSync:f=>f()};
  const sent=[];
  let release;
  const pending=new Promise(resolve=>{release=resolve;});
  const adapter=stage=>({
    async prepare(c){
      assert.equal(c.stage,stage);
      return {target:c.target,kind:'write',async sendOnce(){
        sent.push(stage);
        if(stage!=='recovery')await pending;
        return true;
      }};
    },
    async readDigest(c){return c.target;}
  });
  const run=createProviderBroker(store,{verifyPlan:async(s,c)=>verified(s,c.stage),
    recovery:adapter('recovery'),cloudflare:adapter('cloudflare'),desec:adapter('desec')});
  const send=stage=>run({actor:'actions',command:cmd(state,stage)});
  assert.equal((await send('cloudflare')).accepted,false);
  assert.equal((await send('recovery')).status,'verified');
  const cf=send('cloudflare');
  await new Promise(resolve=>setImmediate(resolve));
  const ds=send('desec');
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(sent,['recovery','cloudflare','desec']);
  release();
  assert.deepEqual((await Promise.all([cf,ds])).map(x=>x.status),['verified','verified']);
});

import {createBrokerExecutor} from './broker_executor.mjs';
for(const actor of ['actions','northflank'])for(const mode of ['STOP','START']){
  test('overlapping provider admission '+actor+' '+mode,async()=>{
    let state=reserve(actor,mode);
    if(mode==='STOP')state=finish(claim(state,'recovery')).state;
    const storage={kv:{get:()=>structuredClone(state),put:(_,v)=>{state=structuredClone(v);}},transactionSync:f=>f()};
    const sends=[];
    let release;
    const pending=new Promise(resolve=>{release=resolve;});
    const run=createBrokerExecutor(storage,{
      verifyPlan:async(s,c)=>verified(s,c.stage),
      async executeStage(c){sends.push(c.stage);await pending;return good(c);}
    });
    const requests=['cloudflare','desec'].map(stage=>run({actor,command:cmd(state,stage)}));
    await new Promise(resolve=>setImmediate(resolve));
    release();
    const results=await Promise.all(requests);
    assert.deepEqual(sends.sort(),['cloudflare','desec']);
    assert.deepEqual(results.map(r=>r.status),['verified','verified']);
    if(mode==='START')assert.equal(claim(state,'recovery').accepted,true);
  });
}

function normalReservation(){
  const s=activate(initialState(),'actions');
  const plan=reserve().active.plan;
  delete plan.targets.cloudflare;
  delete plan.journal.targets.cloudflare;
  return transition(s,'actions',{op:'reserve',epoch:s.epoch,kind:'ordinary-normal',
    issue:null,mode:null,control,previousOrdinaryCheckpoint:cp.digest,plan}).state;
}
for(const scenario of ['parallel','stop','uncertain','recheck denied']){
  test('ordinary storage and deSEC concurrent admission: '+scenario,async()=>{
    let state=normalReservation(),checks=0;
    const sends=[];
    const storage={kv:{get:()=>structuredClone(state),put:(_,v)=>{state=structuredClone(v);}},transactionSync:f=>f()};
    const run=createBrokerExecutor(storage,{
      async verifyPlan(s,c){
        if(c.stage==='desec'){
          checks++;
          if(checks===1&&scenario!=='parallel'){
            const other=claim(state,'recovery');
            state=other.state;
            if(scenario==='stop')state=transition(state,'actions',{op:'observe',control:down}).state;
            if(scenario==='uncertain')state=finish(other,{...good(other.dispatch),terminal:false}).state;
          }else if(checks===2&&scenario==='recheck denied')throw Error('changed source');
        }
        return verified(s,c.stage);
      },
      async executeStage(c){sends.push(c.stage);return good(c);}
    });
    const start=stage=>run({actor:'actions',command:cmd(state,stage)});
    if(scenario==='parallel'){
      const results=await Promise.all([start('recovery'),start('desec')]);
      assert.deepEqual(results.map(r=>r.status),['verified','verified']);
      assert.deepEqual(sends.sort(),['desec','recovery']);
      assert.ok(checks>=2&&checks<=3);
    }else{
      assert.equal((await start('desec')).accepted,false);
      assert.equal(checks,scenario==='recheck denied'?2:1);
      assert.deepEqual(sends,[]);
    }
  });
}

for(const actor of ['actions','northflank'])for(const stage of ['cloudflare','desec']){
  test('held DNS blocks recovery for '+actor+' / '+stage,()=>{
    const attempt=claim(reserve(actor,'START'),stage);
    assert.equal(attempt.accepted,true);
    const ambiguous=finish(attempt,{...good(attempt.dispatch),readback:null});
    assert.equal(ambiguous.status,'uncertain');
    for(const state of [attempt.state,ambiguous.state]){
      const restored=JSON.parse(JSON.stringify(state));
      assert.throws(()=>transition(restored,'operator',{op:'recover-to-frozen',
        epoch:state.epoch,evidence:h('f')}),/unresolved DNS/);
      assert.equal(claim(restored,stage).accepted,false);
      assert.deepEqual(restored,state);
    }
  });
}
