import test from 'node:test';
import assert from 'node:assert/strict';
import {domain,digest,inventory,ordinary,recovery,rrsets,view} from './native_inventory.mjs';
import {batch,derive} from './native_plan.mjs';
const pair=['75.2.60.5','99.83.231.61'];
const row=(content,i)=>({name:domain,id:i.toString(16).padStart(32,'0'),ttl:60,proxied:false,type:'A',content});
const rows=[...pair,'8.8.8.8'].map(row);
test('Netlify pair cannot be withdrawn, reclassified or placed in either recovery list',()=>{
  for(const ip of pair){
    const partial=rows.filter(r=>r.content!==ip);
    assert.throws(()=>inventory(partial));
    assert.throws(()=>rrsets([{type:'A',domain,subname:'',touched:'test',ttl:60,records:partial.map(r=>r.content)}]));
    const before=inventory(rows),target=view(before);
    delete target[ip];
    assert.throws(()=>batch(before,target));
    for(const k of ['records','retired']){
      const state={version:3,phase:'active',closed_at:null,records:[],retired:[],[k]:[before[ip][1]]};
      assert.throws(()=>recovery(state));
    }
  }
});
test('#32 STOP and START preserve both Netlify records and mirror membership',async()=>{
  let before=inventory(rows);
  const original=view(before), records=Object.values(original).filter(ordinary).sort((a,b)=>a.content<b.content?-1:1);
  let saved={version:3,phase:'active',closed_at:null,records,retired:[]};
  let initial=Object.fromEntries(['A','AAAA'].map(k=>{
    const values=Object.keys(original).filter(x=>original[x].type===k).sort();
    return [k,values.length?{ttl:60,records:values,touched:'fixture'}:null];
  }));
  for(const mode of ['STOP','START']){
    const revision=mode==='STOP'?'2026-12-20T01:00:00Z':'2026-12-20T01:01:00Z';
    const control={'32':{mode,revision}},prior=[saved,'fixture'],hash=await digest(saved);
    const state={ordinaryCheckpoint:{records:records.map(r=>r.content),digest:hash},observed:control,
      applied:{'32':{mode:mode==='STOP'?'START':'STOP'}}};
    const command={control,issue:'32',kind:'switch',mode,previousOrdinaryCheckpoint:hash,
      plan:{journal:{detail:{event_at:revision,prior_recovery:prior}}}};
    const observed={before,initial,saved:prior,issues:{control,closed:{'32':revision}}};
    command.plan=await derive(state,command,observed,{},true);
    const result=await derive(state,command,observed,{});
    assert.deepEqual(result.recovery.records,records);
    assert.ok(Object.values(result.cloudflare).every(r=>r.ttl===60));
    assert.ok(Object.values(result.desec).every(r=>!r||r.ttl===60));
    for(const ip of pair){
      assert.deepEqual(result.cloudflare[ip],original[ip]);
      assert.ok(result.desec.A.records.includes(ip));
    }
    for(const r of records){
      assert.equal(!!result.cloudflare[r.content],mode==='START');
      assert.equal(!!result.desec[r.type]?.records.includes(r.content),mode==='START');
    }
    if(mode==='START')assert.deepEqual(result.cloudflare,original);
    before=inventory(Object.values(result.cloudflare).map((r,i)=>({...r,id:i.toString(16).padStart(32,'0')})));
    initial=result.desec;
    saved=result.recovery;
  }
});

test('apex TTL drift cannot enter inventory, mirror or replacement recovery',async()=>{
  const record=view(inventory(rows))['8.8.8.8'];
  for(const ttl of [1,59,60,300,900,'60']){
    const cf=()=>inventory(rows.map(r=>({...r,ttl})));
    const ds=()=>rrsets([{type:'A',domain,subname:'',touched:'test',ttl,records:rows.map(r=>r.content)}]);
    const state={version:3,phase:'active',closed_at:null,records:[{...record,ttl}],retired:[]};
    if(ttl===60){
      assert.doesNotThrow(cf);
      assert.doesNotThrow(ds);
      assert.deepEqual(recovery(state),state);
    }else{
      assert.throws(cf);
      assert.throws(ds);
      assert.throws(()=>recovery(state));
    }
  }
});

test('managed START sends 60 for both families and both providers',async()=>{
  for(const issue of ['4','25']){
    const revision='2026-12-24T01:00:00Z',control={[issue]:{mode:'START',revision}};
    const observed={before:inventory(rows),initial:{A:{ttl:60,records:rows.map(r=>r.content)},AAAA:null},issues:{control}};
    const command={issue,kind:'switch',mode:'START',control,previousOrdinaryCheckpoint:null,
      plan:{journal:{detail:{event_at:revision}}}};
    const proof={desired:{A:['1.1.1.1'],AAAA:['2606:4700::1111']}};
    const plan=await derive({observed:control},command,observed,proof,true);
    const {batch}=plan.journal.detail;
    assert.deepEqual(batch.posts.map(r=>[r.type,r.ttl,r.proxied]),[['A',60,false],['AAAA',60,false]]);
    for(const type of ['A','AAAA'])assert.equal(plan.journal.targets.desec[type].ttl,60);
  }
});
