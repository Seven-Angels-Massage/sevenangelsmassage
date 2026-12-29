import test from 'node:test';
import assert from 'node:assert/strict';
import {desecRequest} from './native_providers.mjs';
import {deliver,settledMirror} from './native_schedule.mjs';
import {localEvidence,recordObservation} from './native_policy.mjs';
import {labels,digest,pair} from './native_inventory.mjs';

const delivery={chat:'https://chat.googleapis.com/v1/spaces/test/messages?key=a&token=b',
  heartbeat:'https://sm.hetrixtools.net/hb/?s=test'};
function context(){
  const sent=[],commands=[];
  const input={delivery,guard(){},clock:()=>1,start:0,epoch:1,control:{},cp:{generation:2,savedAt:1},
    async call(c){
      commands.push(c.op);
      if(c.op==='notification-list')return {items:[{seq:1,status:'pending',kind:'routine'}]};
      if(c.op==='notification-get'){
        const delta={};
        for(const type of ['A','AAAA'])delta[type]={cloudflare:{added:[],removed:[]},desec:{added:[],removed:[]}};
        delta.A.desec.added=['104.21.65.87'];
        return {payload:{at:1,epoch:23,delta}};
      }
      if(c.op==='cycle-record')return {recorded:true,heartbeat:true,minute:1,claim:'y'};
      return {claim:'x',acknowledged:true};
    },
    async transport(url,opts){
      sent.push(opts.method);
      assert.equal(opts.redirect,'manual');
      if(opts.method==='POST')return Response.json({name:'spaces/test/messages/m'});
      throw Error('uncertain heartbeat');
    }};
  return {input,sent,commands};
}
for(const stage of ['POST','GET'])test('hold on '+stage+' redirect without forwarding or acknowledgement',async()=>{
  const {input,commands,sent}=context();
  const transport=input.transport;
  input.transport=async(url,opts)=>{
    if(opts.method!==stage)return transport(url,opts);
    assert.equal(opts.redirect,'manual');
    sent.push(opts.method);
    return Response.redirect('https://example.invalid/',307);
  };
  await assert.rejects(deliver(input));
  assert.deepEqual(sent,stage==='POST'?['POST']:['POST','GET']);
  assert.ok(!commands.includes('cycle-ack'));
  if(stage==='POST')assert.ok(!commands.includes('notification-ack'));
});
test('lost heartbeat response is never retried or acknowledged',async()=>{
  const {input,sent,commands}=context();
  await assert.rejects(deliver(input),/uncertain heartbeat/);
  assert.deepEqual(sent,['POST','GET']);
  assert.ok(!commands.includes('cycle-ack'));
});
test('unverified Chat response cannot acknowledge delivery or authorize heartbeat',async()=>{
  const {input,commands}=context();
  input.transport=async()=>Response.json({name:'spaces/another/messages/m'});
  await assert.rejects(deliver(input));
  assert.deepEqual(commands,['notification-list','notification-get','notification-begin']);
});
test('reject endpoint substitution before any send',async()=>{
  for(const field of ['chat','heartbeat']){
    const {input,sent}=context();
    input.delivery={...delivery,[field]:'https://example.invalid/'};
    await assert.rejects(deliver(input));
    assert.deepEqual(sent,[]);
  }
});
test('ownership change suppresses delivery after claim',async()=>{
  const {input,sent}=context();
  input.guard=()=>{throw Error('frozen');};
  await assert.rejects(deliver(input),/frozen/);
  assert.deepEqual(sent,[]);
});
function sample(){
  const control={'4':{mode:'START'},'25':{mode:'START'},'32':{mode:'START'}};
  const cp={generation:1,payload:{A:{},AAAA:{},bunny:{published:{}},alerts:[]}};
  const map=new Map([['apex-v1',{owner:'actions',epoch:1,active:null,observed:control,applied:control}],
    ['routine-checkpoint-v1',cp],['globalping-budget-v1',{lastNow:0,minutes:{}}]]);
  const storage={kv:{get:k=>structuredClone(map.get(k)),put:(k,v)=>map.set(k,structuredClone(v))},transactionSync:f=>f()};
  const input={kind:'routine',epoch:1,scope:'bunny',before:{},control,
    initial:{A:{ttl:60,records:[]},AAAA:{ttl:60,records:[]}}};
  const result={sourceReady:true,publicationVerified:true,routine:{checkpoint:cp,retire:[],add:[],mirror:[]}};
  return {input,storage,result,map};
}
test('Bunny cannot spend past reserved budget or self-certify without reservation',async()=>{
  const {input,storage,result,map}=sample();
  await assert.rejects(recordObservation(storage,input,()=>result));
  map.set('globalping-budget-v1',{lastNow:0,minutes:{0:250}});
  await assert.rejects(recordObservation(storage,input,(a,b,reserve)=>{reserve(1);return result;},()=>1));
  await assert.rejects(localEvidence(storage,input));
});
test('Bunny scope excludes Cloudflare managed changes and stale provider snapshots',async()=>{
  const {input,storage,result}=sample();
  const observe=(a,b,reserve)=>{reserve(1);return result;};
  await recordObservation(storage,input,observe);
  assert.deepEqual(await localEvidence(storage,input),result.routine);
  await assert.rejects(localEvidence(storage,{...input,initial:{}}));
  const ip='104.21.65.87';
  result.routine.add=[{type:'A',comment:labels['4'].A,content:ip}];
  result.routine.mirror=[ip];
  result.verified={[ip]:{issue:'4',dns:true,https:true,redirect:true,quarantined:false}};
  await recordObservation(storage,input,observe);
  await assert.rejects(localEvidence(storage,input));
});
test('discard observations that cross an owner change',async()=>{
  const {input,storage,result,map}=sample();
  await assert.rejects(recordObservation(storage,input,(a,b,reserve)=>{
    reserve(1);map.get('apex-v1').owner='northflank';return result;
  }));
  await assert.rejects(localEvidence(storage,input));
});

test('missing, transferred or uncertain mirror cannot bootstrap an idle read',async()=>{
  const {storage,map}=sample(),s=map.get('apex-v1');
  const sets={A:{records:['75.2.60.5','99.83.231.61'],ttl:60,touched:'x'},AAAA:null};
  s.epoch=3;
  s.last={actor:s.owner,epoch:2,outcome:'verified',stages:{desec:'verified'},
    plan:{targets:{desec:await digest(pair(sets))}}};
  await assert.rejects(settledMirror(storage,s));
  map.set('native-mirror-v1',{actor:s.owner,epoch:2,sets});
  assert.deepEqual(await settledMirror(storage,s),sets);
  for(const patch of [{owner:'northflank'},{epoch:5},{active:{}},
    {last:{...s.last,outcome:'operator-recovered'}},{last:{...s.last,stages:{desec:'uncertain'}}}])
    await assert.rejects(settledMirror(storage,{...s,...patch}));
  sets.A.records.push('8.8.8.8');
  await assert.rejects(settledMirror(storage,s));
});

test('429 survives restart, waits for Retry-After and never schedules a probe',async()=>{
  for(const header of [null,'invalid','60',new Date(61000).toUTCString()]){
    const {storage}=sample();
    let calls=0,now=1000;
    const send=async()=>{calls++;return new Response(null,{status:429,
      headers:header?{'Retry-After':header}:{}});};
    await assert.rejects(desecRequest(storage,()=>now,send));
    now=60999;
    await assert.rejects(desecRequest({...storage},()=>now,send));
    assert.equal(calls,1);
    now=61000;
    const approved=()=>desecRequest(storage,()=>now,async()=>{calls++;return new Response();});
    if(header==='60'||header?.includes('GMT'))assert.ok((await approved()).ok);
    else {await assert.rejects(approved());assert.equal(calls,1);}
  }
});

test('an hour of 1-minute and 5-minute idle wakes never consults a live mirror',async()=>{
  const {scheduledReceiver}=await import('./native_schedule.mjs');
  const {view,domain}=await import('./native_inventory.mjs');
  const {storage,map,input}=sample(),s=map.get('apex-v1');
  const before={'99.83.231.61':['e'.repeat(32),{type:'A',name:domain,content:'99.83.231.61',proxied:false,ttl:60}],
      '75.2.60.5':['0'.repeat(32),{type:'A',name:domain,content:'75.2.60.5',proxied:false,ttl:60}]};
  const sets={A:{ttl:60,touched:'test',records:['75.2.60.5','99.83.231.61']},AAAA:null};
  const source=await digest(view(before));
  s.epoch=3;
  s.ordinaryCheckpoint={records:[],digest:await digest({version:3,phase:'active',closed_at:null,records:[],retired:[]})};
  s.last={actor:s.owner,epoch:2,outcome:'verified',stages:{desec:'verified'},
    plan:{targets:{desec:await digest(pair(sets))}}};
  map.set('native-mirror-v1',{actor:s.owner,epoch:2,sets});
  Object.assign(map.get('routine-checkpoint-v1'),{source,epoch:s.epoch,control:input.control,verified:true});
  let now=1,reads=0,heartbeats=0,proposals=0,cf=0,fail=false;
  const issueSet={control:input.control};
  const create=()=>scheduledReceiver({storage,read:()=>s,cloud:async()=>{
    cf++;
    if(fail)throw Error('failed Cloudflare read');
    return before;
  },controls:async()=>issueSet,
    mirror:()=>{reads++;throw Error('unexpected deSEC API');},
    evidence:async i=>{
      assert.deepEqual(i.initial,sets);
      const {generation,payload}=map.get('routine-checkpoint-v1');
      return {add:[],mirror:[],retire:[],checkpoint:{generation,payload}};
    },clock:()=>now,delivery,transport:async url=>{
      assert.equal(url,delivery.heartbeat);heartbeats++;return new Response();
    }});
  const call=async c=>{
    if(c.op==='notification-collect')return {};
    if(c.op==='notification-list')return {items:[]};
    if(c.op==='cycle-record')return {recorded:true,heartbeat:true,minute:now/60000,claim:'test'};
    if(c.op==='cycle-ack')return {acknowledged:true};
    proposals++;throw Error('unexpected admission');
  };
  let receive=create();
  const tick=kind=>receive({kind,issueSet,call,permitted:()=>true});
  for(let minute=1;minute<=60;minute++){
    now=minute*60000;
    assert.equal(await tick('routine'),true);
    if(minute%5===0)assert.equal(await tick('bunny'),true);
  }
  assert.equal(cf,60);
  now+=60000;fail=true;
  const failures=await Promise.allSettled([tick('routine'),tick('bunny')]);
  assert.ok(failures.every(r=>r.status==='rejected'));
  assert.equal(cf,61);
  fail=false;
  await assert.rejects(tick('routine'));
  receive=create();
  await assert.rejects(tick('routine'));
  assert.equal(cf,61);
  now+=60000;
  assert.equal(await tick('bunny'),true);
  assert.equal(cf,62);
  now-=60000;
  await assert.rejects(tick('routine'));
  // A shared reconciliation state outage must withhold both families and
  // the pulse. Resume from the verified checkpoint, never backfill a pulse.
  now=64*60000;
  const mirror=map.get('native-mirror-v1');
  map.delete('native-mirror-v1');
  await assert.rejects(tick('routine'));
  assert.equal(cf,62);
  assert.equal(heartbeats,60);
  now+=103000;
  map.set('native-mirror-v1',mirror);
  receive=create();
  assert.equal(await tick('routine'),true);
  for(const minutes of [3,1,1,3,1,3]){
    now+=(minutes+1)*60000;
    receive=create();
    assert.equal(await tick('routine'),true);
  }
  assert.equal(cf,69);
  assert.deepEqual({reads,proposals,heartbeats},{reads:0,proposals:0,heartbeats:67});
});


test('ordinary STOP, pending control and metadata drift never open a recovery or DNS transaction',async()=>{
  const {scheduledReceiver}=await import('./native_schedule.mjs');
  const {domain}=await import('./native_inventory.mjs');
  for(const mode of ['STOP','pending','metadata']){
    const {storage,map,input}=sample(),s=map.get('apex-v1');
    const sets={A:{ttl:60,touched:'test',records:['75.2.60.5','99.83.231.61']},AAAA:null};
    const row={name:domain,content:'8.8.8.8',ttl:60,proxied:false,type:'A'};
    const before={'8.8.8.8':['1'.repeat(32),{...row,comment:'edited'}],
      '99.83.231.61':['e'.repeat(32),{type:'A',name:domain,content:'99.83.231.61',proxied:false,ttl:60}],
      '75.2.60.5':['0'.repeat(32),{...row,content:'75.2.60.5'}]};
    s.epoch=3;
    s.ordinaryCheckpoint={records:mode==='metadata'?[row.content]:[],
      digest:await digest({version:3,phase:'active',closed_at:null,records:[row],retired:[]})};
    s.last={actor:s.owner,epoch:2,outcome:'verified',stages:{desec:'verified'},
      plan:{targets:{desec:await digest(pair(sets))}}};
    map.set('native-mirror-v1',{actor:s.owner,epoch:2,sets});
    if(mode==='STOP')input.control['32'].mode='STOP';
    if(mode==='pending')s.applied={...input.control,'32':{mode:'STOP'}};
    let recovery=0,commands=0,managed=0;
    const receive=scheduledReceiver({storage,read:()=>s,clock:()=>1,delivery,
      cloud:async()=>before,saved:async()=>{recovery++;throw Error('unexpected read');},
      evidence:async()=>{managed++;throw Error('stop at managed boundary');}});
    await assert.rejects(receive({kind:'routine',issueSet:{control:input.control},permitted:()=>true,
      call:async()=>{commands++;throw Error('unexpected transaction');}}));
    assert.equal(recovery,0);
    assert.equal(commands,0);
    assert.equal(managed,mode==='STOP'?1:0);
  }
});

test('recorded receipt separates provider changes from publication with no DNS rereads',async()=>{
  const {input,commands}=context(),requests=[];
  input.transport=async(url,opts)=>{
    requests.push([url,opts.method]);
    if(opts.method==='GET')return new Response();
    const {text}=JSON.parse(opts.body);
    assert.match(text,/1970-01-01 08:00:00 PHT/);
    assert.match(text,/deSEC API — Verified for this change/);
    assert.match(text,/Cloudflare — No managed address changes/);
    assert.doesNotMatch(text,/Cloudflare API/);
    assert.ok(text.includes('A added: 104.21.65.87'));
    assert.ok(text.includes('Authoritative publication unconfirmed by this receipt.'));
    return Response.json({name:'spaces/test/messages/abc'});
  };
  assert.equal(await deliver(input),true);
  assert.deepEqual(requests,[[delivery.chat,'POST'],[delivery.heartbeat,'GET']]);
  assert.deepEqual(commands,['notification-list','notification-get','notification-begin','notification-ack','cycle-record','cycle-ack']);
});

test('both provider inventories require 60 seconds on live A and AAAA sets',async()=>{
  const {domain,inventory,rrsets,protectedAddresses}=await import('./native_inventory.mjs');
  const addresses=[...protectedAddresses,'2606:4700:4700::1111'];
  const cf=addresses.map((content,i)=>({id:(i+1).toString(16).padStart(32,'0'),
    content,name:domain,type:content.includes(':')?'AAAA':'A',ttl:60,proxied:false}));
  const ds=['A','AAAA'].map(type=>({domain,type,subname:'',ttl:60,touched:'fixture',
    records:cf.filter(r=>r.type===type).map(r=>r.content)}));
  assert.equal(Object.keys(inventory(cf)).length,cf.length);
  assert.equal(rrsets(ds).AAAA.ttl,60);
  for(const type of ['A','AAAA'])for(const ttl of [1,300,900,'60']){
    const stale=r=>r.type===type?{...r,ttl}:r;
    assert.throws(()=>inventory(cf.map(stale)));
    assert.throws(()=>rrsets(ds.map(stale)));
  }
});
