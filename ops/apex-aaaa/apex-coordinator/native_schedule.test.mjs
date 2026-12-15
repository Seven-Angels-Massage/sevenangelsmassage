import test from 'node:test';
import assert from 'node:assert/strict';
import {deliver} from './native_schedule.mjs';
import {localEvidence,recordObservation} from './native_policy.mjs';
import {labels} from './native_inventory.mjs';

const delivery={chat:'https://chat.googleapis.com/v1/spaces/test/messages?key=a&token=b',
  heartbeat:'https://sm.hetrixtools.net/hb/?s=test'};
function context(){
  const sent=[],commands=[];
  const input={delivery,guard(){},clock:()=>1,start:0,epoch:1,control:{},cp:{generation:2,savedAt:1},
    async call(c){
      commands.push(c.op);
      if(c.op==='notification-list')return {items:[{seq:1,status:'pending',kind:'routine'}]};
      if(c.op==='notification-get')return {payload:{at:1,delta:{}}};
      if(c.op==='cycle-record')return {recorded:true,heartbeat:true,minute:1,claim:'y'};
      return {claim:'x',acknowledged:true};
    },
    async transport(url,opts){
      sent.push(opts.method);
      assert.equal(opts.redirect,'error');
      if(opts.method==='POST')return Response.json({name:'spaces/test/messages/m'});
      throw Error('uncertain heartbeat');
    }};
  return {input,sent,commands};
}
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
    initial:{A:{ttl:900,records:[]},AAAA:{ttl:900,records:[]}}};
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
