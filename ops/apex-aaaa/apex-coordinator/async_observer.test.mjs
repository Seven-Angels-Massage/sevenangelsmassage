import test from 'node:test';
import assert from 'node:assert/strict';
import {asyncObserver} from './async_observer.mjs';
import {observerChannel} from './observer_channel.mjs';
import {refresh} from './signed_observer.mjs';
import {domain,protectedA,labels} from './native_inventory.mjs';

const pair=()=>crypto.subtle.generateKey('Ed25519',false,['sign','verify']);
const pin=async k=>Buffer.from(await crypto.subtle.exportKey('raw',k.publicKey)).toString('hex');
const desired={A:['84.17.46.51'],AAAA:['2400:52e0:1a00::1307:1']};
async function fixture(scope='25',fault='',used=220){
  let now=1000,calls=0,context=0,source=0,charges=0,late,replay;
  const clock=()=>now,owner='northflank',epoch=3;
  const initial={A:{records:[protectedA,'99.83.231.61'],ttl:900,touched:'fixture'},AAAA:null};
  const before={'99.83.231.61':['f'.repeat(32),{content:'99.83.231.61',type:'A',name:domain,ttl:900,proxied:false}],
    [protectedA]:['1'.repeat(32),{content:protectedA,type:'A',name:domain,ttl:900,proxied:false}]};
  const applied=Object.fromEntries(['4','25','32'].map(k=>[k,{mode:'STOP',revision:'2026-01-01T00:00:00Z'}]));
  if(fault==='steady-managed')applied['4'].mode='START';
  const publish=fault.startsWith('publish');
  if(publish)applied['25'].mode='START';
  const control=structuredClone(applied);
  if(control[scope])control[scope].mode='START';
  const cp={generation:2,payload:{A:{},AAAA:{},bunny:{published:{}}}};
  if(fault==='incident')cp.payload.bunny.published[desired.A[0]]={incident:true,failures:0};
  const rows=new Map([['routine-checkpoint-v1',cp],['apex-v1',{owner,epoch,observed:control,applied,active:null}],
    ['globalping-budget-v1',{lastNow:1,minutes:{0:used}}]]);
  const storage={kv:{get:k=>structuredClone(rows.get(k)),put:(k,v)=>rows.set(k,structuredClone(v))},transactionSync:f=>f()};
  const [b,o,a]=await Promise.all([pair(),pair(),pair()]);
  const pins={broker:await pin(b),observer:await pin(o),audit:await pin(a)};
  const read={
    context(){return {owner,epoch:++context===2&&fault==='transfer'?4:epoch,control,cp};},
    edges(k){return new Set(fault==='unlisted'?[]:[...desired[k],'84.17.46.52','84.17.46.53']);},
    manila(k,n){
      assert.ok(['kiki.bunny.net','coco.bunny.net','ns1.bunnydns.com'].includes(n));
      calls++;
      if(n.startsWith('ns1')){
        assert.ok(['one','both','backup-fails'].includes(fault));
        if(fault==='backup-fails')return null;
      }
      if(fault==='negative'&&n==='kiki.bunny.net')return [];
      if(fault==='no-quorum')return null;
      if(['both','backup-fails'].includes(fault)&&n==='coco.bunny.net')return null;
      if(fault==='one'&&k==='AAAA'&&n==='kiki.bunny.net')return null;
      if(fault==='rotating'&&k==='A')return [n==='kiki.bunny.net'?'84.17.46.51':'84.17.46.52'];
      return desired[k];
    },
    bunnyRedirect(ip){calls++;return fault!=='bad-redirect'&&ip!=='84.17.46.53';},
    sourceReady(){return ++source===1||fault!=='source';},
    discover(){calls++;return {ns:['synthetic']};},
    cloudflare(k){calls++;return {records:desired[k],dns:true,https:k==='A'||fault!=='tls',redirect:true};},
    async plan(scope,input,spend){if(publish)await spend(2);return {checkpoint:cp,add:[],retire:[],mirror:[]};}
  };
  const options={storage,key:o.privateKey,pins,read,clock};
  if(publish){
    for(const k of ['A','AAAA']){
      const ip=desired[k][0];
      before[ip]=[(k==='A'?'2':'3').repeat(32),{content:ip,type:k,name:domain,ttl:900,proxied:false,comment:labels['25'][k]}];
      initial[k]={ttl:900,touched:'fixture',records:[...(initial[k]?.records??[]),ip].sort()};
    }
    if(fault==='publish-missing')initial.AAAA=null;
    cp.payload.bunny.reported_publication={};
    const profile='1'.repeat(64);
    rows.set('native-custody-v1',{access:{witness:profile}});
    options.witness={profile,async confirm({publication},get){
      calls++;assert.equal(publication,true);
      assert.deepEqual(await get(),{A:initial.A.records,AAAA:initial.AAAA.records});
      if(fault==='publish-dissent')throw Error('mismatch');
    }};
  }
  const receiver=await asyncObserver(options);
  const binding={async observe(message,charge){
    replay=async()=> (await asyncObserver(options)).observe(message,charge);
    if(fault==='signature')message.body+=' ';
    return receiver.observe(message,async f=>{
      charges++;
      late=()=>charge(f);
      const ack=await charge(f);
      if(fault==='expired')now+=30000;
      if(fault==='bad-ack')ack.signature='0'.repeat(128);
      return ack;
    });
  }};
  const client=await observerChannel({binding,key:b.privateKey,pin:pins.observer,brokerPin:pins.broker,auditPin:pins.audit,clock});
  const input={epoch,initial,before,control,...(scope==='routine'?{kind:'routine',scope}:{kind:'switch',mode:'START',issue:scope})};
  return {execute:()=>refresh(storage,input,client,clock),late:()=>late(),replay:()=>replay(),
    stats:()=>({calls,charges,source,used:rows.get('globalping-budget-v1').minutes[0]})};
}
test('Bunny START spends 4 + 8, survives receiver replacement without replay',async()=>{
  const f=await fixture();
  assert.deepEqual((await f.execute()).desired,desired);
  await assert.rejects(f.replay());
  await assert.rejects(f.late());
  assert.deepEqual(f.stats(),{calls:6,charges:6,source:0,used:232});
});
test('NS1 is charged only for the affected family after a missing reply',async()=>{
  for(const [fault,debits] of [['one',5],['both',6]]){
    const f=await fixture('25',fault);
    assert.deepEqual((await f.execute()).desired,desired);
    assert.equal(f.stats().used,220+debits+8);
  }
});
test('Manila rotation requires healthy endpoints from distinct authorities',async()=>{
  const f=await fixture('25','rotating');
  assert.deepEqual((await f.execute()).desired.A,['84.17.46.51','84.17.46.52']);
  assert.equal(f.stats().used,236);
});
test('Cloudflare START shares discovery, keeps family proofs independent and never spends',async()=>{
  const f=await fixture('4');
  assert.deepEqual((await f.execute()).desired,desired);
  assert.deepEqual(f.stats(),{calls:3,charges:0,source:2,used:220});
});
test('unchanged routine consumes supplied snapshots only',async()=>{
  const f=await fixture('routine');
  assert.deepEqual((await f.execute()).mirror,[]);
  assert.equal(f.stats().calls,0);
});
for(const fault of ['signature','bad-ack','expired','transfer','no-quorum','negative','backup-fails','bad-redirect','incident','tls','source','limit','unlisted']){
  test('hold observation on '+fault,async()=>{
    const f=await fixture(['tls','source'].includes(fault)?'4':'25',fault,fault==='limit'?250:220);
    await assert.rejects(f.execute());
    if(['signature','expired','bad-ack','limit'].includes(fault))assert.equal(f.stats().calls,0);
    if(['bad-ack','expired'].includes(fault))assert.equal(f.stats().used,221);
    if(fault==='incident')assert.equal(f.stats().used,224);
  });
}
test('steady managed scheduler never requests another Cloudflare source read',async()=>{
  const f=await fixture('routine','steady-managed');
  assert.deepEqual((await f.execute()).mirror,[]);
  assert.equal(f.stats().source,0);
});
test('only signed publication of a complete mirror advances the Bunny report',async()=>{
  const f=await fixture('routine','publish',130);
  assert.deepEqual((await f.execute()).checkpoint.payload.bunny.reported_publication,desired);
  assert.equal(f.stats().calls,1);
  for(const fault of ['publish-missing','publish-dissent']){
    const held=await fixture('routine',fault,130);
    await assert.rejects(held.execute());
    assert.equal(held.stats().calls,fault==='publish-missing'?0:1);
  }
});
