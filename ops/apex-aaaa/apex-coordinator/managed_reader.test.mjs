import test from 'node:test';
import assert from 'node:assert/strict';
import {managedReader} from './managed_reader.mjs';
import {fitCandidateCache} from './native_inventory.mjs';
import {regionalReader,redirectStatus} from './regional_reader.mjs';
import {protectedA,labels,types,domain} from './native_inventory.mjs';

const now=Date.parse('2026-12-16T00:00:00Z');
const bunny={A:['84.17.46.52'],AAAA:['2400:52e0:1500::1094:1']};
const cloud={A:['104.21.65.87'],AAAA:['2606:4700:3034::6815:4157']};
const ok=(ip,secure=true)=>({status:'finished',resolvedAddress:ip,statusCode:301,
  headers:{location:'https://'+(secure?'www.':'')+domain+'/','strict-transport-security':'max-age=31536000; includeSubDomains; preload'},
  tls:secure?{authorized:true,protocol:'TLSv1.3',subject:{alt:'DNS:'+domain},createdAt:'2026-12-01T00:00:00Z',expiresAt:'2027-01-01T00:00:00Z'}:undefined});
const signal=new AbortController().signal;
function fixture({active='25',next=bunny,fault='',health='pass',due=false,more=false}={}){
  const sample={},initial={},payload={A:{},AAAA:{},alerts:[],bunny:{eligibility_version:3,
    surveyed_at:due?null:new Date(now).toISOString(),confirmed:structuredClone(bunny),
    candidates:{},published:{},reported_publication:structuredClone(bunny)}};
  const cp={payload,generation:1,headroom:220,healthRoom:220};
  const current=structuredClone(active==='4'?cloud:bunny);
  if(more)current.A.push('84.17.46.53');
  for(const k of types){
    for(const ip of current[k]){
      sample[ip]=['a'.repeat(32),{type:k,content:ip,comment:labels[active][k]}];
      if(active==='25')payload.bunny.published[ip]={failures:more&&ip.endsWith('53')?1:0,incident:false};
    }
    initial[k]={ttl:900,records:[...current[k],...(k==='A'?[protectedA,'99.83.231.61']:[])].sort()};
  }
  sample['99.83.231.61']=['c'.repeat(32),{type:'A',content:'99.83.231.61'}];
  sample[protectedA]=['b'.repeat(32),{type:'A',content:protectedA}];
  const control={'4':{mode:active==='4'?'START':'STOP'},'25':{mode:active==='25'?'START':'STOP'}};
  let spent=0,resolves=0,confirmed=0;
  const delays=[];
  let time=now;
  const data=new Map(),observations={get:k=>data.get(k),put:(k,v)=>data.set(k,structuredClone(v)),delete:k=>data.delete(k)};
  const reader=managedReader({clock:()=>time,observations,context:async()=>({owner:'actions',epoch:1}),delay:async t=>delays.push(t),
    resolve:async()=>{resolves++;return fault==='last'&&resolves===9?cloud:next;},
    regional:{
      edges:async k=>new Set(fault==="unlisted"?[]:current[k]),
      manila:async(k,n)=>(fault==='missing'&&n!=='kiki.bunny.net'||fault==='fallback'&&n==='coco.bunny.net')?null:next[k],
      health:async ip=>ip.endsWith('53')?health:'pass',survey:async k=>next[k]
    }});
  const run=(scope='routine')=>reader.plan(scope,{initial,sample,control,cp},async n=>{
    if(fault==='budget'&&spent+n>2)throw Error('limit');
    spent+=n;
  },signal,async()=>{confirmed++;return fault==='conflict'?bunny:next;});
  async function tick(sec,scope){
    time=now+sec*1000;
    const plan=await run(scope);
    cp.payload=plan.checkpoint.payload;
    return plan;
  }
  async function mature(scope){
    for(const t of [0,60,120,180,240]){
      const p=await tick(t,scope);
      assert.deepEqual([p.mirror,p.retire,p.add],[[],[],[]]);
    }
    return tick(300,scope);
  }
  return {run,tick,mature,cp,initial,sample,control,setHealth:s=>health=s,stats:()=>({spent,resolves,confirmed,delays})};
}
test('ordinary steady state and scheduled Bunny observation never spend on a witness',async()=>{
  for(const scope of ['routine','bunny']){
    const f=fixture();const plan=await f.run(scope);
    assert.deepEqual(plan.add,[]);assert.deepEqual(plan.retire,[]);
    assert.deepEqual(f.stats(),{spent:2,resolves:0,confirmed:0,delays:[]});
  }
});
test('Cloudflare unchanged discovery is one pair, with no Bunny calls',async()=>{
  const f=fixture({active:'4',next:cloud});
  assert.deepEqual((await f.run()).mirror,[]);
  assert.deepEqual(f.stats(),{spent:0,resolves:1,confirmed:0,delays:[]});
});
function rotation(dual=false){
  const f=fixture({active:'4'}),second='172.67.189.179',data=new Map();
  f.sample[second]=['c'.repeat(32),{type:'A',content:second,comment:labels['4'].A}];
  f.initial.A.records.push(second);f.initial.A.records.sort();
  const steady={...cloud,A:[...cloud.A,second].sort()},single={...cloud,A:['172.64.80.1']};
  if(dual){
    const ip='2606:4700:3035::ac43:bdb3';
    f.sample[ip]=['d'.repeat(32),{type:'AAAA',content:ip,comment:labels['4'].AAAA}];
    f.initial.AAAA.records.push(ip);f.initial.AAAA.records.sort();
    steady.AAAA=[...cloud.AAAA,ip].sort();
    single.AAAA=['2606:4700:130:436c:6f75:6466:6c61:7265'];
  }
  const control={'4':{mode:'START',revision:'r1'},'25':{mode:'STOP'}};
  let confirms=0,reads=0;
  async function tick(sec,next=single,epoch=1,owner='actions',confirm=next){
    const observations={get:k=>data.get(k),put:(k,v)=>data.set(k,structuredClone(v)),delete:k=>data.delete(k)};
    const reader=managedReader({observations,context:async()=>({owner,epoch}),
      clock:()=>now+1000*sec,delay:async()=>{},resolve:async()=>{reads++;return next;}});
    const plan=await reader.plan('routine',{...f,control},async()=>assert.fail('probe'),signal,
      async()=>{confirms++;return confirm;});
    f.cp=plan.checkpoint;return plan;
  }
  return {tick,steady,single,control,data,stats:()=>({reads,confirms})};
}
test('Dec 16 pair to singleton reversals retain the verified set without extra calls',async()=>{
  const r=rotation();
  for(const [i,duration] of [126,179,126,123].entries()){
    for(let s=0;s<duration;s+=60){
      const p=await r.tick(i*600+s);
      assert.deepEqual(p.checkpoint.payload.A.desec_managed,r.steady.A);
      assert.deepEqual([p.add,p.mirror,p.retire],[[],[],[]]);
    }
    assert.deepEqual((await r.tick(i*600+duration,r.steady)).retire,[]);
  }
  assert.deepEqual(r.stats(),{reads:16,confirms:0});
});
test('four audited reversal windows retain both families at different wake timings',async()=>{
  // Intervals between provider writes in ms. The upstream answer duration is unknown.
  for(const duration of [125712,181363,124998,123432]){
    for(let step=40;step<=95;step+=5)for(let offset=0;offset<40;offset+=5){
      const r=rotation(),transient={...r.single,AAAA:['2606:4700:130:436c:6f75:6466:6c61:7265']};
      let t=offset;
      for(;t*1000<duration;t+=step){
        const p=await r.tick(t,transient);
        assert.deepEqual([p.add,p.retire,p.mirror],[[],[],[]]);
        for(const k of types)assert.deepEqual(p.checkpoint.payload[k].desec_managed,r.steady[k]);
      }
      const recovered=await r.tick(t,r.steady);
      assert.deepEqual([recovered.add,recovered.retire,recovered.mirror],[[],[],[]]);
      assert.equal(r.stats().confirms,0);
    }
  }
});
test('persistent singleton must still pass normal checks and overlap before retirement',async()=>{
  const r=rotation();
  for(const t of [0,1,60,120,180,240,241])assert.deepEqual((await r.tick(t)).add,[]);
  const p=await r.tick(300);
  assert.deepEqual(p.mirror,r.single.A);assert.deepEqual(p.retire,[]);
  assert.deepEqual(r.stats(),{reads:11,confirms:1});
});
test('old WWW or unlabelled samples cannot complete the dedicated source streak',async()=>{
  for(const host of ['www.sevenangelsmassage.com',undefined]){
    const r=rotation();
    for(const t of [0,60,120,180,240])await r.tick(t);
    const {identity}=r.data.get('observer-cloud-candidate-v1');
    assert.equal(identity.host,'cloudflare.sevenangelsmassage.com');
    if(host)identity.host=host;
    else delete identity.host;
    assert.deepEqual((await r.tick(300)).add,[]);
    assert.equal(r.stats().confirms,0);
  }
});
test('an interrupted, changed or transferred candidate cannot inherit the streak',async()=>{
  for(const reason of ['epoch','actor','revision','gap','clock','other','failure','recovery']){
    const r=rotation();
    for(const t of [0,60,120,180,240])await r.tick(t);
    if(reason==='other')await r.tick(255,{...cloud,A:['172.64.80.2']});
    if(reason==='revision')r.control['4'].revision='r2';
    if(reason==='failure')await assert.rejects(r.tick(255,null));
    if(reason==='recovery')await r.tick(255,r.steady);
    const plan=await r.tick(reason==='gap'?360:reason==='clock'?180:300,
      r.single,reason==='epoch'?2:1,reason==='actor'?'northflank':'actions');
    assert.deepEqual(plan.add,[],reason);assert.equal(r.stats().confirms,0);
  }
});
test('pair confirmation stages new addresses while retaining old ones',async()=>{
  const next={...cloud,A:['172.67.189.179']};
  const f=fixture({active:'4',next}),plan=await f.mature();
  assert.deepEqual(plan.mirror,next.A);assert.deepEqual(plan.retire,[]);
  assert.deepEqual(f.stats(),{spent:0,resolves:9,confirmed:1,delays:[5000,5000,5000]});
  assert.deepEqual(plan.checkpoint.payload.A.desec_managed,[...cloud.A,...next.A].sort());
  for(const fault of ['last','conflict'])await assert.rejects(fixture({active:'4',next,fault}).mature());
});
test('Bunny change requires stable Manila and independent checks, no same-step removal',async()=>{
  const next={...bunny,A:['84.17.46.53']},f=fixture({next});
  const plan=await f.mature();
  assert.deepEqual(plan.mirror,next.A);assert.deepEqual(plan.retire,[]);
  assert.deepEqual(plan.checkpoint.payload.bunny.reported_publication,bunny);
  assert.equal(f.stats().spent,15);
  const rescued=fixture({fault:'fallback',next});
  assert.deepEqual((await rescued.mature()).mirror,next.A);
  assert.equal(rescued.stats().spent,16);
  await assert.rejects(fixture({fault:'missing',next}).mature());
  await assert.rejects(fixture({next:{...bunny,A:[protectedA]}}).mature());
});
test('survey reserves every test, honours quarantine and preserves healthy siblings',async()=>{
  const next={...bunny,A:[...bunny.A,'84.17.46.53']};
  const f=fixture({more:true,next,health:'fail',due:true}),p=await f.mature();
  assert.deepEqual(p.retire,['84.17.46.53']);
  assert.equal(p.checkpoint.payload.alerts[0].kind,'https_failure');
  assert.deepEqual((await fixture({more:true,next,health:'unknown',due:true}).run()).retire,[]);
  const limited=fixture({due:true,fault:'budget'});
  await assert.rejects(limited.run());assert.equal(limited.stats().spent,2);
  const normal=fixture({due:true});await normal.run();assert.equal(normal.stats().spent,16);
  const reduced=fixture({due:true});reduced.cp.headroom=15;
  await reduced.run();assert.equal(reduced.stats().spent,10);
});
test('a large historical cache still allows a no-change checkpoint without losing active state',async()=>{
  const f=fixture(),p=f.cp.payload,b=p.bunny;
  const stamp='2026-12-15T00:00:00.000Z';
  for(let n=1;n<=256;n++){
    const ip='2400:52e0:1500::'+n.toString(16)+':1';
    b.candidates[ip]={first_seen:stamp,last_seen:stamp,checked_at:stamp,https:'unknown'};
  }
  b.reported_publication={AAAA:['2400:52e0:1500::100:1']};
  b.published[bunny.A[0]]={failures:2,incident:true};
  p.alerts.push({rrtype:'A',kind:'https_failure',records:bunny.A,added:[],removed:[]});
  const prior=structuredClone(p);
  const plan=await f.run(),after=plan.checkpoint.payload;
  assert.deepEqual(p,prior);
  assert.deepEqual([plan.add,plan.retire,plan.mirror],[[],[],[]]);
  assert.ok(Buffer.byteLength(JSON.stringify(after))<=32768);
  assert.ok(Object.keys(after.bunny.candidates).length<256);
  for(const ip of [...bunny.A,...bunny.AAAA,...b.reported_publication.AAAA])
    assert.ok(after.bunny.candidates[ip]);
  assert.deepEqual(after.alerts,p.alerts);
  assert.deepEqual(after.bunny.published,b.published);
  assert.deepEqual(after.bunny.reported_publication,b.reported_publication);
});
test('cache budget uses UTF-8 bytes and refuses excess mandatory data',()=>{
  const old={last_seen:'2026-12-10T00:00:00Z'},recent={last_seen:'2026-12-15T00:00:00Z'};
  const p={bunny:{published:{},probe_minutes:{1:12},candidates:{a:recent,b:old}},alerts:['✓']};
  p.alerts[0]+='x'.repeat(32769-Buffer.byteLength(JSON.stringify(p)));
  fitCandidateCache(p);
  assert.deepEqual(p.bunny.candidates,{a:recent});
  assert.deepEqual(p.bunny.probe_minutes,{1:12});
  p.alerts.push('x'.repeat(80));
  assert.throws(()=>fitCandidateCache(p,['a']));
});
test('mirror mismatch holds before any measurement',async()=>{
  const f=fixture();f.initial.A.records.pop();
  await assert.rejects(f.run());assert.equal(f.stats().spent,0);
});
for(const fault of ['wrong-peer','expired','cn-only','hsts','duplicate','location','untrusted','http']){
  test('Bunny rejects '+fault,()=>{
    const ip=bunny.A[0],r=ok(ip);
    if(fault==='wrong-peer')r.resolvedAddress='1.1.1.1';
    if(fault==='expired')r.tls.expiresAt='2026-12-02T00:00:00Z';
    if(fault==='cn-only')r.tls.subject={CN:domain};
    if(fault==='hsts')r.headers['strict-transport-security']='max-age=300';
    if(fault==='duplicate')r.headers.Location=r.headers.location;
    if(fault==='location')r.headers.location='https://example.invalid';
    if(fault==='untrusted')r.tls.authorized=false;
    if(fault==='http')r.statusCode=200;
    assert.notEqual(redirectStatus(r,ip,true,now),'pass');
  });
}
test('regional result requires Manila identity, region diversity and one POST per measurement',async()=>{
  const requests=new Map();let fault='';
  const r=regionalReader({clock:()=>now,delay:async()=>{},send:async(url,opt)=>{
    assert.equal(opt.redirect,'manual');assert.ok(url.startsWith('https://api.globalping.io/v1/measurements'));
    if(opt.method==='POST'){
      const req=JSON.parse(opt.body);
      assert.equal(req.limit,req.locations.length);
      assert.ok(req.locations.every(row=>!Object.hasOwn(row,'limit')));
      const id=String(requests.size+1);requests.set(id,req);
      return Response.json({id},{status:202});
    }
    const id=url.split('/').at(-1),{type,target}=requests.get(id);
    const results=type==='dns'?[{probe:{city:'Manila',country:fault==='city'?'US':'PH'},result:{
      rawOutput:';; flags: qr aa;',statusCode:0,status:'finished',answers:[{name:target+'.',type:'A',value:bunny.A[0]}]}}]:
      ['AS',fault==='dup'?'AS':'EU'].map(continent=>({probe:{continent},result:ok(target,requests.get(id).measurementOptions.protocol==='HTTPS')}));
    return Response.json({type,id,target,results,status:'finished'});
  }});
  assert.deepEqual(await r.manila('A','kiki.bunny.net',signal),bunny.A);
  assert.equal(await r.health(bunny.A[0],signal),'pass');assert.equal(requests.size,3);
  fault='city';assert.equal(await r.manila('A','kiki.bunny.net',signal),null);
  fault='dup';await assert.rejects(r.health(bunny.A[0],signal));
  await assert.rejects(r.health('127.0.0.1',signal));
});
test('a throttle never starts another measurement',async()=>{
  let calls=0;
  const r=regionalReader({send:async()=>{calls++;return new Response(null,{status:429});}});
  assert.equal(await r.manila('A','kiki.bunny.net',signal),null);
  assert.equal(calls,1);
});

import {routineHeadroom,routineOperation} from './routine_store.mjs';
test('a full simulated day protects every Manila pair, health checks and the START reserve',async()=>{
  const f=fixture({due:true}),cp=f.cp;
  const control={'25':{mode:'START'},'4':{mode:'STOP'},'32':{mode:'STOP'}};
  const cur={owner:'actions',active:null,epoch:1,observed:control,applied:control};
  const kv=new Map([['routine-checkpoint-v1',cp],['globalping-budget-v1',{lastNow:now,minutes:{}}]]);
  kv.put=kv.set;
  let health=0,regional=0,peak=0;
  for(let minute=0;minute<1440;minute++){
    const t=now+minute*60000;
    const spend=count=>{
      const debit=routineOperation(kv,cur,{op:'probe-reserve',scope:'routine',epoch:1,control,count},'actions',t);
      assert.equal(debit.reserved,true);
      peak=Math.max(peak,debit.used);
    };
    cp.healthRoom=routineHeadroom(kv,t);
    cp.headroom=routineHeadroom(kv,t,2);
    const reader=managedReader({clock:()=>t,delay:async()=>{},regional:{
      edges:async k=>new Set(bunny[k]),
      manila:async k=>bunny[k],health:async()=>{health++;return 'pass';},
      survey:async k=>{regional++;return bunny[k];}
    }});
    const plan=await reader.plan('routine',{cp,control,initial:f.initial,sample:f.sample},spend,signal);
    assert.equal(Date.parse(plan.checkpoint.payload.bunny.checked_at),t);
    cp.payload=plan.checkpoint.payload;
  }
  assert.equal(health,288);assert.ok(peak<=220&&regional>0&&regional<288);
});
test('a deferred survey cannot refresh health, clear an incident or claim new evidence',async()=>{
  const f=fixture({due:true});
  f.cp.healthRoom=9;
  f.cp.payload.bunny.published[bunny.A[0]]={incident:true,failures:2};
  const plan=await f.run();
  const b=plan.checkpoint.payload.bunny;
  assert.equal(b.surveyed_at,null);
  assert.equal(b.published[bunny.A[0]].incident,true);
  assert.equal(f.stats().spent,2);
});
test('rotating answers cannot use the next minute of protected Manila capacity',async()=>{
  const f=fixture({next:{A:['84.17.46.53'],AAAA:bunny.AAAA}});
  f.cp.healthRoom=2;
  await assert.rejects(f.mature());
  assert.equal(f.stats().spent,12);
  assert.equal(f.stats().confirmed,0);
});

test('official membership is per family, fresh, canonical and redirect-free',async()=>{
  let calls=0;
  const reader=regionalReader({send:async(url,opt)=>{
    assert.equal(opt.redirect,'manual');
    assert.equal(url,'https://api.bunny.net/system/edgeserverlist/ipv6');
    return new Response(JSON.stringify([++calls===1?'2400:52e0:1500:0:0:0:1094:1':'127.0.0.1']));
  }});
  assert.ok((await reader.edges('AAAA',signal)).has(bunny.AAAA[0]));
  await assert.rejects(reader.edges('AAAA',signal));
  assert.equal(calls,2);
});
test('the first hop cannot skip the apex or return another redirect code',()=>{
  for(const ip of [...bunny.A,...bunny.AAAA]){
    const first=ok(ip,false);
    assert.equal(redirectStatus(first,ip,false,now),'pass');
    for(const statusCode of [302,307,308]){
      assert.equal(redirectStatus({...first,statusCode},ip,false,now),'fail');
    }
    assert.equal(redirectStatus(ok(ip),ip,false,now),'fail');
  }
});

test('Dec 19–20 Manila alert intervals retain both families even with staggered changes',async()=>{
  // Differences between A completion timestamps. Neither timing nor failed
  // AAAA candidates are inferred from recursive resolver agreement.
  for(const duration of [119,116,118,118,127,118,116,122,127]){
    for(const kind of ['A','AAAA','both']){
      const r=rotation(true);
      const seed=kind==='both'?r.single:{...r.steady,[kind]:r.single[kind]};
      for(const time of [0,60,120,180]){
        const plan=await r.tick(time,time<duration?seed:r.steady);
        assert.deepEqual([plan.add,plan.retire,plan.mirror],[[],[],[]]);
        for(const k of types)assert.deepEqual(plan.checkpoint.payload[k].desec_managed,r.steady[k]);
      }
      assert.equal(r.stats().confirms,0);
    }
  }
});
test('failed confirmation resets the streak before a persistent singleton can be staged',async()=>{
  const r=rotation(true);
  for(let t=0;t<300;t+=60)await r.tick(t);
  await assert.rejects(r.tick(300,r.single,1,'actions',r.steady));
  for(let t=360;t<660;t+=60)assert.deepEqual((await r.tick(t)).add,[]);
  const plan=await r.tick(660);
  assert.deepEqual(plan.retire,[]);
  assert.deepEqual(plan.mirror,Object.values(r.single).flat().sort());
});

for(const active of ['4','25'])for(const k of types){
  test(active+' '+k+' add, replace and retire each require six observations across five minutes',async()=>{
    const source=active==='4'?cloud:bunny;
    const extra=k==='A'?'84.17.46.56':'2400:52e0:1500::1094:2';
    for(const mode of ['add','replace','retire']){
      const next=structuredClone(source);
      if(mode!=='retire')next[k]=[...mode==='add'?source[k]:[],extra].sort();
      const f=fixture({active,next});
      if(mode==='retire'){
        f.sample[extra]=['e'.repeat(32),{type:k,content:extra,comment:labels[active][k]}];
        f.initial[k].records.push(extra);f.initial[k].records.sort();
        if(active==='25')f.cp.payload.bunny.published[extra]={incident:false,failures:0};
      }
      const before=structuredClone(f.cp.payload);
      const plan=await f.mature(active==='25'?'bunny':'routine');
      assert.deepEqual(plan.mirror,mode==='retire'?[]:[extra]);
      assert.deepEqual(plan.retire,mode==='retire'?[extra]:[]);
      assert.equal(f.stats().confirmed,1);
      f.cp.payload=before; // Simulate a rejected downstream publication.
      const again=await f.tick(360);
      assert.deepEqual([again.retire,again.add],[[],[]]);
    }
  });
}
test('Bunny reversal, revision change and closely spaced wakes cannot complete a streak',async()=>{
  const next={...bunny,A:['84.17.46.54']},f=fixture({next});
  for(const t of [0,60,120,180,240])await f.tick(t);
  next.A=bunny.A;await f.tick(245);next.A=['84.17.46.54'];
  for(const t of [300,360,420,480,540])await f.tick(t);
  f.control['25'].revision='new';
  for(const t of [600,640,680,720,760,800,840,880,899])assert.deepEqual((await f.tick(t)).add,[]);
  assert.equal(f.stats().confirmed,0);
  assert.deepEqual((await f.tick(920)).mirror,next.A);
});
test('Bunny quarantine requires fresh sibling and failure evidence at promotion',async()=>{
  for(const status of ['unknown','pass','budget']){
    const next={...bunny,A:[...bunny.A,'84.17.46.53']};
    const f=fixture({next,more:true,health:'fail',due:true});
    for(const t of [0,60,120,180,240])assert.deepEqual((await f.tick(t)).retire,[]);
    if(status==='budget')f.cp.healthRoom=2;
    else f.setHealth(status);
    assert.deepEqual((await f.tick(300)).retire,[]);
  }
});
