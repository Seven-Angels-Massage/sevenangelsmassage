// Synthetic-only fixture. No external fetch, environment access or real keys.
import {localEvidence} from './native_policy.mjs';
import {nativeBroker} from './native_providers.mjs';
import {sha256} from './operator_handoff.mjs';
import {PRIVATE_PATH,canonical} from './writer_admission.mjs';
import {same,domain,encode,blobSha,view,digest} from './native_inventory.mjs';
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const random=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
const ok=(x,tag)=>{if(!x)throw Error(tag);};
const bytes=new TextEncoder();
const ids={'4':6669544465,'25':6850530419,'32':6871017840};
export async function exercise(storage,v,actor,fault='',latency=0){
  const {kv}=storage, initial=v.requests[0].plan.journal;
  let rows=structuredClone(initial.before),sets=structuredClone(initial.initial),saved=v.recovery,control;
  const tokens={},grants={},calls=[];
  for(const k of ['cloudflare','desec','recovery','issues']){
    tokens[k]=random();grants[k]=await sha256(tokens[k]);
  }
  const {issues,...writes}=grants;
  const admission={APEX_ADMISSION_ACTIONS_KEY:random(),APEX_ADMISSION_NORTHFLANK_KEY:random()};
  kv.put('apex-v1',{...v.state,owner:actor});
  kv.put('operator-ledger-v1',{handoff:null,enrolled:{owner:actor,grants:writes}});
  kv.put('apex-auth-v1',{lastNow:0,entries:[]});
  kv.put('routine-checkpoint-v1',{generation:1,payload:{
    A:{desec_managed:v.desired['4'].A},AAAA:{desec_managed:v.desired['4'].AAAA},
    bunny:{published:Object.values(v.desired['25']).flat(),reported_publication:{}}}});
  kv.put('globalping-budget-v1',{lastNow:Date.now(),minutes:{}});
  let sends=0,reads=0,trip=false;
  async function transport(url,opt){
    if(latency)await new Promise(done=>setTimeout(done,latency));
    const u=new URL(url),m=opt.method,b=opt.body&&JSON.parse(opt.body);
    const reply=data=>Response.json(data);
    const auth=k=>ok(opt.redirect==='error'&&opt.headers.Authorization===(k==='desec'?'Token ':'Bearer ')+tokens[k],'scope');
    if(m==='GET')reads++;else sends++;
    if(u.hostname==='api.github.com'&&u.pathname.includes('/issues/')){
      const n=u.pathname.split('/').pop(),c=control[n];
      auth('issues');ok(m==='GET','issue write');
      return reply({id:ids[n],number:+n,state:c.mode==='STOP'?'closed':'open',
        updated_at:c.revision,closed_at:c.mode==='STOP'?c.revision:null});
    }
    if(u.hostname==='api.cloudflare.com'){
      auth('cloudflare');
      if(m==='GET'){
        ok(u.searchParams.get('name')===domain,'scope');
        const result=Object.values(rows).reverse().map(([id,r])=>({id,...r}));
        return reply({success:true,result,result_info:{total_count:result.length,total_pages:1,page:1,count:result.length}});
      }
      ok(m==='POST'&&u.pathname.endsWith('/dns_records/batch'),'method');
      calls.push('cloudflare');
      for(const {id} of b.deletes??[]){
        const ip=Object.keys(rows).find(k=>rows[k][0]===id);ok(ip,'unknown ID');delete rows[ip];
      }
      for(const r of b.posts??[]){
        const id=Math.max(100,...Object.values(rows).map(([id])=>parseInt(id,16)))+1;
        rows[r.content]=[id.toString(16).padStart(32,'0'),r];
      }
      return reply({success:true});
    }
    if(u.hostname==='desec.io'){
      auth('desec');ok(u.pathname==='/api/v1/domains/'+domain+'/rrsets/','desec path');
      if(m==='GET')return reply(Object.entries(sets).filter(([,s])=>s).map(([type,x])=>
        ({domain,subname:'',type,...x,records:[...x.records].reverse()})));
      ok(m==='PATCH','desec method');calls.push('desec');
      for(const x of b){
        ok(x.subname===''&&['A','AAAA'].includes(x.type),'desec name');
        sets[x.type]=x.records.length?{ttl:x.ttl,records:x.records,touched:initial.initial.A.touched}:null;
      }
      return new Response(null,{status:204});
    }
    auth('recovery');ok(u.hostname==='api.github.com'&&u.pathname.endsWith('/contents/ordinary-apex-state.json'),'file');
    const data=encode(saved),sha=await blobSha(bytes.encode(data));
    if(m==='GET'){
      ok(u.searchParams.get('ref')==='dns/ordinary-apex-state','branch');
      return reply({type:'file',encoding:'base64',sha,content:btoa(data)});
    }
    ok(m==='PUT'&&b.branch==='dns/ordinary-apex-state'&&sha===b.sha,'CAS');
    calls.push('recovery');saved=JSON.parse(atob(b.content));
    if(fault==='lost')throw Error('lost');
    if(fault==='mismatch')return reply({content:{sha}});
    return reply({content:{sha:await blobSha(bytes.encode(encode(saved)))}});
  }
  const options={admission,credentials:tokens,grants,transport,
    evidence:input=>localEvidence(storage,input)};
  let broker=await nativeBroker(storage,options);
  async function request(c,role=actor){
    const body=JSON.stringify(c),nonce=random().slice(0,32),stamp=String(Date.now());
    const key=await crypto.subtle.importKey('raw',Uint8Array.from(admission['APEX_ADMISSION_'+role.toUpperCase()+'_KEY'].match(/../g),
      x=>parseInt(x,16)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const signature=hex(await crypto.subtle.sign('HMAC',key,bytes.encode(canonical(role,stamp,nonce,await sha256(body),PRIVATE_PATH))));
    return broker.request({actor:role,body,stamp,nonce,signature});
  }
  const state=()=>kv.get('apex-v1');
  const run=async r=>{
    control=r.control;
    ok((await request({op:'observe',control})).accepted,'observe');
    if(r.issue==='25'&&r.mode==='START')ok((await request({op:'probe-reserve',control,epoch:r.epoch,scope:'start',count:1})).result?.reserved,'budget');
    if(r.mode==='START'&&r.issue!=='32'){
      const k='native-eligibility-v1:'+r.issue;
      const proof={epoch:r.epoch,generation:1,control,source:await digest(rows),initial:await digest(sets),
        desired:v.desired[r.issue],at:Date.now()};
      kv.put(k,{...proof,at:proof.at-31000});
      const count=sends;
      ok(!(await request(r)).accepted&&sends===count,'stale managed evidence');
      kv.put(k,proof);
    }
    const x=structuredClone(r);
    if(r.issue==='32'&&r.mode==='STOP')x.plan.journal.detail.batch.deletes.reverse();
    if(fault==='tamper'){
      x.plan.journal.targets.desec.A.records=x.plan.journal.targets.desec.A.records.filter(ip=>ip!=='1.1.1.1');
      x.plan.targets.desec=await digest(x.plan.journal.targets.desec);
      ok(!(await request(x)).accepted&&!sends,'forged target');return;
    }
    const res=await request(x);
    ok(res.accepted,'reserve '+r.issue+' '+r.mode);
    const args={epoch:res.result.epoch,source:r.plan.source};
    const step=async stage=>{
      const cmd={op:'dispatch',...args,stage};
      const status=(await request(cmd)).result?.status;
      if(fault){
        broker=await nativeBroker(storage,options);
        ok(status==='held'&&!(await request(cmd)).accepted&&sends===1,'uncertain reissued');
        trip=true;return;
      }
      ok(status==='verified','stage '+stage+' '+status);
    };
    if(r.kind==='ordinary-normal')await Promise.all([step('desec'),step('recovery')]);
    else if(r.issue==='32'){
      if(r.mode==='STOP')await step('recovery');
      if(trip)return;
      await Promise.all([step('cloudflare'),step('desec')]);
      if(r.mode==='START')await step('recovery');
    }else{await step('cloudflare');await step('desec');}
    ok((await request({op:'complete',...args})).accepted,'complete');
    ok(state().active===null&&sets.A.records.includes('1.1.1.1'),'unrelated record');
  };
  ok(!(await request({op:'status'},actor==='actions'?'northflank':'actions')).accepted,'standby');
  if(fault){await run(v.requests[0]);return {fault,sends};}
  for(const r of v.requests)await run(r);
  ok(same(view(rows),view(initial.before))&&same(sets,initial.initial)&&same(saved,v.recovery),'restoration');
  ok(calls.length===14,'provider count');
  const result={actor,switches:6,sends,reads,restored:true};
  rows=v.normal.plan.journal.before;
  await run(v.normal);
  ok(sends===16&&sets.A.records.includes('8.8.8.8'),'ordinary sync');
  return {...result,ordinarySync:true};
}
