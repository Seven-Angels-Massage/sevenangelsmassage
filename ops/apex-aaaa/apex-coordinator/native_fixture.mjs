// Synthetic-only fixture. No external fetch, environment access or real keys.
import {localEvidence,recordObservation} from './native_policy.mjs';
import {wakeGateway,wakePath} from './native_actions.mjs';
import {nativeBroker} from './native_providers.mjs';
import {sha256} from './operator_handoff.mjs';
import {PRIVATE_PATH,canonical} from './writer_admission.mjs';
import {same,domain,encode,blobSha,view,digest} from './native_inventory.mjs';
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const random=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
const ok=(x,tag)=>{if(!x)throw Error(tag);};
const bytes=new TextEncoder();
const ids={'4':6669544465,'25':6850530419,'32':6871017840};
export async function exercise(storage,v,actor,fault='',latency=0,installer,protectedRole,full=false){
  const {kv}=storage, initial=v.requests[0].plan.journal;
  let rows=structuredClone(initial.before),sets=structuredClone(initial.initial),saved=v.recovery,control;
  const tokens={},grants={},calls=[];
  for(const k of ['cloudflare','desec','recovery','issues']){
    tokens[k]=random();grants[k]=await sha256(tokens[k]);
  }
  if(protectedRole)grants.recovery=await (await import('./managed_store_fixture.mjs')).fixtureRecovery(protectedRole);
  const {issues,...writes}=grants;
  const admission={APEX_ADMISSION_ACTIONS_KEY:random(),APEX_ADMISSION_NORTHFLANK_KEY:random()};
  const resume=fault==='wake-restart',wake=fault==='wake'||resume,receipts=[];
  let interrupted=false;
  let afterSchedules;
  const payload={alerts:[],
    A:{desec_managed:v.desired['4'].A},AAAA:{desec_managed:v.desired['4'].AAAA},
    bunny:{published:Object.fromEntries(Object.values(v.desired['25']).flat().map(ip=>[ip,{failures:0,incident:false}])),reported_publication:{}}};
  if(wake&&installer){
    afterSchedules=await installer(storage,admission,writes,{control:v.state.observed,saved,
      cloudflare:Object.values(rows).map(([id,r])=>({...r,id})),
      desec:Object.entries(sets).filter(([,rr])=>rr).map(([type,rr])=>({domain,type,subname:'',...rr})),
      payload:{...payload,bunny:{...payload.bunny,eligibility_version:3,reported_publication:v.desired['25']}}});
  }else{
    kv.put('apex-v1',{...v.state,owner:actor});
    kv.put('operator-ledger-v1',{handoff:null,enrolled:{owner:actor,grants:writes}});
    kv.put('apex-auth-v1',{lastNow:0,entries:[]});
    kv.put('routine-checkpoint-v1',{generation:1,payload});
    kv.put('globalping-budget-v1',{lastNow:Date.now(),minutes:{}});
    if(wake)kv.put('actions-wakes-v1',{last:0,entries:[]});
  }
  if(wake){
    kv.put('native-actions-policy-v1',{enabled:true,revision:v.revision,allowStart:true});
  }
  let chats=0,pulses=0;
  let dsCalls=0,sends=0,reads=0,trip=false;
  async function transport(url,opt){
    ok(opt.redirect==='manual','redirect policy');
    if(latency)await new Promise(done=>setTimeout(done,latency));
    const u=new URL(url),m=opt.method,b=opt.body&&JSON.parse(opt.body);
    const reply=data=>Response.json(data);
    if(u.hostname==='chat.googleapis.com'){
      ok(m==='POST'&&b.text.includes('84.17.46.52')&&!opt.headers.Authorization,'notice');
      chats++;return reply({name:'spaces/test/messages/ok'});
    }
    if(u.hostname==='sm.hetrixtools.net'){
      ok(m==='GET'&&chats===1,'heartbeat');pulses++;return reply({});
    }
    const auth=k=>ok(opt.headers.Authorization===(k==='desec'?'Token ':'Bearer ')+tokens[k],'scope');
    if(m==='GET')reads++;else sends++;
    if(u.hostname==='api.github.com'&&u.pathname.includes('/issues/')){
      if(resume&&!interrupted&&Object.values(kv.get('apex-v1').active?.stages??{hold:null}).every(x=>x==='verified')){
        interrupted=true;
        throw Error('interrupted before completion');
      }
      const n=u.pathname.split('/').pop(),c=control[n];
      auth('issues');ok(m==='GET'&&u.href==='https://api.github.com/repos/Seven-Angels-Massage/sevenangelsmassage/issues/'+n,'issue scope');
      return reply({id:ids[n],number:+n,state:c.mode==='STOP'?'closed':'open',
        updated_at:c.revision,closed_at:c.mode==='STOP'?c.revision:null});
    }
    if(u.hostname==='api.cloudflare.com'){
      auth('cloudflare');
      if(m==='GET'){
        ok(u.searchParams.get('name')===domain&&u.searchParams.get('page')==='1'&&u.searchParams.get('per_page')==='500','scope');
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
      dsCalls++;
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
    auth('recovery');
    const path='ordinary-apex-state.json';
    ok(u.href==='https://api.github.com/repos/Seven-Angels-Massage/sam-apex-recovery/contents/'+path+
      (m==='GET'?'?ref=main':'')&&opt.redirect==='manual','isolated recovery only');
    const data=encode(saved),sha=await blobSha(bytes.encode(data));
    if(m==='GET'){
      if(fault==='missing-file')return new Response(null,{status:404});
      return reply({type:'file',path:fault==='wrong-path'?'other.json':path,encoding:'base64',sha,content:btoa(data)});
    }
    ok(m==='PUT'&&b.branch==='main'&&sha===b.sha,'CAS');
    calls.push('recovery');saved=JSON.parse(atob(b.content));
    if(fault==='lost')throw Error('lost');
    if(fault==='mismatch')return reply({content:{path,sha}});
    return reply({content:{path:fault==='wrong-receipt'?'other.json':path,sha:await blobSha(bytes.encode(encode(saved)))}});
  }
  let offset=0,scheduledProof;
  const clock=()=>Date.now()+offset;
  const {recovery:fixtureToken,...credentials}=tokens;
  async function file(grant,data){
    ok(grant===grants.recovery,'grant mismatch');
    const response=await transport('https://api.github.com/repos/Seven-Angels-Massage/sam-apex-recovery/contents/ordinary-apex-state.json'+(data?'':'?ref=main'),
      {method:data?'PUT':'GET',redirect:'manual',headers:{Authorization:'Bearer '+fixtureToken},
       body:data?JSON.stringify({...data,branch:'main'}):undefined});
    ok(response.status===200,'file unavailable');
    return response.json();
  }
  const options={admission,credentials,grants,transport,clock,recoveryService:{read:file,replace:file},
    evidence:async input=>{
      if(scheduledProof&&input.kind==='routine'&&state().last?.kind==='ordinary-normal'){
        await recordObservation(storage,input,scheduledProof,clock);
        scheduledProof=null;
      }
      return localEvidence(storage,input,clock());
    }};
  if(wake){
    options.wakeKey=v.wakeKey;
    options.delivery={chat:'https://chat.googleapis.com/v1/spaces/test/messages?key=mock&token=mock',
      heartbeat:'https://sm.hetrixtools.net/hb/?s=mock'};
  }
  if(protectedRole){
    const {fixtureProviders}=await import('./managed_store_fixture.mjs');
    options.credentials={issues:tokens.issues};
    options.providerEnv=await fixtureProviders(storage,protectedRole,tokens,grants,clock,transport,fault,full?file:null);
    options.transport=(url,opt)=>{
      ok(url.startsWith('https://api.github.com/repos/Seven-Angels-Massage/sevenangelsmassage/issues/')&&opt.method==='GET'||
        wake&&[options.delivery.chat,options.delivery.heartbeat].includes(url),'broker transport must be issue-only');
      return transport(url,opt);
    };
    options.recoveryService=full?options.providerEnv.APEX_RECOVERY_SERVICE:{read:()=>{throw Error('unexpected recovery read');},
      replace:()=>{throw Error('unexpected recovery write');}};
  }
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
    if(r.mode==='START'&&r.issue!=='32'){
      const k='native-eligibility-v1:'+r.issue;
      const proof={epoch:r.epoch,generation:1,control,source:await digest(rows),initial:await digest(sets),
        desired:v.desired[r.issue],at:Date.now()};
      kv.put(k,{...proof,at:proof.at-31000});
      const count=sends;
      ok(!(await request(r)).accepted&&sends===count,'stale managed evidence');
      await recordObservation(storage,{kind:'switch',issue:r.issue,mode:r.mode,
        epoch:r.epoch,control,before:rows,initial:sets},async(input,cp,reserve)=>{
          const desired=v.desired[r.issue];
          if(r.issue==='25'){
            for(let i=0;i<6;i++)reserve(1);
            for(const ip of Object.values(desired).flat())reserve(4);
          }
          const verified=Object.fromEntries(Object.values(desired).flat().map(ip=>[ip,
            {issue:r.issue,dns:true,https:true,redirect:true,quarantined:false}]));
          return {sourceReady:true,publicationVerified:true,desired,verified};
        });
    }
    const x=structuredClone(r);
    if(r.issue==='32'&&r.mode==='STOP')x.plan.journal.detail.batch.deletes.reverse();
    if(fault==='missing-file'||fault==='wrong-path'){
      ok(!(await request(x)).accepted&&!sends,'unverified inventory allowed dispatch');return;
    }
    if(fault==='tamper'){
      x.plan.journal.targets.desec.A.records=x.plan.journal.targets.desec.A.records.filter(ip=>ip!=='1.1.1.1');
      x.plan.targets.desec=await digest(x.plan.journal.targets.desec);
      ok(!(await request(x)).accepted&&!sends,'forged target');return;
    }
    if(wake&&r.kind==='switch'){
      let msg=v.wakes[receipts.length];
      const env={APEX_ACTIONS_WAKE_KEY:v.wakeKey,APEX_PRIVATE_BROKER:{getByName:()=>broker}};
      const dispatch=async sig=>wakeGateway(new Request('https://fixture.invalid'+wakePath,
        {method:'POST',body:msg.raw,headers:{'content-type':'application/json','content-length':String(msg.raw.length),
        'x-sam-signature':sig}}),env);
      ok((await dispatch('0'.repeat(64))).status===403,'wrong signature');
      const policy=kv.get('native-actions-policy-v1'),prior=sends;
      kv.put('native-actions-policy-v1',{...policy,revision:'2'.repeat(40)});
      ok((await dispatch(msg.signature)).status===403&&sends===prior,'unapproved revision');
      if(r.mode==='START'){
        kv.put('native-actions-policy-v1',{...policy,allowStart:false});
        ok((await dispatch(msg.signature)).status===403&&sends===prior,'paused START');
      }
      kv.put('native-actions-policy-v1',policy);
      if(resume&&!interrupted){
        ok((await dispatch(msg.signature)).status===403&&interrupted,'pre-completion hold');
        const count=sends;
        broker=await nativeBroker(storage,options);
        ok((await dispatch(msg.signature)).status===403,'lost wake replay');
        msg=v.resume;
        const reply=await dispatch(msg.signature);
        ok(reply.status===200&&sends===count&&state().active===null,'completion without duplicate sends');
        receipts.push({body:await reply.text(),signature:reply.headers.get('x-sam-signature')});
        return;
      }
      const response=await dispatch(msg.signature);
      ok(response.status===200,'wake '+r.issue+' '+r.mode);
      receipts.push({body:await response.text(),signature:response.headers.get('x-sam-signature')});
      ok((await dispatch(msg.signature)).status===403,'wake replay');
      ok(same(state().last.plan.targets,r.plan.targets),'independent Python agreement');
      return;
    }
    const res=await request(x);
    ok(res.accepted,'reserve '+r.issue+' '+r.mode);
    const args={epoch:res.result.epoch,source:r.plan.source};
    const step=async stage=>{
      const cmd={op:'dispatch',...args,stage};
      const status=(await request(cmd)).result?.status;
      if(protectedRole&&['rpc-drop','proof-mismatch'].includes(fault)){
        const count=sends;
        const stageCount=calls.filter(x=>x===stage).length;
        ok(count>0&&status==='held','response loss was not held');
        broker=await nativeBroker(storage,options);
        ok(state().active.stages[stage]===(fault==='rpc-drop'?'verified':'in-flight'),'proof disposition '+stage);
        ok(!(await request(cmd)).accepted&&calls.filter(x=>x===stage).length===stageCount,'duplicate send on restart');
        if(fault==='proof-mismatch')trip=true;
        return;
      }
      if(protectedRole&&fault&&!wake&&(stage==='desec'||fault!=='throttle')){
        const expected=['lost','throttle','mismatch','wrong-receipt'].includes(fault)?1:0;
        broker=await nativeBroker(storage,options);
        ok(status==='held'&&!(await request(cmd)).accepted&&sends===expected,'protected replay '+fault+' '+status+' '+sends);
        if(fault==='throttle')ok(kv.get('native-desec-hold-v1').until>clock(),'missing throttle hold');
        trip=true;return;
      }
      if(fault&&!wake&&!protectedRole){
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
    }else if(r.kind==='switch'&&!fault){
      await Promise.all([step('cloudflare'),step('desec')]);
    }else{await step('cloudflare');if(trip)return;await step('desec');if(trip)return;}
    ok((await request({op:'complete',...args})).accepted,'complete');
    ok(state().active===null&&sets.A.records.includes('1.1.1.1'),'unrelated record');
  };
  ok(!(await request({op:'status'},actor==='actions'?'northflank':'actions')).accepted,'standby');
  if(fault&&!wake&&fault!=='rpc-drop'){await run(v.requests[0]);return {fault,sends};}
  for(const r of v.requests){
    await run(r);
    if(full&&r.issue==='32'){
      for(const [ip,row] of Object.entries(initial.before)){
        if(v.state.ordinaryCheckpoint.records.includes(ip))continue;
        ok(same(row,rows[ip])&&sets[row[1].type].records.includes(ip),'managed address changed');
      }
      ok(same(saved,r.plan.journal.targets.recovery),'snapshot mismatch');
    }
    if(protectedRole&&!full){
      for(const ip of v.state.ordinaryCheckpoint.records){
        ok(same(initial.before[ip],rows[ip]),'ordinary record or ID changed');
        ok(sets[rows[ip][1].type].records.includes(ip),'ordinary mirror removed');
      }
    }
    if(protectedRole)broker=await nativeBroker(storage,options);
  }
  ok(same(view(rows),view(initial.before))&&same(sets,initial.initial)&&same(saved,v.recovery),'restoration');
  if(protectedRole&&!full){
    ok(calls.length===8&&[0,2,4,6].every(i=>
      same(calls.slice(i,i+2).sort(),['cloudflare','desec'])),'one provider pair per managed switch');
    return {role:protectedRole,actor,sends,restored:true};
  }
  ok(calls.length===14,'provider count');
  if(wake&&v.schedules){
    const scheduled=[];
    const policy=kv.get('native-actions-policy-v1');
    const ip='84.17.46.52',row={...rows['84.17.46.51'][1],content:ip};
    for(const msg of v.schedules){
      const {kind}=JSON.parse(msg.raw);
      const input={kind:'routine',scope:kind,epoch:state().epoch,control,before:rows,initial:sets};
      const next=kv.get('routine-checkpoint-v1');
      const bunny=kind==='bunny';
      offset=scheduled.length*60000;
      const edit=scheduled.length===1;
      if(bunny){
        next.payload.bunny.published[ip]={failures:0,incident:false};
        if(afterSchedules)next.payload.bunny.reported_publication.A.push(ip);
      }
      const routine={add:bunny?[row]:[],retire:[],mirror:bunny?[ip]:[],
        checkpoint:{generation:next.generation,payload:next.payload}};
      const observe=async(ctx,cp,reserve)=>{
        reserve(1);
        return {sourceReady:true,publicationVerified:true,routine,
          verified:{[ip]:{issue:'25',dns:true,https:true,redirect:true,quarantined:false}}};
      };
      const dispatch=()=>broker.actionsWake(msg.raw,msg.signature);
      kv.put('native-actions-policy-v1',policy);
      ok(!await dispatch(),'disabled schedule');
      kv.put('native-actions-policy-v1',{...policy,allowRoutine:true,allowBunny:true});
      if(bunny){
        let rejected=false;
        try{await recordObservation(storage,input,async(...args)=>({...await observe(...args),verified:{}}));}
        catch{rejected=true;}
        ok(rejected,'unverified address');

      }
      await recordObservation(storage,input,observe,clock);
      if(edit){
        // Model an external DNS edit after Bunny settled. The scheduler
        // must mirror it without sending another Cloudflare batch.
        rows['8.8.8.8']=structuredClone(v.normal.plan.journal.before['8.8.8.8']);
        scheduledProof=observe;
      }
      const priorCalls=dsCalls;
      const reply=await dispatch();
      ok(bunny||edit?dsCalls>priorCalls:dsCalls===priorCalls,'only confirmed changes open deSEC');
      ok(reply&&!(await dispatch()),'scheduled receipt and replay '+kind);
      scheduled.push(reply);
      ok(sets.A.records.includes(ip)&&sends===(bunny?16:18),'managed change once');
      if(!bunny){
        ok(sets.A.records.includes('8.8.8.8')&&saved.records.some(r=>r.content==='8.8.8.8'),'ordinary mirrored');
        ok(same(calls.slice(-2).sort(),['desec','recovery']),'ordinary fan-out only');
      }
      ok(pulses===scheduled.length-1&&chats===(bunny?0:1),'scoped reporting');
    }
    if(afterSchedules)await afterSchedules({control,saved,payload:kv.get('routine-checkpoint-v1').payload,
      cloudflare:Object.values(rows).map(([id,r])=>({...r,id})),
      desec:Object.entries(sets).filter(([,rr])=>rr).map(([type,rr])=>({domain,type,subname:'',...rr}))},clock());
    return {receipts,scheduled};
  }
  if(wake)return {receipts};
  const result={actor,switches:6,sends,reads,restored:true};
  rows=v.normal.plan.journal.before;
  await run(v.normal);
  ok(sends===16&&sets.A.records.includes('8.8.8.8'),'ordinary sync');
  if(full){
    const targets=v.normal.plan.journal.targets;
    ok(same(calls.slice(-2).sort(),['desec','recovery'])&&same(saved,targets.recovery),'ordinary-only sends');
    for(const type of ['A','AAAA']){
      ok(same(sets[type].records,targets.desec[type].records)&&
        !same(sets[type].records,initial.initial[type].records),'dual-stack convergence');
    }
    ok(same(state().ordinaryCheckpoint,v.normal.plan.ordinaryCheckpoint),'ordinary checkpoint');
  }
  return {...result,ordinarySync:true};
}
