// Temporary shadow-only remote fixture. No production provider bindings or fetch.
// Exact same transition/claim/receipt logic as broker_sqlite_fixture.mjs.
import {initialState,transition} from './state.mjs';
import {verify,applyVerified} from './writer_admission.mjs';
import {writerAllowed,claimDispatch,finishDispatch} from './broker_dispatch.mjs';
import {verifyHandoff,applyHandoff,snapshot,sha256} from './operator_handoff.mjs';
import {initializeReports,enqueueReport,operateReport,enqueueRoutine,readRoutine} from './report_store.mjs';
import {operateNotification,recordCompletion} from './notification_store.mjs';
import {routineOperation,routineIntent,completeRoutine,bunnyStartAdmitted} from './routine_store.mjs';
const keys=['APEX_ADMISSION_ACTIONS_KEY','APEX_ADMISSION_NORTHFLANK_KEY','APEX_OPERATOR_APPROVAL_PUBLIC_KEY','APEX_OPERATOR_VERIFIER_PUBLIC_KEY','SHADOW_BROKER_KEY'];
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const exact=(x,k)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===k.length&&k.every(v=>Object.hasOwn(x,v));
const denied={accepted:false};
const enc=new TextEncoder();
const unhex=s=>Uint8Array.from(s.match(/../g),x=>parseInt(x,16));
const rc2Cases=new Set(['service-rc2-actions','service-rc2-northflank']);
const serviceCases=new Set([...rc2Cases,'service-actions','service-wakes','service','service-switches','service-routine','service-normal','service-manual','service-webhook']);
const cases=['switches','normal','competition','drift','crash-claim','crash-send','handoff','verified-handoff','ambiguous','superseded',...serviceCases];
const validEnv=(env,now)=>keys.every(k=>hex(env[k]))&&new Set(keys.map(k=>env[k])).size===keys.length&&
 /^[0-9a-f]{32}$/.test(env.SHADOW_RUN??'')&&/^\d{13}$/.test(env.SHADOW_EXPIRES??'')&&now<Number(env.SHADOW_EXPIRES);
const fresh=(req,env,now)=>validEnv(env,now)&&req.stamp>=now-30000&&req.stamp<=now+5000;
export async function authenticate(envelope,env,now=Date.now()){
  try{
    if(!validEnv(env,now)||!exact(envelope,['body','signature'])||typeof envelope.body!=='string'||
      enc.encode(envelope.body).byteLength>256*1024||!hex(envelope.signature))return null;
    const key=await crypto.subtle.importKey('raw',unhex(env.SHADOW_BROKER_KEY),{name:'HMAC',hash:'SHA-256'},false,['verify']);
    if(!await crypto.subtle.verify('HMAC',key,unhex(envelope.signature),enc.encode('sam-private-broker-network-v1\n'+envelope.body)))return null;
    const req=JSON.parse(envelope.body);
    if(!exact(req,['stamp','nonce','run','case','op','data'])||!Number.isSafeInteger(req.stamp)||!fresh(req,env,now)||
      req.run!==env.SHADOW_RUN||!cases.includes(req.case)||!/^[0-9a-f]{32}$/.test(req.nonce)||typeof req.op!=='string')return null;
    return req;
  }catch{return null;}
}
const blank=()=>({state:initialState(),nonces:{lastNow:0,entries:[]},handoff:{lastNow:0,entries:[],handoff:null},privateNonces:{lastNow:0,entries:[]},initialized:false,calls:0});
const success=(row,result=null)=>({accepted:true,state:row.state,result});
// The temporary network fixture keeps its original lifetime cap. Only the
// offline resident entrypoint can opt into a rolling, bounded nonce window;
// this is not a request field or environment setting and the Worker never
// imports/invokes this alternate entrypoint.
export async function invoke(storage,env,envelope,instance,abort,clock=Date.now){
  return invokeInternal(storage,env,envelope,instance,abort,clock,false);
}
export async function invokeResident(storage,env,envelope,clock){
  return invokeInternal(storage,env,envelope,'offline-resident',()=>{},clock,true);
}
async function invokeInternal(storage,env,envelope,instance,abort,clock,resident){
  const req=await authenticate(envelope,env,clock());
  if(!req)return denied;
  const get=()=>storage.kv.get('broker-network-v1')??blank();
  const save=row=>storage.kv.put('broker-network-v1',row);
  let a=null,before=null;
  if(req.op==='writer'&&exact(req.data,['envelope','before','verified']))a=await verify(req.data.envelope,env,clock(),true);
  // Only the authenticated private shadow broker supplies the result of
  // independent reconstruction. The signed writer command cannot opt in.
  const rc2=rc2Cases.has(req.case), c=a?.command, proof=req.data?.verified;
  const requiresProof=rc2&&c?.op==='reserve'&&(c.kind==='routine'||
    (c.kind==='switch'&&c.mode==='START'&&['4','25'].includes(c.issue)));
  if(requiresProof&&(!exact(proof,['actor','epoch','nonce','digest'])||
     proof.actor!==a.actor||proof.epoch!==c.epoch||proof.nonce!==a.nonce||
     proof.digest!==await sha256(req.data.envelope.body)))return denied;
  if(req.op==='handoff'){
    before=get();
    if(before.initialized)a=await verifyHandoff(req.data,env,before.state,clock());
  }
  let restart=false;
  let result;
  try{
    result=storage.transactionSync(()=>{
      const row=get(),now=clock();
      if(row.initialized&&Boolean(row.rc2)!==rc2)return denied;
      if(!fresh(req,env,now)||now<row.privateNonces.lastNow||!Number.isSafeInteger(row.calls)||
         row.calls>=(resident?Number.MAX_SAFE_INTEGER:400))return denied;
      const live=row.privateNonces.entries.filter(e=>e.until>=now);
      if(live.some(e=>e.nonce===req.nonce)||live.length>=(resident?2048:512))return denied;
      row.privateNonces={lastNow:now,entries:[...live,{nonce:req.nonce,until:req.stamp+30000}]};
      row.calls++;
      let out=denied;
      if(req.op==='inspect'&&req.data===null)out=success(row);
      else if(req.op==='instance'&&req.data===null)out=success(row,{instance,calls:row.calls});
      else if(req.op==='restart'&&req.data===null&&row.initialized){restart=true;out=success(row);}
      else if(req.op==='bootstrap'&&!row.initialized&&exact(req.data,['control','ordinaryCheckpoint'])){
        row.state=transition(row.state,'operator',{op:'activate',owner:!['service-actions','service-wakes','service-rc2-actions'].includes(req.case)&&serviceCases.has(req.case)?'northflank':'actions',epoch:0,evidence:'a'.repeat(64),...req.data}).state;
        if(rc2)row.rc2=true;
        row.initialized=true;out=success(row);
      }else if(req.op==='fixture-known-zero-spend'&&req.data===null&&row.initialized&&
          req.case!=='service'&&serviceCases.has(req.case)&&!row.fixtureBudgetQualified&&
          ['northflank','actions'].includes(row.state.owner)&&row.state.active===null){
        // Fresh synthetic run: no external probes or actual provider grants exist.
        // First prove conservative seed, then open an independent known-zero fixture
        // ledger once. This branch is never included in the production broker.
        const prior=storage.kv.get('globalping-budget-v1'),cp=storage.kv.get('routine-checkpoint-v1');
        if(cp?.generation===1&&cp.verified===false&&prior&&Object.values(prior.minutes).reduce((a,b)=>a+b,0)===250&&
            prior.authorization==null){
          storage.kv.put('globalping-budget-v1',{lastNow:now,minutes:{}});
          row.fixtureBudgetQualified=true;out=success(row);
        }
      }else if(req.op==='writer'&&a&&row.initialized&&snapshot(row.state)===snapshot(req.data.before)){
        const service=serviceCases.has(req.case);
        if(service)initializeReports(storage.sql);
        const special=service&&(a.command.op.startsWith('notification-')||a.command.op.startsWith('cycle-')||
          a.command.op.startsWith('report-')||a.command.op.startsWith('routine-report-')||
          a.command.op.startsWith('checkpoint-')||a.command.op==='probe-reserve');
        const next=applyVerified(row.state,row.nonces,a,now,service&&req.data.verified===null?
          (c,actor,id,t)=>c.op.startsWith('notification-')||c.op.startsWith('cycle-')?
            operateNotification(storage,row.state,c,actor,id,t):c.op.startsWith('report-')?
            operateReport(storage.sql,row.state,c,actor,id,t):c.op.startsWith('routine-report-')?
            readRoutine(storage.sql,c):routineOperation(storage.kv,row.state,c,actor,t):null);
        if(next.nonces!==row.nonces){
          row.nonces=next.nonces;
          if(a.command.op==='dispatch'){
            const c=claimDispatch(row.state,a.actor,a.command,req.data.verified);
            if(c.accepted){row.state=c.state;out=success(row,c.dispatch);}
          }else if((writerAllowed(a.command)||special)&&next.accepted&&(req.data.verified===null||requiresProof)){
            const active=next.state.active,last=next.state.last;
            const invalid=service&&a.command.op==='reserve'&&(
              (active?.kind==='routine'&&!routineIntent(storage.kv,row.state,active))||
              (requiresProof&&(!storage.kv.get('routine-checkpoint-v1')||now-req.stamp>=10000))||
              (!rc2&&active?.kind==='switch'&&active.issue==='25'&&active.mode==='START'&&!bunnyStartAdmitted(storage.kv,row.state,active,now)));
            if(!invalid){
              if(service&&a.command.op==='complete'){
                if(last?.kind==='routine'){
                  completeRoutine(storage.kv,next.state,last,now);
                  enqueueRoutine(storage.sql,last,now);
                }
                if(last?.kind==='switch')enqueueReport(storage.sql,last,now);
                recordCompletion(storage.sql,last,now);
              }
              row.state=next.state;out=success(row,next.result);
            }
          }
        }
      }else if(['service-actions','service-wakes'].includes(req.case)&&row.state.owner==='actions'&&row.initialized){
        const d=req.data;
        if(req.op==='consume'&&exact(d,['run','nonce','stamp'])&&typeof d.run==='string'&&/^[1-9][0-9]{0,19}$/.test(d.run)&&
           typeof d.nonce==='string'&&/^[a-f0-9]{32}$/.test(d.nonce)&&Number.isSafeInteger(d.stamp)&&
           now-d.stamp*1000<31000&&d.stamp*1000-now<=5000&&!storage.kv.get('run-'+d.run)&&!storage.kv.get('wake-'+d.nonce)){
          storage.kv.put('run-'+d.run,d.nonce);storage.kv.put('wake-'+d.nonce,d.run);out=success(row);
        }else if(req.op==='ack'&&exact(d,['claim','grant'])&&hex(d.grant)&&
            finishDispatch(row.state,d.claim,{terminal:true,disposition:'committed',readback:d.claim.target}).status==='verified'){
          const k='ack-'+d.claim.epoch+'-'+d.claim.stage;
          if(!storage.kv.get(k)){storage.kv.put(k,d);out=success(row);}
        }else if(req.op==='read-ack'&&exact(d,['epoch','stage'])){
          out=success(row,storage.kv.get('ack-'+d.epoch+'-'+d.stage)??null);
        }else if(req.op==='finish'&&exact(d,['claim','evidence'])){
          const {claim,evidence}=d,ack=storage.kv.get('ack-'+claim.epoch+'-'+claim.stage);
          if(evidence.disposition!=='committed'||(ack&&snapshot(ack.claim)===snapshot(claim))){
            const f=finishDispatch(row.state,claim,evidence);
            if(f.accepted){row.state=f.state;out=success(row,{status:f.status});}
          }
        }
      }else if(req.op==='finish'&&row.initialized&&exact(req.data,['claim','evidence'])){
        const f=finishDispatch(row.state,req.data.claim,req.data.evidence);
        if(f.accepted){row.state=f.state;out=success(row,{status:f.status});}
      }else if(req.op==='handoff'&&a&&row.initialized&&snapshot(row.state)===snapshot(before.state)&&snapshot(row.handoff)===snapshot(before.handoff)){
        const f=applyHandoff(row.state,row.handoff,a,now);
        row.handoff=f.ledger;if(f.accepted){row.state=f.state;out=success(row);}
      }
      save(row);return out;
    });
  }catch{return denied;}
  if(restart)abort();
  return result;
}

const reply=(status,body)=>Response.json(body,{status,headers:{'Cache-Control':'no-store'}});
export async function gateway(request,env){
  const url=new URL(request.url);
  if(url.pathname!=='/v1/private-broker-network-shadow'||url.search||request.method!=='POST')return reply(404,denied);
  if(!validEnv(env,Date.now())||request.headers.get('Content-Type')!=='application/json')return reply(403,denied);
  try{
    // Reject oversized input before parsing; no public provider mutation endpoint.
    const reader=request.body.getReader(),chunks=[];let size=0;
    while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>300*1024){await reader.cancel();return reply(413,denied);}chunks.push(value);}
    const bytes=new Uint8Array(size);let off=0;for(const chunk of chunks){bytes.set(chunk,off);off+=chunk.length;}
    const envelope=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
    const req=await authenticate(envelope,env);
    if(!req)return reply(403,denied);
    const stub=env.SHADOW_LOCK.getByName('broker-network-shadow-v1-'+env.SHADOW_RUN+'-'+req.case);
    const result=await stub.brokerNetwork(envelope);
    return reply(200,result);
  }catch{return reply(503,denied);}
}
