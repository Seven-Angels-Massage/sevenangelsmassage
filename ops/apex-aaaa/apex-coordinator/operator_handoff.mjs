// Offline candidate for the *private* operator boundary. No public route,
// no provider API, no credentials and no self-attestation by writers.
// Two independent trust roles must sign the exact evidence. The verifier
// must obtain positive real evidence; this module cannot establish truth
// of attestations or settle provider operations by itself.
import {transition,providerStagesClear} from './state.mjs';
const HEX=/^[a-f0-9]{64}$/, NONCE=/^[a-f0-9]{32}$/;
const WRITERS=['actions','northflank'], SINKS=['cloudflare','desec','recovery'];
const MAX_AGE=30000, FUTURE=5000, LIMIT=128, MAX_BODY=96*1024;
const enc=new TextEncoder();
const exact=(x,keys)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const hash=x=>typeof x==='string'&&HEX.test(x);
const stamp=(x,now)=>Number.isSafeInteger(x)&&x>=now-MAX_AGE&&x<=now+FUTURE;
const hex=a=>Array.from(new Uint8Array(a),x=>x.toString(16).padStart(2,'0')).join('');
const unhex=s=>Uint8Array.from(s.match(/../g),x=>parseInt(x,16));
function stable(x) {
  if(Array.isArray(x))return x.map(stable);
  if(x!==null&&typeof x==='object')return Object.fromEntries(Object.keys(x).sort().map(k=>[k,stable(x[k])]));
  return x;
}
export const snapshot=x=>JSON.stringify(stable(x));
export const sha256=async s=>hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
// Native profiles require two isolated service signatures. Offline legacy
// fixtures have a different signing domain and no private admission binding.
export const operatorPolicy='cloudflare-access-evidence-v1';
export function accountContext(env){
  const access=env.APEX_OPERATOR_ACCESS_BINDING,evidence=env.APEX_OPERATOR_EVIDENCE_BINDING;
  const revision=env.APEX_REVIEWED_REVISION,objectId=env.APEX_OPERATOR_OBJECT_ID;
  if(env.APEX_OPERATOR_GITHUB_BINDING!==undefined||env.APEX_OPERATOR_GOOGLE_BINDING!==undefined||
     ![access,evidence,objectId].every(x=>hash(x)&&!/^0+$/.test(x))||access===evidence||
     typeof revision!=='string'||!/^[a-f0-9]{40}$/.test(revision)||/^0+$/.test(revision))
    throw Error('missing account binding');
  return {access,evidence,revision,objectId,policy:operatorPolicy};
}
export const signedBytes=(role,digest,context)=>context?
  ['sam-apex-access-ed25519-v1',role,snapshot(context),digest].join('\n'):'sam-apex-operator-ed25519-v2\n'+role+'\n'+digest;
const signature=s=>typeof s==='string'&&/^[0-9a-f]{128}$/.test(s);
const evidenceKeyNames=['APEX_OPERATOR_APPROVAL_PUBLIC_KEY','APEX_OPERATOR_VERIFIER_PUBLIC_KEY'];
function knownFresh(x,now){return exact(x,['at','receipt'])&&stamp(x.at,now)&&hash(x.receipt);}
function drain(x,from,now) {
  return exact(x,['writer','schedulerDisabled','runningJobs','activeProcesses','clientRequests','evidence'])&&
    x.writer===from&&x.schedulerDisabled===true&&x.runningJobs===0&&x.activeProcesses===0&&x.clientRequests===0&&knownFresh(x.evidence,now);
}
function scope(s){return s==='apex-a-aaaa-only';}
function fence(x,op,now) {
  return exact(x,['scope','oldGrant','oldGrantDenied','newGrant','newGrantScoped','evidence'])&&scope(x.scope)&&
    hash(x.oldGrant)&&x.oldGrantDenied===true&&knownFresh(x.evidence,now)&&
    (op==='activate'?(hash(x.newGrant)&&x.newGrant!==x.oldGrant&&x.newGrantScoped===true):
      x.newGrant===null&&x.newGrantScoped===false);
}
function settled(x,stage,now) {
  return exact(x,['stage','terminal','pending','disposition','baseline','readback','evidence'])&&
    x.stage===stage&&x.terminal===true&&x.pending===0&&hash(x.baseline)&&x.baseline===x.readback&&knownFresh(x.evidence,now)&&
    (stage==='reserved'||stage==='not-in-plan'?['never-submitted','no-op','settled'].includes(x.disposition):
      ['committed','rejected','settled'].includes(x.disposition));
}
// A receipt collected before either barrier cannot establish the final state.
function afterBarriers(body,s){
  return body.settlement[s].evidence.at>=Math.max(body.fences[s].evidence.at,body.drain.evidence.at);
}
// Distinct signed operation for rotating a single incumbent's grants.
// Never infer maintenance from a missing or mismatched successor.
export function actionsMaintenance(body){
  return body?.purpose==='actions-maintenance-v1'&&body.from==='actions'&&body.to==='actions'&&
    ['freeze','activate'].includes(body.op);
}
function valid(body,state,now){
  const maintenance=actionsMaintenance(body);
  const seeded=body&&Object.hasOwn(body,'seedDigest');
  if(seeded&&(body.op!=='activate'||!hash(body.seedDigest)))return false;
  if(!exact(body,['version','scope','op','epoch','stateDigest','from','to','stamp','nonce','drain','fences','settlement','control','ordinaryCheckpoint',...(maintenance?['purpose']:[]),...(seeded?['seedDigest']:[])])||
    body.version!==1||!scope(body.scope)||!['freeze','recover','activate'].includes(body.op)||
    body.epoch!==state.epoch||!hash(body.stateDigest)||!WRITERS.includes(body.from)||!WRITERS.includes(body.to)||
    (body.from===body.to&&!maintenance)||!stamp(body.stamp,now)||typeof body.nonce!=='string'||!NONCE.test(body.nonce)||
    !drain(body.drain,body.from,now)||!exact(body.fences,SINKS)||!exact(body.settlement,SINKS))return false;
  if(body.op==='freeze'&&!(state.owner===body.from&&state.active===null))return false;
  if(body.op==='recover'&&!(state.owner===body.from&&state.active?.actor===body.from&&state.active.epoch===state.epoch&&providerStagesClear(state.active)))return false;
  if(body.op==='activate'&&!(state.owner===null&&state.active===null&&state.handoff?.from===body.from))return false;
  if(body.op!=='activate'&&(body.control!==null||body.ordinaryCheckpoint!==null))return false;
  // Each provider, including GitHub inventory, must attest exact terminal state.
  // No timeout, match-only GET, skipped sink or same old/new grant suffices.
  for(const s of SINKS) {
    const stage=state.active?.stages?.[s]??'not-in-plan';
    if(!fence(body.fences[s],body.op,now)||!settled(body.settlement[s],stage,now)||
       !afterBarriers(body,s))return false;
    if(stage==='verified'&&(body.settlement[s].disposition==='rejected'||
       body.settlement[s].readback!==state.active.plan.targets[s]))return false;
  }
  // Grant identifiers must be scoped separately; no cross-sink recycling.
  const ids=SINKS.flatMap(k=>body.op==='activate'?
    [body.fences[k].oldGrant,body.fences[k].newGrant]:[body.fences[k].oldGrant]);
  if(new Set(ids).size!==ids.length)return false;
  // A distinct independently observed baseline is mandatory for activation.
  // state.transition also validates complete revisions and the checkpoint.
  if(body.op==='activate'&&(!exact(body.control,['4','25','32'])||
    !exact(body.ordinaryCheckpoint,['digest','records'])||!hash(body.ordinaryCheckpoint.digest)||
    !Array.isArray(body.ordinaryCheckpoint.records)))return false;
  return true;
}
async function authenticate(envelope,env,native=false){
  envelope=structuredClone(envelope);
  try{
    if(!exact(envelope,['body','approval','verification'])||typeof envelope.body!=='string'||
       enc.encode(envelope.body).length>MAX_BODY||!signature(envelope.approval)||!signature(envelope.verification))return null;
    const bindings=[...evidenceKeyNames,'APEX_ADMISSION_ACTIONS_KEY','APEX_ADMISSION_NORTHFLANK_KEY'].map(k=>env[k]);
    if(bindings.some(s=>!hash(s))||new Set(bindings).size!==bindings.length)return null;
    const managed=native||env.APEX_PRIVATE_ADMISSION!==undefined||
      env.APEX_OPERATOR_GITHUB_BINDING!==undefined||env.APEX_OPERATOR_GOOGLE_BINDING!==undefined||
      env.APEX_OPERATOR_ACCESS_BINDING!==undefined||env.APEX_OPERATOR_EVIDENCE_BINDING!==undefined;
    const context=managed?accountContext(env):undefined;
    const digest=await sha256(envelope.body);
    for(const [i,role] of ['approval','verification'].entries()){
      const key=await crypto.subtle.importKey('raw',unhex(bindings[i]),'Ed25519',false,['verify']);
      if(!await crypto.subtle.verify('Ed25519',key,unhex(envelope[role]),enc.encode(signedBytes(role,digest,context))))return null;
    }
    return {body:JSON.parse(envelope.body),digest};
  }catch{return null;}
}
export async function verifyHandoff(envelope,env,state,now=Date.now(),native=false){
  try{
    const {body,digest}=await authenticate(envelope,env,native),before=snapshot(state);
    if((actionsMaintenance(body)&&!native)||!valid(body,state,now)||body.stateDigest!==await sha256(before))return null;
    // Returned only to trusted internal caller; never accept admitted objects
    // from an RPC. Recheck snapshot and freshness inside durable transaction.
    return {body,before,digest};
  }catch{return null;}
}
export function applyHandoff(current,ledger,admitted,now=Date.now()){
  const deny={state:current,ledger,accepted:false};
  if(!admitted||!ledger||!Number.isSafeInteger(ledger.lastNow)||now<ledger.lastNow||
     !Array.isArray(ledger.entries)||ledger.entries.length>LIMIT||
     snapshot(current)!==admitted.before||!valid(admitted.body,current,now))return deny;
  if(actionsMaintenance(admitted.body)&&(!ledger.regional||!ledger.nativeBaseline||!hash(ledger.custodyDigest)))return deny;
  const b=admitted.body,live=ledger.entries.filter(x=>x.until>=now);
  // A later grant enrollment must match the exact prior frozen handoff,
  // previous credential identifiers and independent fresh readbacks.
  const prior=ledger.handoff;
  // Only the initial rehearsal can start with an empty operator ledger.
  // Later denial evidence must identify the actual last enrolled grants.
  if(b.op!=='activate'&&(prior||(
    (ledger.lastNow!==0||ledger.entries.length||ledger.enrolled!==undefined)&&
    (ledger.enrolled?.owner!==b.from||
      SINKS.some(s=>ledger.enrolled?.grants?.[s]!==b.fences[s].oldGrant)))))return deny;
  if(b.op==='activate'&&(!prior||prior.from!==b.from||prior.to!==b.to||
     prior.epoch!==current.epoch||current.handoff?.evidence!==prior.digest||
     b.stamp<prior.at||SINKS.some(s=>prior.oldGrants?.[s]!==b.fences[s].oldGrant||
       prior.baselines?.[s]!==b.settlement[s].readback||
       b.fences[s].evidence.at<prior.at||b.settlement[s].evidence.at<prior.at)||
     b.drain.evidence.at<prior.at))return deny;
  if(live.some(x=>x.nonce===b.nonce)||live.length>=LIMIT)return deny;
  const updated={lastNow:now,handoff:prior??null,entries:[...live,{nonce:b.nonce,until:b.stamp+MAX_AGE}]};
  try {
    const cmd=b.op==='activate'?{op:'activate',owner:b.to,epoch:b.epoch,evidence:admitted.digest,control:b.control,ordinaryCheckpoint:b.ordinaryCheckpoint}:
      {op:b.op==='recover'?'recover-to-frozen':'freeze',epoch:b.epoch,evidence:admitted.digest};
    const state=transition(current,'operator',cmd).state;
    updated.enrolled=b.op==='activate'?{owner:b.to,
      grants:Object.fromEntries(SINKS.map(s=>[s,b.fences[s].newGrant]))}:null;
    updated.handoff=b.op==='activate'?null:{from:b.from,to:b.to,epoch:state.epoch,digest:admitted.digest,at:now,
      baselines:Object.fromEntries(SINKS.map(s=>[s,b.settlement[s].readback])),
      oldGrants:Object.fromEntries(SINKS.map(s=>[s,b.fences[s].oldGrant]))};
    return {state,ledger:updated,accepted:true};
  }catch{return {...deny,ledger:updated};}
}

// This distinct operation cannot pass verifyHandoff. The manifest is pinned
// by the private installer independently of the two signatures. No caller
// selects the first controller, the object, grant bundle or readback.
export async function verifyFirstEnrollment(envelope,env,manifest){
  const verified=await authenticate(envelope,env,!!manifest?.custody);
  if(!verified)return null;
  const {body:b,digest}=verified;
  if(!hash(manifest?.seedDigest))return null;
  const budget=Object.hasOwn(manifest,'probeHistory');
  if(!exact(manifest,['objectId','oldGrants','grants','baselines','control','ordinaryCheckpoint','seedDigest',
       ...(budget?['probeHistory']:[]),...(Object.hasOwn(manifest,'custody')?['custody']:[])])||
     !hash(manifest.objectId)||!['oldGrants','grants','baselines'].every(k=>exact(manifest[k],SINKS))||
     !exact(b,['version','scope','op','manifestDigest','from','to','stamp','nonce','drain','fences','settlement'])||
     b.version!==1||b.op!=='enroll-actions'||!scope(b.scope)||b.from!=='actions'||b.to!=='actions'||
     typeof b.nonce!=='string'||!NONCE.test(b.nonce)||!exact(b.fences,SINKS)||!exact(b.settlement,SINKS)||
     b.manifestDigest!==await sha256(snapshot(manifest)))return null;
  const ids=SINKS.flatMap(k=>[manifest.oldGrants[k],manifest.grants[k]]);
  if(new Set(ids).size!==ids.length)return null;
  // Revalidate timestamps at the synchronous storage boundary.
  return now=>{
    if(!Number.isSafeInteger(now)||now<=0||!stamp(b.stamp,now)||!drain(b.drain,'actions',now))return null;
    for(const s of SINKS){
      const f=b.fences[s],v=b.settlement[s];
      if(!fence(f,'activate',now)||f.oldGrant!==manifest.oldGrants[s]||f.newGrant!==manifest.grants[s]||
         !settled(v,'not-in-plan',now)||v.disposition!=='settled'||v.readback!==manifest.baselines[s]||
         !afterBarriers(b,s))return null;
    }
    return {digest,nonce:b.nonce,until:b.stamp+MAX_AGE,drained:b.drain.evidence.at};
  };
}
