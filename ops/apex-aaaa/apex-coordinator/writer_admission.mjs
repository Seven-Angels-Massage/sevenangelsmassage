// Candidate writer-only admission. Never an operator enrollment or provider fence.
// No endpoint is enabled by this module. The DO independently verifies raw body
// signatures, then consumes a nonce in the SAME transaction as the transition.
import { initialState, transition } from './state.mjs';

export const PATH = '/v1/apex-writer';
export const PRIVATE_PATH = '/v1/apex-private-broker';
export const BROKER_PATH = '/v1/apex-broker-shadow';
export const MAX_BODY = 64 * 1024;
const MAX_AGE = 30000, FUTURE = 5000, MAX_NONCES = 512;
const HEX = /^[a-f0-9]{64}$/;
const NONCE = /^[a-f0-9]{32}$/;
const ROLES = Object.freeze({actions:'APEX_ADMISSION_ACTIONS_KEY',northflank:'APEX_ADMISSION_NORTHFLANK_KEY'});
const FIELDS = Object.freeze({
  status:['op'], observe:['op','control'],
  reserve:['op','epoch','kind','issue','mode','control','previousOrdinaryCheckpoint','plan'],
  'begin-stage':['op','epoch','stage','source'], guard:['op','epoch','stage','source'],
  receipt:['op','epoch','stage','readback'], complete:['op','epoch','source'],
  'cancel-unstarted':['op','epoch'],
  'checkpoint-get':['op'],
  'checkpoint-seed':['op','epoch','control','source','payload'],
  'checkpoint-save':['op','epoch','control','generation','source','payload'],
  'probe-reserve':['op','epoch','control','scope','count'],
  'routine-report-list':['op','after'], 'routine-report-get':['op','epoch'],
  'notification-import':['op','epoch','control','event_id','observed_at','message'],
  'notification-collect':['op','epoch','control','generation'],
  'notification-list':['op','after'], 'notification-get':['op','seq'],
  'notification-begin':['op','seq'], 'notification-ack':['op','seq','claim'],
  'notification-month':['op','month'], 'notification-monthly':['op','month','message'],
  'cycle-record':['op','status','duration_ms','epoch','control','generation','saved_at'],
  'cycle-ack':['op','minute','claim'],
  'report-list':['op','after'], 'report-get':['op','epoch'],
  'report-observe':['op','epoch','stage','seconds','operational'],
  'report-begin':['op','epoch','stage','seconds','operational'], 'report-ack':['op','epoch','stage','claim'],
});
const encoder = new TextEncoder();
const validTime = (stamp,now) => Number.isSafeInteger(stamp) && Number.isSafeInteger(now) && stamp <= now+FUTURE && stamp >= now-MAX_AGE;
const hex = bytes => Array.from(new Uint8Array(bytes), n=>n.toString(16).padStart(2,'0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g),x=>parseInt(x,16));
export const canonical = (actor,stamp,nonce,bodyHash,path=PATH)=>`sam-apex-writer-v1\nPOST\n${path}\n${actor}\n${stamp}\n${nonce}\n${bodyHash}`;

export async function verify(envelope, env, now=Date.now(), brokerMode=false) {
  if(![false,true,PRIVATE_PATH].includes(brokerMode))return null;
  const path=brokerMode===PRIVATE_PATH?PRIVATE_PATH:brokerMode?BROKER_PATH:PATH;
  // Secret configuration supplies actor identity; neither request body nor an
  // externally provided operator role can select the privileged transition.
  if(!envelope || typeof envelope!=='object')return null;
  const {actor,stamp,nonce,signature,body}=envelope;
  if(!Object.hasOwn(ROLES,actor)||typeof stamp!=='string'||!/^\d{13}$/.test(stamp)||
     !validTime(Number(stamp),now)||typeof nonce!=='string'||!NONCE.test(nonce)||
     typeof signature!=='string'||!HEX.test(signature)||typeof body!=='string')return null;
  const keys=Object.values(ROLES).map(name=>env[name]);
  if(keys.some(key=>typeof key!=='string'||!HEX.test(key))||keys[0]===keys[1])return null;
  const bytes=encoder.encode(body);
  if(bytes.byteLength>MAX_BODY)return null;
  const key=await crypto.subtle.importKey('raw',unhex(env[ROLES[actor]]),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  const digest=hex(await crypto.subtle.digest('SHA-256',bytes));
  if(!await crypto.subtle.verify('HMAC',key,unhex(signature),encoder.encode(canonical(actor,stamp,nonce,digest,path))))return null;
  let command;
  try{command=JSON.parse(body);}catch{return null;}
  if(!command||typeof command!=='object'||Array.isArray(command)||typeof command.op!=='string')return null;
  const fields=brokerMode&&command.op==='dispatch'?['op','epoch','stage','source']:
    Object.hasOwn(FIELDS,command.op)?FIELDS[command.op]:null;
  if(!fields||Object.keys(command).length!==fields.length||!fields.every(k=>Object.hasOwn(command,k)))return null;
  // Real plans must carry the exact bounded recovery journal; isolated
  // hash-only fixture commands cannot be submitted to this candidate route.
  if(command.op==='reserve' && !Object.hasOwn(command.plan??{},'journal'))return null;
  return {actor,stamp:Number(stamp),nonce,command};
}

// Only call inside a trusted durable transaction after verify(). Invalid
// or replayed requests never enter state.transition; a valid but rejected
// transition still consumes its nonce, including after a restart.
export function applyVerified(current, priorNonces, admitted, now=Date.now(), reports=null) {
  const old=current??initialState();
  const deny={state:old,nonces:priorNonces,accepted:false,result:null};
  // Persist an increasing time floor: pruning expired nonces must never
  // make a request valid again if the runtime wall clock moves backwards.
  if(!priorNonces||!Number.isSafeInteger(priorNonces.lastNow)||
     !Array.isArray(priorNonces.entries)||priorNonces.entries.length>MAX_NONCES||
     now<priorNonces.lastNow)return deny;
  if(!admitted||!validTime(admitted.stamp,now)||!Object.hasOwn(ROLES,admitted.actor)||
     !NONCE.test(admitted.nonce))return deny;
  const id=admitted.actor+':'+admitted.nonce;
  const live=priorNonces.entries.filter(n=>n.until>=now);
  if(live.some(n=>n.id===id)||live.length>=MAX_NONCES)return deny;
  const nonces={lastNow:now,entries:[...live,{id,until:admitted.stamp+MAX_AGE}]};
  // Reporting is separately admitted; no DNS state transition, and only
  // the enrolled owner may operate the outbox. Storage failures must escape
  // this function so the outer transaction rolls back rather than commit.
  if(admitted.command.op.startsWith('notification-')||admitted.command.op.startsWith('cycle-')||admitted.command.op.startsWith('report-')||admitted.command.op.startsWith('routine-report-')||admitted.command.op.startsWith('checkpoint-')||admitted.command.op==='probe-reserve'){
    if(!reports||old.owner!==admitted.actor)return {state:old,nonces,accepted:false,result:null};
    const result=reports(admitted.command,admitted.actor,id,now);
    return {state:old,nonces,accepted:result!==null,result};
  }
  try{
    const {state,result}=transition(old,admitted.actor,admitted.command);
    return {state,nonces,accepted:true,result};
  }catch{return {state:old,nonces,accepted:false,result:null};}
}

const response=(status,body)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
export function writerGateway(request,env){
  return gateway(request,env,PATH,e=>env.APEX_WRITER_LOCK.getByName('sam-apex-exclusive-writer-v1').writerRequest(e));
}

// Only bind on private ingress. No route selection from caller data.
export function privateGateway(request,env){
  return gateway(request,env,PRIVATE_PATH,e=>env.APEX_PRIVATE_BROKER.getByName('sam-apex-private-v1').brokerRequest(e));
}

async function gateway(request,env,path,deliver){
  const url=new URL(request.url);
  if(request.method!=='POST'||url.pathname!==path||url.search)return response(404,{error:'not_found'});
  if(request.headers.get('content-type')!=='application/json'||!request.body)return response(400,{error:'invalid_body'});
  const reader=request.body.getReader();
  const decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
  let count=0,body='';
  try{
    while(true){
      const {done,value}=await reader.read();if(done)break;
      count+=value.byteLength;
      if(count>MAX_BODY){await reader.cancel();return response(413,{error:'too_large'});}
      body+=decoder.decode(value,{stream:true});
    }
    body+=decoder.decode();
  }catch{return response(400,{error:'invalid_body'});}
  finally{reader.releaseLock();}
  const envelope={body,actor:request.headers.get('x-sam-actor'),stamp:request.headers.get('x-sam-stamp'),nonce:request.headers.get('x-sam-nonce'),signature:request.headers.get('x-sam-signature')};
  // Authenticate before touching the object to avoid unauthenticated calls
  // to the namespace. The object independently re-verifies this envelope.
  if(!await verify(envelope,env,Date.now(),path===PRIVATE_PATH?PRIVATE_PATH:false))return response(401,{error:'unauthorized'});
  try{
    const result=await deliver(envelope);
    return result?.accepted===true ? response(200,{accepted:true,result:result.result}):response(409,{error:'rejected'});
  }catch{return response(503,{error:'unconfirmed'});}
}
