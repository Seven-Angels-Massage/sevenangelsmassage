// Private qualification of the real Python wake format. No grant, dispatch,
// provider, Vault or success receipt is reachable through this entry point.
import {authenticated,wakePath} from './native_actions.mjs';
import {check,exact} from './native_inventory.mjs';
import {bounded} from './actions_gateway_stage.mjs';

const origin='https://sam-apex-actions-gateway.sevenangelsmassage.workers.dev';
const common=['APEX_PRIVATE_ADMISSION','APEX_REVIEWED_REVISION','APEX_ACTIONS_WAKE_KEY','CHECK_END'];
const headers={'cache-control':'no-store, no-transform','x-robots-tag':'noindex'};
const denied=()=>new Response(null,{status:404,headers});
function guard(e,at,stamp){
  check(e.APEX_PRIVATE_ADMISSION==='disabled'&&/^\d{13}$/.test(e.CHECK_END)&&
    at<Number(e.CHECK_END)&&Number(e.CHECK_END)-at<=900000&&
    Math.floor(at/1000)-stamp>=-5&&Math.floor(at/1000)-stamp<=30);
}
async function inspect(e,body,sig){
  const r=await authenticated(body,sig,e.APEX_ACTIONS_WAKE_KEY);
  check(r.revision===e.APEX_REVIEWED_REVISION&& !/^0+$/.test(r.revision)&& !/^0+$/.test(e.APEX_ACTIONS_WAKE_KEY));
  guard(e,Date.now(),r.stamp);
  return r;
}
async function proof(e,status,body){
  check(status===423||status===409);
  const key=await crypto.subtle.importKey('raw',Uint8Array.from(e.APEX_ACTIONS_WAKE_KEY.match(/../g),
    x=>parseInt(x,16)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const data=new TextEncoder().encode('sam-disabled-wake-v1\n'+status+'\n'+body);
  return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,data)),x=>x.toString(16).padStart(2,'0')).join('');
}
// Isolated replay namespace only. Never call the live coordinator.
export async function holdWake(e,storage,body,sig){
  check(exact(e,[...common,'APEX_PRIVATE_BROKER']));
  const r=await inspect(e,body,sig);
  const status=storage.transactionSync(()=>{
    guard(e,Date.now(),r.stamp);
    const ids=['run:'+r.run,'nonce:'+r.nonce];
    if(ids.some(id=>storage.kv.get(id)!==undefined))return 409;
    for(const id of ids)storage.kv.put(id,true);
    return 423;
  });
  const signature=await proof(e,status,body);
  guard(e,Date.now(),r.stamp);
  return {status,signature};
}
export default {async fetch(req,e){
  try{
    check(exact(e,[...common,'PRIVATE'])&&req.url===origin+wakePath&&req.method==='POST'&&req.body);
    const h=req.headers,n=h.get('content-length'),sig=h.get('x-sam-signature');
    check(h.get('content-type')==='application/json'&&!h.has('content-encoding')&&
      /^[1-9][0-9]{0,3}$/.test(n)&&Number(n)<=2048);
    const body=await bounded(req,Number(n));
    const r=await inspect(e,body,sig);
    const result=await e.PRIVATE.holdWake(body,sig);
    check(exact(result,['status','signature'])&&result.signature===await proof(e,result.status,body));
    guard(e,Date.now(),r.stamp);
    return new Response(null,{status:result.status,headers:{...headers,'x-sam-hold':result.signature}});
  }catch{return denied();}
}};
