// Internet-facing qualification only. No service bindings, storage, fetches,
// write admission, positive receipts or production keys. Signed duplicates
// can only receive the same hold. Real replay enforcement belongs downstream.
// Build separately from native_worker.mjs. Never expose that worker.
import {wakePath,authenticated} from './native_actions.mjs';

const headers={'cache-control':'no-store, no-transform','x-content-type-options':'nosniff',
  'x-robots-tag':'noindex, nofollow'};
const deny=()=>new Response(null,{status:404,headers});
const text=new TextEncoder();
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
export async function bounded(request,n){
  const rd=request.body.getReader(),buf=new Uint8Array(n);
  let i=0;
  try{
    while(true){
      const {value,done}=await rd.read();
      if(done)break;
      if(value.length>n-i)throw Error('length');
      buf.set(value,i);i+=value.length;
    }
    if(i!==n)throw Error('length');
    return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(buf);
  }finally{rd.releaseLock();}
}
export default {async fetch(request,env){
  try{
    const h=request.headers,n=h.get('content-length'),sig=h.get('x-sam-signature');
    if(env.MODE!=='hold-only'||!/^https:\/\/[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev$/.test(env.ORIGIN)||
       request.url!==env.ORIGIN+wakePath||request.method!=='POST'||!request.body||
       h.get('content-type')!=='application/json'||h.has('content-encoding')||
       !/^[1-9][0-9]{0,3}$/.test(n)||Number(n)>2048||!/^[0-9a-f]{64}$/.test(sig)||
       !/^[0-9a-f]{64}$/.test(env.STAGE_KEY)||!/^\d{13}$/.test(env.STAGE_END)||
       Date.now()>=Number(env.STAGE_END))return deny();
    const body=await bounded(request,Number(n));
    const r=await authenticated(body,sig,env.STAGE_KEY);
    const now=Date.now(),age=Math.floor(now/1000)-r.stamp;
    if(now>=Number(env.STAGE_END)||age< -5||age>30||r.revision!==env.STAGE_REVISION||
       typeof r.kind!=='string'||(r.event&&typeof r.event[2]!=='string'))return deny();
    // Separate domain from a production receipt. The draft sender rejects 423.
    const key=await crypto.subtle.importKey('raw',Uint8Array.from(env.STAGE_KEY.match(/../g),
      v=>parseInt(v,16)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const proof=hex(await crypto.subtle.sign('HMAC',key,text.encode('sam-apex-stage-v1\nhold\n'+body)));
    return new Response(null,{status:423,headers:{...headers,'x-sam-stage-hold':proof}});
  }catch{return deny();}
}};
