// Standalone Netlify implementations of the public website features.
// No scheduled jobs, paid storage, external credential, or CF access required.
const FRESHA_URL="https://www.fresha.com/a/seven-angels-massage-makati-city-valero-street-salcedo-village-barangay-bel-air-ppd0tkwk";
const GATEWAY="https://sam-netlify-gateway.sevenangelsmassage.workers.dev";
const ORIGINS=new Set(["https://www.sevenangelsmassage.com","https://sevenangelsmassage.pages.dev","https://sevenangelsmassage.netlify.app","https://sevenangelsmassage.onrender.com"]);
const DEFAULT_UTMS={utm_source:"website",utm_medium:"chat_deeplink",utm_campaign:"booking_intent",utm_content:"",utm_term:"seven_angels_massage"};
const SNAPSHOT=Object.freeze({"average":4.9,"count":18,"lastUpdated":"2026-12-02T15:41:40.778Z"});
const LIVE_TTL=1800, RETRY_TTL=300, MAX_HTML=8*1024*1024;
let lastGood={...SNAPSHOT}, lastSource="snapshot", nextRefresh=0, pending=null, stale=true;

function env(name){return globalThis.Netlify?.env?.get(name);}
function gatewayToken(){
  // Explicit opt-in only: native standby is the zero-CF-dependency default.
  if(env("SAM_WORKER_GATEWAY_MODE")!=="primary")return null;
  const token=env("SAM_WORKER_GATEWAY_TOKEN");
  return typeof token==="string"&&/^[a-f0-9]{64}$/.test(token)?token:null;
}
async function gateway(request,path,query=""){
  const token=gatewayToken();
  if(!token)return null;
  try{
    const u=new URL(GATEWAY);
    u.pathname=path;
    u.search=query;
    const headers=new Headers({authorization:"Bearer "+token,accept:"application/json"});
    const origin=request.headers.get("origin");
    if(origin&&ORIGINS.has(origin))headers.set("origin",origin);
    const response=await fetch(u,{method:request.method,headers,redirect:"manual",signal:AbortSignal.timeout(2000)});
    if(response.headers.get("x-sam-upstream")!=="worker-gateway"||response.status>=300){
      await response.body?.cancel();return null;
    }
    return response;
  }catch{return null;}
}
function cleanTag(value,fallback){
  // Keep the existing campaign tags, but never store booking text, raw URLs,
  // IPs, UA strings or arbitrary unbounded query data in Netlify logs.
  return typeof value==="string"&&/^[a-zA-Z0-9_ .-]{1,80}$/.test(value)?value:fallback;
}
export async function tracking(request,url){
  const app=url.pathname.replace(/\/+$/,"").split("/").pop().toLowerCase();
  if(["GET","POST"].includes(request.method)){
    const tags={};
    for(const [k,v] of Object.entries(DEFAULT_UTMS))tags[k]=cleanTag(url.searchParams.get(k),v||app+"_cta");
    // Optional central logging. Native mode makes no upstream request.
    const qs=new URLSearchParams(tags).toString();
    const response=await gateway(request,"/chat/track/"+app,qs);
    if(response?.status===204)return new Response(null,{status:204,headers:{"cache-control":"no-store","x-sam-upstream":"worker-gateway"}});
    // One small log per beacon, no writes to a database or background service.
    console.log("chat_track",JSON.stringify({app,...tags,source:"netlify"}));
  }
  return new Response(null,{status:204,headers:{"cache-control":"no-store","x-sam-upstream":"local-backup"}});
}
export function validReview(v){
  return !!v&&typeof v.average==="number"&&Number.isFinite(v.average)&&v.average>=1&&v.average<=5&&Number.isInteger(v.count)&&v.count>0&&Number.isFinite(Date.parse(v.lastUpdated));
}
export function parseFresha(html,now=new Date()){
  // Equivalent public aggregateRating fields to the deployed Worker.
  // Accept JSON number and quoted-number encodings; never invent values.
  const a=html.match(/"aggregateRating"[^}]*"ratingValue"\s*:\s*"?([0-9]+(?:\.[0-9]+)?)"?/i);
  const c=html.match(/"aggregateRating"[^}]*"reviewCount"\s*:\s*"?([0-9]+)"?/i);
  if(!a||!c)return null;
  const v={average:Math.round(Number(a[1])*10)/10,count:Number(c[1]),lastUpdated:now.toISOString()};
  return validReview(v)?v:null;
}
async function boundedText(response){
  if(Number(response.headers.get("content-length"))>MAX_HTML)throw Error("Fresha response too large");
  const reader=response.body?.getReader();
  if(!reader)throw Error("No response body");
  let bytes=0,text="";
  const dec=new TextDecoder();
  try{
    while(true){
      const {done,value}=await reader.read();
      if(done)break;
      bytes+=value.byteLength;
      if(bytes>MAX_HTML)throw Error("Fresha response too large");
      text+=dec.decode(value,{stream:true});
    }
    return text+dec.decode();
  }catch(e){await reader.cancel().catch(()=>{});throw e;}finally{reader.releaseLock();}
}
async function refresh(){
  // A failed refresh retains the original timestamp, even across cold starts
  // via the verified deployment snapshot. Never mislabel cached data as live.
  try{
    const response=await gateway(new Request(FRESHA_URL),"/api/fresha-reviews");
    if(response){
      try{
        const v=await response.json();
        if(validReview(v)){
          lastGood={average:v.average,count:v.count,lastUpdated:v.lastUpdated};
          lastSource="worker-gateway";stale=false;nextRefresh=Date.now()+LIVE_TTL*1000;return;
        }
      }catch{}
    }
    const live=await fetch(FRESHA_URL,{headers:{"user-agent":"Mozilla/5.0",accept:"text/html"},redirect:"follow",signal:AbortSignal.timeout(5000)});
    if(!live.ok){await live.body?.cancel();throw Error("Fresha unavailable");}
    const v=parseFresha(await boundedText(live));
    if(!v)throw Error("No valid aggregate rating");
    lastGood=v;lastSource="fresha-direct";stale=false;
    nextRefresh=Date.now()+LIVE_TTL*1000;
  }catch{
    stale=true;nextRefresh=Date.now()+RETRY_TTL*1000;
  }
}
export async function reviews(request){
  const headers=new Headers({"content-type":"application/json; charset=utf-8","access-control-allow-methods":"GET, HEAD, OPTIONS","access-control-allow-headers":"Content-Type","vary":"Origin","netlify-vary":"header=Origin"});
  const origin=request.headers.get("origin");
  if(origin&&ORIGINS.has(origin))headers.set("access-control-allow-origin",origin);
  // Public rating data ignores query parameters; restrict the cache variations
  // to the Origin header so tracking query strings cannot fragment the cache.
  if(request.method==="OPTIONS"){
    headers.set("cache-control","no-store");
    return new Response(null,{status:204,headers});
  }
  if(Date.now()>=nextRefresh){
    if(!pending)pending=refresh().finally(()=>{pending=null;});
    await pending;
  }
  const ttl=stale?RETRY_TTL:LIVE_TTL;
  headers.set("cache-control","public, max-age="+ttl);
  headers.set("netlify-cdn-cache-control","public, durable, max-age="+ttl+(stale?"":", stale-while-revalidate=300"));
  headers.set("x-sam-upstream",stale?"local-snapshot":lastSource);
  if(stale)headers.set("x-sam-data-stale","true");
  return new Response(request.method==="HEAD"?null:JSON.stringify(lastGood),{status:200,headers});
}
// Only tests reset the module's in-memory state; nothing scheduled in production.
export function resetReviewState(){lastGood={...SNAPSHOT};lastSource="snapshot";nextRefresh=0;pending=null;stale=true;}
