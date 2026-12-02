// Authenticated Netlify gateway; no Pages dependency.
const TRACK = new Set(["wechat","wechat-qr","whatsapp","viber","telegram","messenger","signal","line","kakaotalk","kakao","sms-globe","sms-smart","email","vcard","fresha"]);
const CANONICAL_ORIGIN = "https://www.sevenangelsmassage.com";
const FORWARD = ["accept","origin","referer","user-agent","range","if-none-match","if-modified-since","access-control-request-method","access-control-request-headers"];

function plain(status, body, allow) {
  const headers={"cache-control":"private, no-store","content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"};
  if(allow) headers.allow=allow;
  return new Response(body,{status,headers});
}
async function authorized(request, secret) {
  if(typeof secret!=="string"||!/^[a-f0-9]{64}$/.test(secret)) return false;
  const input=request.headers.get("authorization")||"";
  if(!/^Bearer [a-f0-9]{64}$/.test(input)) return false;
  const enc=new TextEncoder();
  const [a,b]=await Promise.all([crypto.subtle.digest("SHA-256",enc.encode(input.slice(7))),crypto.subtle.digest("SHA-256",enc.encode(secret))]);
  const x=new Uint8Array(a),y=new Uint8Array(b);
  let diff=0;
  for(let i=0;i<x.length;i++)diff|=x[i]^y[i];
  return diff===0;
}
function route(url) {
  const p=url.pathname;
  const m=p.replace(/\/+$/,"").toLowerCase().match(/^\/chat\/track\/([^/]+)$/);
  if(p.startsWith("/chat/")&&m&&TRACK.has(m[1]))return {binding:"CHAT_ROUTER",methods:["GET","HEAD","POST","OPTIONS"]};
  if(p==="/api/fresha-reviews"||p==="/api/fresha-reviews/")return {binding:"FRESHA_REVIEWS",methods:["GET","HEAD","OPTIONS"]};
  if(p.startsWith("/r2/"))return {binding:"R2_BUCKET",methods:["GET","HEAD"]};
  return null;
}

export default {
  async fetch(request,env) {
    if(!await authorized(request,env.SAM_WORKER_GATEWAY_TOKEN))return plain(401,"Unauthorized");
    const incoming=new URL(request.url);
    const matched=route(incoming);
    if(!matched)return plain(404,"Not Found");
    if(!matched.methods.includes(request.method))return plain(405,"Method Not Allowed",matched.methods.join(", "));
    const url=new URL(CANONICAL_ORIGIN);
    url.pathname=incoming.pathname;
    url.search=incoming.search;
    const headers=new Headers();
    for(const name of FORWARD){const value=request.headers.get(name);if(value)headers.set(name,value);}
    try {
      // Internal service binding, not a request to public www.
      // No user credentials, cookies, spoofed IPs or R2 admin headers forwarded.
      const response=await env[matched.binding].fetch(new Request(url,{method:request.method,headers,redirect:"manual"}));
      if(response.status>=300&&response.status<400&&response.status!==304){await response.body?.cancel();return plain(502,"Unexpected upstream redirect");}
      const out=new Headers(response.headers);
      const original=out.get("cache-control");
      if(original&&response.status<500)out.set("x-sam-origin-cache-control",original);
      else out.delete("x-sam-origin-cache-control");
      out.set("cache-control","private, no-store");
      out.set("x-sam-upstream","worker-gateway");
      out.set("x-content-type-options","nosniff");
      out.delete("set-cookie");
      const noBody=request.method==="HEAD"||[204,205,304].includes(response.status);
      return new Response(noBody?null:response.body,{status:response.status,headers:out});
    }catch{return plain(503,"Service temporarily unavailable");}
  }
};