import test from "node:test";
import assert from "node:assert/strict";
import {classify,localResponse,methodAllowed,siteHeaders} from "../../netlify/lib/sam-http.mjs";
import {onRequest} from "../../functions/[[path]].js";
import netlify from "../../netlify/functions/sam-http.mjs";
import gateway from "./worker-gateway.mjs";
const host="https://www.sevenangelsmassage.com";
const req=(p,init)=>new Request(host+p,init);
const url=p=>new URL(host+p);
const ctx=(p,env={},init)=>({request:req(p,init),env,next:async()=>new Response("local static")});
test("chat rules match deployed zone behavior, including invalid tracking and bare paths",()=>{
  for(const p of ["/chat","/chat/","/chat/whatsapp","/chat/wechat-qr","/chat/track","/chat/track/invalid","/chat/fallback","/chat/fallback?app=invalid","/chat/fallback?app=fresha"])assert.equal(classify(url(p)),"contact",p);
  for(const p of ["/chat/track/whatsapp","/chat/track/fresha","/chat/track/WHATSAPP/"])assert.equal(classify(url(p)),"track",p);
  assert.equal(classify(url("/chat/fallback?app=whatsapp")),"fallback");
});
test("chat redirect keeps query and security headers",async()=>{
  const r=await onRequest(ctx("/chat/whatsapp?utm_source=test"));
  assert.equal(r.status,302);assert.equal(r.headers.get("location"),"/contact-us?utm_source=test");
  assert.match(r.headers.get("strict-transport-security"),/preload/);
});
test("valid fallback serves existing asset without worker",async()=>{
  const r=await onRequest(ctx("/chat/fallback?app=whatsapp"));
  assert.equal(await r.text(),"local static");assert.equal(r.headers.get("x-sam-handler"),"pages");
});
test("tracking forwards POST exactly once through binding",async()=>{
  let calls=0;const r=await onRequest(ctx("/chat/track/whatsapp",{CHAT_ROUTER:{fetch:async r=>{calls++;assert.equal(r.method,"POST");return new Response(null,{status:204,headers:{"cache-control":"no-store"}})}}},{method:"POST"}));
  assert.equal(calls,1);assert.equal(r.status,204);
});
test("Fresha JSON and R2 proof preserved",async()=>{
  const review=await onRequest(ctx("/api/fresha-reviews",{FRESHA_REVIEWS:{fetch:async()=>Response.json({reviews:[]})}}));
  assert.deepEqual(await review.json(),{reviews:[]});
  const asset=await onRequest(ctx("/r2/test.png",{R2_BUCKET:{fetch:async()=>new Response(new Uint8Array([1,2,3]),{headers:{"x-sevenangels-worker":"yes","content-type":"image/png"}})}}));
  assert.equal(asset.headers.get("x-sevenangels-worker"),"yes");assert.deepEqual([...new Uint8Array(await asset.arrayBuffer())],[1,2,3]);
});
test("Yandex exact HTML URL is 200, extensionless aliases redirect to html",async()=>{
  const p="/yandex_e114cbb8763a0424";
  assert.equal((await onRequest(ctx(p))).headers.get("location"),p+".html");
  const r=await onRequest(ctx(p+".html"));assert.equal(r.status,200);assert.match(await r.text(),/Verification: e114cbb8763a0424/);
  assert.equal(r.headers.get("x-robots-tag"),"noindex, nofollow");
});
test("missing/failing binding safely returns 503; unexpected methods refused",async()=>{
  assert.equal((await onRequest(ctx("/api/fresha-reviews"))).status,503);
  assert.equal((await onRequest(ctx("/r2/test.png",{R2_BUCKET:{fetch:async()=>{throw Error("private")}}}))).status,503);
  assert.equal((await onRequest(ctx("/r2/test.png",{},{method:"PUT"}))).status,405);
});
test("unrelated pages fall through",async()=>assert.equal(await (await onRequest(ctx("/home"))).text(),"local static"));
test("Netlify local chat and verification work without CF",async()=>{
  assert.equal((await netlify(req("/chat/whatsapp"))).status,302);
  assert.equal((await netlify(req("/yandex_e114cbb8763a0424.html"))).status,200);
  const r=await netlify(req("/chat/fallback?app=whatsapp"));
  assert.equal(r.status,200);assert.match(await r.text(),/<!doctype html/i);
});
test("Netlify direct gateway, no forwarded client credentials or recursion",async()=>{
  const original=globalThis.fetch, previous=globalThis.Netlify;
  const token="a".repeat(64);
  try{
    globalThis.Netlify={env:{get:key=>key==="SAM_WORKER_GATEWAY_TOKEN"?token:undefined}};
    globalThis.fetch=async (u,opts)=>{
      assert.equal(u.origin,"https://sam-netlify-gateway.sevenangelsmassage.workers.dev");
      assert.equal(u.pathname,"/api/fresha-reviews");
      assert.equal(opts.redirect,"manual");
      assert.equal(opts.headers.get("authorization"),"Bearer "+token);
      for(const h of ["cookie","x-reload-mime","cf-connecting-ip"])assert.equal(opts.headers.has(h),false);
      return Response.json({ok:true},{headers:{"x-sam-upstream":"worker-gateway","cache-control":"private, no-store","x-sam-origin-cache-control":"public, max-age=600"}});
    };
    const r=await netlify(req("/api/fresha-reviews",{headers:{authorization:"client-value",cookie:"test","x-reload-mime":"test","cf-connecting-ip":"1.2.3.4"}}));
    assert.equal(r.status,200);
    assert.equal(r.headers.get("x-sam-handler"),"netlify");
    assert.equal(r.headers.get("x-sam-upstream"),"worker-gateway");
    assert.equal(r.headers.get("cache-control"),"public, max-age=600");
    assert.equal(r.headers.has("x-sam-origin-cache-control"),false);
    globalThis.fetch=async()=>new Response(null,{status:301,headers:{location:host,"x-sam-upstream":"worker-gateway"}});
    assert.equal((await netlify(req("/api/fresha-reviews"))).status,503);
    globalThis.fetch=async()=>new Response("unauthorized",{status:401});
    assert.equal((await netlify(req("/api/fresha-reviews"))).status,503);
    globalThis.fetch=async()=>{throw Error("offline")};
    assert.equal((await netlify(req("/r2/example.png"))).status,503);
    globalThis.Netlify={env:{get:()=>undefined}};
    globalThis.fetch=async()=>{assert.fail("Missing token must not make an upstream request")};
    assert.equal((await netlify(req("/api/fresha-reviews"))).status,503);
    assert.equal((await netlify(req("/chat/whatsapp"))).status,302);
  }finally{globalThis.fetch=original;globalThis.Netlify=previous}
});
test("Gateway denies missing or incorrect credentials before invoking any service",async()=>{
  const token="a".repeat(64);
  const env={SAM_WORKER_GATEWAY_TOKEN:token,FRESHA_REVIEWS:{fetch:()=>assert.fail("Unauthorized request reached binding")}};
  for(const authorization of ["","Bearer "+"b".repeat(64),"Bearer invalid"]){
    const r=await gateway.fetch(req("/api/fresha-reviews",{headers:{authorization}}),env);
    assert.equal(r.status,401);assert.match(r.headers.get("cache-control"),/no-store/);
  }
  assert.equal((await gateway.fetch(req("/api/fresha-reviews",{headers:{authorization:"Bearer "+token}}),{})).status,401);
});
test("Gateway allows only exact approved paths/methods, strips credentials and admin headers",async()=>{
  const token="a".repeat(64),headers={authorization:"Bearer "+token,cookie:"secret","x-reload-mime":"yes","cf-connecting-ip":"1.2.3.4",accept:"application/json"};
  let calls=0;
  const env={SAM_WORKER_GATEWAY_TOKEN:token,FRESHA_REVIEWS:{fetch:async r=>{
    calls++;assert.equal(r.url,host+"/api/fresha-reviews?test=1");
    for(const h of ["authorization","cookie","x-reload-mime","cf-connecting-ip"])assert.equal(r.headers.has(h),false);
    assert.equal(r.headers.get("accept"),"application/json");
    return Response.json({ok:true},{headers:{"cache-control":"public, max-age=120"}});
  }}};
  for(const path of ["/","/chat/whatsapp","/chat/track/invalid","/api/fresha-reviews/other","/api/comments"])assert.equal((await gateway.fetch(req(path,{headers}),env)).status,404);
  assert.equal((await gateway.fetch(req("/api/fresha-reviews",{method:"POST",headers}),env)).status,405);
  const r=await gateway.fetch(req("/api/fresha-reviews?test=1",{headers}),env);
  assert.equal(r.status,200);assert.equal(calls,1);
  assert.equal(r.headers.get("x-sam-upstream"),"worker-gateway");
  assert.equal(r.headers.get("cache-control"),"private, no-store");
  assert.equal(r.headers.get("x-sam-origin-cache-control"),"public, max-age=120");
});
test("Gateway forwards tracking and R2 to correct bindings; never follows upstream redirects",async()=>{
  const token="a".repeat(64),headers={authorization:"Bearer "+token};
  const env={SAM_WORKER_GATEWAY_TOKEN:token,
    CHAT_ROUTER:{fetch:async r=>{assert.equal(r.method,"POST");assert.match(r.url,/\/chat\/track\/whatsapp/);return new Response(null,{status:204})}},
    R2_BUCKET:{fetch:async()=>new Response(new Uint8Array([1,2,3]),{headers:{"x-sevenangels-worker":"yes","content-type":"image/png"}})}
  };
  const tracking=await gateway.fetch(req("/chat/track/whatsapp",{method:"POST",headers}),env);assert.equal(tracking.status,204);assert.equal(tracking.body,null);
  const file=await gateway.fetch(req("/r2/test.png",{headers}),env);assert.equal(file.headers.get("x-sevenangels-worker"),"yes");assert.deepEqual([...new Uint8Array(await file.arrayBuffer())],[1,2,3]);
  assert.equal((await gateway.fetch(req("/r2/test.png",{method:"PUT",headers}),env)).status,405);
  env.R2_BUCKET={fetch:async()=>new Response(null,{status:302,headers:{location:"https://example.org"}})};
  assert.equal((await gateway.fetch(req("/r2/test.png",{headers}),env)).status,502);
});
test("HEAD and 204 do not get an illegal response body",async()=>{
  assert.equal(siteHeaders(new Response(null,{status:204}),req("/chat/track/whatsapp"),"pages").body,null);
  assert.equal(siteHeaders(new Response("body"),req("/r2/a",{method:"HEAD"}),"pages").body,null);
});
