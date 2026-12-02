import test from "node:test";
import assert from "node:assert/strict";
import {classify,localResponse,methodAllowed,siteHeaders} from "../../netlify/lib/sam-http.mjs";
import {onRequest} from "../../functions/[[path]].js";
import netlify from "../../netlify/functions/sam-http.mjs";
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
test("Netlify fixed upstream, no forwarded credentials or recursion",async()=>{
  const original=globalThis.fetch;
  try{
    globalThis.fetch=async (u,opts)=>{assert.equal(u.origin,"https://sevenangelsmassage.pages.dev");assert.equal(u.pathname,"/api/fresha-reviews");assert.equal(opts.redirect,"manual");assert.equal(opts.headers.has("authorization"),false);assert.equal(opts.headers.has("cookie"),false);return Response.json({ok:true},{headers:{"x-sam-handler":"pages"}})};
    const r=await netlify(req("/api/fresha-reviews",{headers:{authorization:"test",cookie:"test"}}));
    assert.equal(r.status,200);assert.equal(r.headers.get("x-sam-handler"),"netlify");
    globalThis.fetch=async()=>new Response(null,{status:301,headers:{location:host}});
    assert.equal((await netlify(req("/api/fresha-reviews"))).status,503);
    globalThis.fetch=async()=>{throw Error("offline")};
    assert.equal((await netlify(req("/r2/example.png"))).status,503);
  }finally{globalThis.fetch=original}
});
test("HEAD and 204 do not get an illegal response body",async()=>{
  assert.equal(siteHeaders(new Response(null,{status:204}),req("/chat/track/whatsapp"),"pages").body,null);
  assert.equal(siteHeaders(new Response("body"),req("/r2/a",{method:"HEAD"}),"pages").body,null);
});
