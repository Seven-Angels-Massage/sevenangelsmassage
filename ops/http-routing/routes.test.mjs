import test from "node:test";
import assert from "node:assert/strict";
import {classify,localResponse,methodAllowed,siteHeaders} from "../../netlify/lib/sam-http.mjs";
import {onRequest} from "../../functions/[[path]].js";
import netlify from "../../netlify/functions/sam-http.mjs";
import gateway from "./worker-gateway.mjs";
import {parseFresha,resetReviewState} from "../../netlify/lib/standby.mjs";
import {STANDBY_RELEASE} from "../../netlify/lib/standby-release.mjs";
import r2, {config as r2Config} from "../../netlify/functions/r2-standby.mjs";
import {createHash} from "node:crypto";
import {readFile} from "node:fs/promises";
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
test("native standby works with CF and Fresha unavailable",async()=>{
  const prev=globalThis.fetch,env=globalThis.Netlify,log=console.log;
  let calls=0,events=[];
  try{
    globalThis.Netlify={env:{get:()=>undefined}};
    globalThis.fetch=async u=>{calls++;assert.equal(String(u),"https://www.fresha.com/a/seven-angels-massage-makati-city-valero-street-salcedo-village-barangay-bel-air-ppd0tkwk");throw Error("offline");};
    console.log=(...x)=>events.push(x);
    resetReviewState();
    let res=await netlify(req("/chat/track/whatsapp?utm_source=website&utm_content=footer",{method:"POST"}));
    assert.equal(res.status,204);assert.equal(res.headers.get("x-sam-upstream"),"local-backup");assert.equal(calls,0);
    assert.equal(events.length,1);assert.match(events[0][1],/"app":"whatsapp"/);
    assert.equal(res.body,null);
    res=await netlify(req("/api/fresha-reviews"));
    assert.equal(res.status,200);assert.equal(res.headers.get("x-sam-data-stale"),"true");
    const data=await res.json();
    assert.equal(data.average,4.9);assert.equal(data.count,18);assert.equal(data.lastUpdated,"2026-12-02T15:41:40.778Z");
    assert.match(res.headers.get("netlify-cdn-cache-control"),/durable/);
    await netlify(req("/api/fresha-reviews?ignored=1"));assert.equal(calls,1);
    assert.equal((await netlify(req("/chat/whatsapp"))).status,302);
    assert.equal((await netlify(req("/yandex_e114cbb8763a0424.html"))).status,200);
  }finally{globalThis.fetch=prev;globalThis.Netlify=env;console.log=log;resetReviewState();}
});
test("Fresha direct fetch and warm cache: validate live values and preserve allowed CORS",async()=>{
  const prev=globalThis.fetch,env=globalThis.Netlify;
  let calls=0;
  try{
    globalThis.Netlify={env:{get:()=>undefined}};
    globalThis.fetch=async u=>{calls++;assert.match(String(u),/^https:\/\/www\.fresha\.com\/a\//);return new Response('{"aggregateRating":{"ratingValue":4.8,"reviewCount":20}}');};
    resetReviewState();
    const res=await netlify(req("/api/fresha-reviews",{headers:{origin:host}}));
    assert.equal(res.status,200);assert.equal(res.headers.get("x-sam-upstream"),"fresha-direct");
    assert.equal(res.headers.get("access-control-allow-origin"),host);
    assert.equal(res.headers.get("x-sam-data-stale"),null);
    assert.match(res.headers.get("netlify-cdn-cache-control"),/durable.*1800/);
    const data=await res.json();assert.equal(data.average,4.8);assert.equal(data.count,20);
    assert.equal((await netlify(req("/api/fresha-reviews?unrelated=x"))).status,200);
    assert.equal((await netlify(req("/api/fresha-reviews",{method:"HEAD"}))).body,null);
    assert.equal(calls,1);
    const preflight=await netlify(req("/api/fresha-reviews",{method:"OPTIONS",headers:{origin:host}}));
    assert.equal(preflight.status,204);assert.equal(calls,1);
    assert.equal(parseFresha('{"aggregateRating":{"ratingValue":"99","reviewCount":10}}'),null);
  }finally{globalThis.fetch=prev;globalThis.Netlify=env;resetReviewState();}
});
test("optional authenticated direct gateway succeeds or falls back without Pages",async()=>{
  const prev=globalThis.fetch,env=globalThis.Netlify,log=console.log;
  const token="a".repeat(64);let calls=[];
  try{
    globalThis.Netlify={env:{get:key=>key==="SAM_WORKER_GATEWAY_MODE"?"primary":key==="SAM_WORKER_GATEWAY_TOKEN"?token:undefined}};
    globalThis.fetch=async(u,opts)=>{
      calls.push(String(u));
      assert.equal(opts.headers.get("authorization"),"Bearer "+token);
      assert.equal(opts.redirect,"manual");
      assert.equal(opts.headers.get("cookie"),null);
      assert.equal(new URL(u).origin,"https://sam-netlify-gateway.sevenangelsmassage.workers.dev");
      if(new URL(u).pathname.startsWith("/chat/track/"))return new Response(null,{status:204,headers:{"x-sam-upstream":"worker-gateway"}});
      return Response.json({average:4.7,count:22,lastUpdated:"2026-12-02T00:00:00Z"},{headers:{"x-sam-upstream":"worker-gateway"}});
    };
    resetReviewState();
    let res=await netlify(req("/chat/track/whatsapp",{method:"POST",headers:{authorization:"untrusted",cookie:"test"}}));assert.equal(res.headers.get("x-sam-upstream"),"worker-gateway");
    res=await netlify(req("/api/fresha-reviews"));assert.equal(res.headers.get("x-sam-upstream"),"worker-gateway");assert.equal((await res.json()).count,22);
    assert.equal(calls.length,2);
    globalThis.fetch=async u=>{if(new URL(u).hostname.endsWith(".workers.dev"))return new Response(null,{status:301,headers:{location:host}});throw Error("offline");};
    console.log=()=>{};
    resetReviewState();
    res=await netlify(req("/chat/track/whatsapp",{method:"POST"}));assert.equal(res.status,204);assert.equal(res.headers.get("x-sam-upstream"),"local-backup");
    res=await netlify(req("/api/fresha-reviews"));assert.equal(res.headers.get("x-sam-data-stale"),"true");
  }finally{globalThis.fetch=prev;globalThis.Netlify=env;console.log=log;resetReviewState();}
});
test("R2 public backup allowlist and integrity; unknown objects do not contact Cloudflare",async()=>{
  const base=new URL("../../netlify/standby-assets/",import.meta.url);
  const entries=JSON.parse(await readFile(new URL("manifest.json",base),"utf8"));
  assert.equal(entries.length,5);assert.equal(entries.reduce((n,x)=>n+x.bytes,0),579449);
  for(const a of entries){
    assert.match(a.name,/^(AI-chat-bot\.jpg|Seven Angels Massage \(120x120\)\.(ico|png|svg|webp))$/);
    const b=await readFile(new URL("r2/"+encodeURIComponent(a.name),base));
    assert.equal(b.length,a.bytes);assert.equal(createHash("sha256").update(b).digest("hex"),a.sha256);
  }
  assert.equal(r2Config.preferStatic,true);
  assert.equal((await r2(req("/r2/nonexistent.png"))).status,404);
  assert.equal((await r2(req("/r2/private-archive"))).status,404);
  assert.equal((await r2(req("/r2/a",{method:"PUT"}))).status,405);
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

test("native release marker is present on redirects, verification and missing assets",async()=>{
  for(const response of [await netlify(req("/chat/whatsapp")),await netlify(req("/yandex_e114cbb8763a0424.html")),await r2(req("/r2/missing.png"))])assert.equal(response.headers.get("x-sam-standby-release"),STANDBY_RELEASE);
});
test("website widgets request the current hosting origin",async()=>{
  const child=await readFile(new URL("../../public/assets/js/child.js",import.meta.url),"utf8");
  assert.match(child,/const API_ENDPOINT = "\/api\/fresha-reviews";/);
  assert.match(child,/const TRACK_BASE = "\/chat\/track\/";/);
});
