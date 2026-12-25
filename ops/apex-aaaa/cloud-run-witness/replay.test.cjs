"use strict";
const test=require("node:test"), assert=require("node:assert/strict");
const {storageClaim}=require("./replay.cjs");
const batch={grant:{grant_id:"grant1"},request:"a".repeat(48),route:"cloud-run6"};
const config={bucket:"sam-apex-rc2-test123",token:async()=>"x".repeat(40)};
test("two instances race, fresh instance rejects either duplicate marker",async()=>{
 const db=new Set();
 const send=async(url,opt)=>{
  assert.equal(url.origin,"https://storage.googleapis.com");
  assert.equal(url.searchParams.get("ifGenerationMatch"),"0");
  assert.equal(opt.redirect,"error");
  const name=url.searchParams.get("name");
  if(db.has(name))return {status:412};
  db.add(name);
  return {status:200,json:async()=>({name,generation:"1"})};
 };
 const fresh=()=>storageClaim({...config,send});
 const outcomes=await Promise.all(Array.from({length:8},()=>fresh()(batch)));
 assert.equal(outcomes.filter(Boolean).length,1);
 assert.equal(db.size,2);
 for(const job of [batch,{...batch,request:"b".repeat(48)},{...batch,grant:{grant_id:"other"}}])
  assert.equal(await fresh()(job),false);
});
test("storage failures, redirects and malformed success cannot admit",async()=>{
 for(const status of [200,301,401,403,409,412,429,500]){
  const claim=storageClaim({...config,send:async()=>({status,json:async()=>({name:"bad",generation:"2"})})});
  assert.equal(await claim(batch),false);
 }
 let calls=0;
 const claim=storageClaim({...config,send:async(url)=>{
  calls++;
  if(calls===2)throw Error("uncertain");
  return {status:200,json:async()=>({name:url.searchParams.get("name"),generation:"3"})};
 }});
 assert.equal(await claim(batch),false);
 assert.equal(calls,2);
});
