import { test } from "node:test";
import assert from "node:assert/strict";
import gateway from "./shadow_gateway.mjs";

const token=n=>n.repeat(64);
function fixture() {
  const calls=[];
  const env={SHADOW_ACTIONS_TOKEN:token("a"),SHADOW_NORTHFLANK_TOKEN:token("b"),SHADOW_OPERATOR_TOKEN:token("c"),
    SHADOW_LOCK:{getByName(name){assert.equal(name,"qualification-only-v1");return {async apply(actor,cmd){calls.push([actor,cmd]);return {ok:true};},async fixtureInstance(){return "fixture-instance";},async restartFixture(){throw new Error("synthetic reset");}}}}};
  const send=(auth=token("a"),command={op:"status"},url="/v1/fixture",method="POST")=>gateway.fetch(new Request("https://example.test"+url,{method,headers:{Authorization:"Bearer "+auth},...(method==="POST"?{body:JSON.stringify(command)}:{})}),env);
  return {env,calls,send};
}
test("three distinct authorized synthetic identities",async()=>{
  const f=fixture();
  for (const t of ["a","b","c"]) assert.equal((await f.send(token(t))).status,200);
  assert.deepEqual(f.calls.map(x=>x[0]),["actions","northflank","operator"]);
});
test("missing invalid and duplicate tokens fail closed",async()=>{
  const f=fixture();
  assert.equal((await f.send("")).status,401);
  assert.equal((await f.send(token("x"))).status,401);
  f.env.SHADOW_NORTHFLANK_TOKEN=token("a");
  assert.equal((await f.send()).status,401);
  assert.equal(f.calls.length,0);
});
test("no actor selection or external object selection",async()=>{
  const f=fixture();
  assert.equal((await f.send(token("a"),{op:"status",actor:"operator"})).status,400);
  assert.equal((await f.send(token("a"),{op:"status",object:"production"})).status,400);
  assert.equal(f.calls.length,0);
});
test("live revision and non-fixture ownership rejected",async()=>{
  const f=fixture();
  assert.equal((await f.send(token("a"),{op:"observe",control:Object.fromEntries(["4","25","32"].map(k=>[k,{revision:"2026-12-13T00:00:00Z",mode:"START"}]))})).status,400);
  assert.equal((await f.send(token("c"),{op:"activate",ordinaryCheckpoint:{digest:token("a"),records:["8.8.8.8"]}})).status,400);
  assert.equal(f.calls.length,0);
});
test("only POST /v1/fixture and bounded JSON body",async()=>{
  const f=fixture();
  assert.equal((await f.send(token("a"),{},"/")).status,404);
  assert.equal((await f.send(token("a"),{},"/v1/fixture?actor=operator")).status,404);
  assert.equal((await f.send(token("a"),{},"/v1/fixture","GET")).status,404);
  assert.equal((await f.send(token("a"),{op:"status",padding:"x".repeat(8193)})).status,400);
  assert.equal(f.calls.length,0);
});

test("restart and instance marker restricted to operator",async()=>{
  const f=fixture();
  for(const path of ["/v1/fixture-instance","/v1/fixture-restart"])
    assert.equal((await f.send(token("a"),{},path)).status,403);
  assert.equal((await f.send(token("c"),{},"/v1/fixture-instance")).status,200);
  assert.equal((await f.send(token("c"),{},"/v1/fixture-restart")).status,503);
});
