import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { initialState, transition } from "./state.mjs";

const H = n => n.repeat(64);
const checkpoint = n => ({digest:H(n),records:n==="a"?["2001:4860:4860::8888","8.8.8.8"]:["1.1.1.1"]});
const t = n => "2026-12-13T00:00:" + String(n).padStart(2,"0") + "Z";
const vector = (...changes) => {
  const v = Object.fromEntries(["4","25","32"].map(k=>[k,{revision:t(0),mode:"START"}]));
  for (const [k,mode,n] of changes) v[k]={mode,revision:t(n)};
  return v;
};
// Real disk SQLite transactions, but NOT a Cloudflare runtime test.
function fixture(ctx) {
  const dir = mkdtempSync(join(tmpdir(),"sam-apex-lock-"));
  const dbPath = join(dir,"lock.db");
  let db;
  function reopen() {
    db?.close();
    db = new DatabaseSync(dbPath);
    db.exec("PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY, body TEXT NOT NULL)");
  }
  reopen();
  ctx.after(()=>{db?.close();rmSync(dir,{recursive:true,force:true});});
  const call = (actor, command) => {
    db.exec("BEGIN IMMEDIATE");
    try {
      const row = db.prepare("SELECT body FROM state WHERE id=1").get();
      const current = row ? JSON.parse(row.body) : initialState();
      const {state,result} = transition(current,actor,command);
      if (state!==current) db.prepare("INSERT OR REPLACE INTO state VALUES (1,?)").run(JSON.stringify(state));
      db.exec("COMMIT");
      return result;
    } catch(e) {
      db.exec("ROLLBACK");
      throw e;
    }
  };
  let control = vector();
  const status = () => call("operator",{op:"status"});
  const owner = (op, args={}) => call("actions",{op,...args});
  const activate = (who="actions") => call("operator",{op:"activate",epoch:status().epoch,
    owner:who,control,evidence:H("e"),ordinaryCheckpoint:checkpoint("a")});
  const observe = next => { owner("observe",{control:next}); control=next; };
  const build = (kind="ordinary-normal",issue=null,mode=null) => {
    const ordinary = kind==="ordinary-normal" || issue==="32";
    const targets = kind==="ordinary-normal" ? {recovery:H("1"),desec:H("2")}
      : issue==="32" ? {recovery:H("1"),cloudflare:H("3"),desec:H("2")}
      : {cloudflare:H("3"),desec:H("2")};
    return {op:"reserve",epoch:status().epoch,control,kind,issue,mode,
      previousOrdinaryCheckpoint:status().ordinaryCheckpoint?.digest,
      plan:{source:H("b"),targets,ordinaryCheckpoint:ordinary ? checkpoint("c") : null}};
  };
  const reserve = (...args) => call("actions",build(...args)).epoch;
  const begin = (epoch,stage,source=H("b")) => owner("begin-stage",{epoch,stage,source});
  const receipt = (epoch,stage,readback) => owner("receipt",{epoch,stage,readback});
  const complete = epoch => owner("complete",{epoch,source:H("b")});
  const settle = (epoch,stage) => {begin(epoch,stage);receipt(epoch,stage,status().active.plan.targets[stage]);};
  return {call,owner,status,activate,reopen,observe,build,reserve,begin,receipt,complete,settle};
}
test("initial state denies both writers and only operator can activate",ctx=>{
  const f=fixture(ctx);
  assert.throws(()=>f.reserve(),/not owner/);
  assert.throws(()=>f.call("northflank",{op:"activate"}),/operator only/);
  f.activate();
  assert.equal(f.status().owner,"actions");
});
test("single writer and stale reservation cannot be replayed",ctx=>{
  const f=fixture(ctx);f.activate();
  const command=f.build(), e=f.call("actions",command).epoch;
  assert.throws(()=>f.call("actions",command),/busy/);
  assert.throws(()=>f.call("northflank",{...command,epoch:e}),/not owner/);
  f.settle(e,"recovery");f.settle(e,"desec");f.complete(e);
  assert.throws(()=>f.call("actions",command),/stale epoch/);
});
test("SQLite reopen preserves in-flight lock, epoch, target and checkpoint",ctx=>{
  const f=fixture(ctx);f.activate();const e=f.reserve();
  f.begin(e,"desec");
  f.reopen();
  const state=f.status();
  assert.equal(state.active.epoch,e);
  assert.equal(state.active.stages.desec,"in-flight");
  assert.equal(state.active.plan.targets.desec,H("2"));
  assert.deepEqual(state.ordinaryCheckpoint,checkpoint("a"));
  assert.throws(()=>f.reserve(),/busy/);
  assert.throws(()=>f.call("operator",{op:"freeze",epoch:e,evidence:H("e")}),/active/);
  assert.throws(()=>f.owner("cancel-unstarted",{epoch:e}),/may have started/);
});
test("normal recovery and deSEC stage admission is independent in both orders",ctx=>{
  const f=fixture(ctx);f.activate();
  for (const stages of [["desec","recovery"],["recovery","desec"]]) {
    const e=f.reserve(); f.begin(e,stages[0]);f.begin(e,stages[1]);
    for(const stage of stages) f.receipt(e,stage,f.status().active.plan.targets[stage]);
    f.complete(e);
  }
  assert.deepEqual(f.status().ordinaryCheckpoint,checkpoint("c"));
});
test("ordinary STOP must durably verify snapshot before withdrawal",ctx=>{
  const f=fixture(ctx);f.activate();f.observe(vector(["32","STOP",1]));
  const e=f.reserve("switch","32","STOP");
  assert.throws(()=>f.begin(e,"desec"),/recovery order/);
  assert.throws(()=>f.begin(e,"cloudflare"),/recovery order/);
  f.settle(e,"recovery");f.settle(e,"desec");f.settle(e,"cloudflare");f.complete(e);
  assert.throws(()=>f.reserve(),/not confirmed active/);
  assert.throws(()=>f.reserve("switch","32","STOP"),/already applied/);
});
test("ordinary START must verify both providers before finalizing recovery",ctx=>{
  const f=fixture(ctx);f.activate();f.observe(vector(["32","STOP",1]));
  let e=f.reserve("switch","32","STOP");
  for(const stage of ["recovery","cloudflare","desec"])f.settle(e,stage);
  f.complete(e);f.observe(vector(["32","START",2]));
  e=f.reserve("switch","32","START");assert.throws(()=>f.begin(e,"recovery"),/order/);
  f.settle(e,"desec");assert.throws(()=>f.begin(e,"recovery"),/order/);
  f.settle(e,"cloudflare");f.settle(e,"recovery");f.complete(e);
  assert.ok(f.reserve());
});
test("pending STOP outranks START and routine",ctx=>{
  const f=fixture(ctx);f.activate();f.observe(vector(["4","STOP",1],["25","START",2]));
  assert.throws(()=>f.reserve("switch","25","START"),/STOP takes priority/);
  assert.throws(()=>f.reserve("routine"),/pending switch/);
  assert.ok(f.reserve("switch","4","STOP"));
});
test("new issue revision blocks later mutation and completion; existing readback recorded",ctx=>{
  const f=fixture(ctx);f.activate();const e=f.reserve();
  f.begin(e,"desec");f.observe(vector(["32","STOP",1]));
  assert.throws(()=>f.owner("guard",{epoch:e,stage:"desec",source:H("b")}),/superseded/);
  assert.throws(()=>f.begin(e,"recovery"),/superseded/);
  f.receipt(e,"desec",H("2"));
  assert.throws(()=>f.complete(e),/superseded/);
  assert.equal(f.status().active.stages.desec,"verified");
  assert.deepEqual(f.status().ordinaryCheckpoint,checkpoint("a"));
});
test("uncertain sink does not block other normal sink, but never releases fence",ctx=>{
  const f=fixture(ctx);f.activate();const e=f.reserve();
  f.begin(e,"desec");assert.equal(f.receipt(e,"desec",null).status,"uncertain");
  f.settle(e,"recovery");
  assert.throws(()=>f.complete(e),/uncertain/);
  assert.throws(()=>f.begin(e,"desec"),/already admitted/);
  assert.throws(()=>f.receipt(e,"desec",H("2")),/no in-flight/);
  assert.deepEqual(f.status().ordinaryCheckpoint,checkpoint("a"));
});
test("wrong exact target and source fail closed",ctx=>{
  const f=fixture(ctx);f.activate();const e=f.reserve();
  assert.throws(()=>f.begin(e,"recovery",H("f")),/source changed/);
  f.begin(e,"recovery");
  assert.throws(()=>f.owner("guard",{epoch:e,stage:"recovery",source:H("f")}),/source/);
  assert.equal(f.receipt(e,"recovery",H("f")).status,"uncertain");
});
test("unstarted cancellation yields to STOP, no operator needed",ctx=>{
  const f=fixture(ctx);f.activate();const e=f.reserve();f.observe(vector(["25","STOP",1]));
  f.owner("cancel-unstarted",{epoch:e});
  assert.ok(f.reserve("switch","25","STOP"));
});
test("operator recovery freezes first; no automatic takeover",ctx=>{
  const f=fixture(ctx);f.activate();const e=f.reserve();f.begin(e,"recovery");
  assert.throws(()=>f.owner("recover-to-frozen",{epoch:e,evidence:H("e")}),/operator only/);
  assert.throws(()=>f.call("operator",{op:"recover-to-frozen",epoch:e-1,evidence:H("e")}),/exact held/);
  assert.throws(()=>f.call("operator",{op:"recover-to-frozen",epoch:e,evidence:H("e")}),/inventory/);
  f.receipt(e,"recovery",f.status().active.plan.targets.recovery);
  f.call("operator",{op:"recover-to-frozen",epoch:e,evidence:H("e")});
  assert.equal(f.status().owner,null);
  assert.throws(()=>f.reserve(),/not owner/);
  f.activate("northflank");assert.equal(f.status().owner,"northflank");
  assert.throws(()=>f.owner("guard",{epoch:e,source:H("b"),stage:"recovery"}),/exclusive/);
});
test("clean handover needs freeze and separately verified enrollment",ctx=>{
  const f=fixture(ctx);f.activate();
  assert.throws(()=>f.activate("northflank"),/not frozen/);
  f.call("operator",{op:"freeze",epoch:f.status().epoch,evidence:H("e")});
  f.activate("northflank");assert.equal(f.status().owner,"northflank");
  assert.throws(()=>f.reserve(),/not owner/);
});
test("invalid or stale observed control cannot overwrite known state",ctx=>{
  const f=fixture(ctx);f.activate();f.observe(vector(["4","STOP",2]));
  assert.throws(()=>f.observe(vector(["4","START",1])),/stale issue/);
  assert.throws(()=>f.observe(vector(["4","START",2])),/conflicting/);
  assert.throws(()=>f.observe({"4":{revision:t(3),mode:"START"}}),/complete/);
  assert.equal(f.status().observed["4"].mode,"STOP");
});
test("invalid plan and previous ownership are rejected without reserving",ctx=>{
  const f=fixture(ctx);f.activate();
  assert.throws(()=>f.call("actions",{...f.build(),previousOrdinaryCheckpoint:H("f")}),/ownership/);
  const command=f.build();delete command.plan.targets.desec;
  assert.throws(()=>f.call("actions",command),/intent/);
  assert.equal(f.status().active,null);
});
test("receipts survive reopen; checkpoint advances only on successful complete",ctx=>{
  const f=fixture(ctx);f.activate();const e=f.reserve();
  f.settle(e,"recovery"); f.reopen();
  assert.equal(f.status().active.stages.recovery,"verified");
  assert.deepEqual(f.status().ordinaryCheckpoint,checkpoint("a"));
  f.settle(e,"desec");f.complete(e);f.reopen();
  assert.deepEqual(f.status().ordinaryCheckpoint,checkpoint("c"));
  assert.equal(f.status().active,null);
  assert.equal(f.status().last.outcome,"verified");
});

test("ownership addresses persist after one sink succeeds and an interrupted mirror",ctx=>{
  const f=fixture(ctx);f.activate();const e=f.reserve();
  f.settle(e,"recovery");f.begin(e,"desec");f.reopen();
  assert.deepEqual(f.status().ordinaryCheckpoint.records,["2001:4860:4860::8888","8.8.8.8"]);
  assert.deepEqual(f.status().active.plan.ordinaryCheckpoint.records,["1.1.1.1"]);
  assert.throws(()=>f.complete(e),/incomplete/);
});

test("exact adapter journal survives restart and is held on uncertain outcome",ctx=>{
  const f=fixture(ctx);f.activate();
  const cmd=f.build();
  const journal={before:{"8.8.8.8":["fixture-id",{content:"8.8.8.8"}]},
    initial:{A:{records:["8.8.8.8"],ttl:900},AAAA:null},
    targets:{recovery:{records:[]},desec:{A:null,AAAA:null}},detail:{retired:["8.8.8.8"]}};
  cmd.plan.journal=journal;
  const e=f.call("actions",cmd).epoch;
  f.begin(e,"desec");f.receipt(e,"desec",null);
  f.reopen();
  assert.deepEqual(f.status().active.plan.journal,journal);
  assert.equal(f.status().active.stages.desec,"uncertain");
  assert.throws(()=>f.complete(e),/incomplete/);
});
test("oversized or malformed exact journal cannot reserve",ctx=>{
  const f=fixture(ctx);f.activate();
  const cmd=f.build();
  cmd.plan.journal={before:{},initial:{A:null,AAAA:null},targets:{recovery:{},desec:{}},
    detail:{value:"x".repeat(50*1024)}};
  assert.throws(()=>f.call("actions",cmd),/oversized/);
  cmd.plan.journal={};
  assert.throws(()=>f.call("actions",cmd),/invalid/);
  assert.equal(f.status().active,null);
});
