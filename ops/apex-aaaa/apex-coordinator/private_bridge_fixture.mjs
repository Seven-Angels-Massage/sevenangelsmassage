// Local process-pipe test only. No network listener or persistent keys.
import {createInterface} from 'node:readline';
import {randomBytes,createHash,createHmac} from 'node:crypto';
import assert from 'node:assert/strict';
import {transition} from './state.mjs';
import {verify,canonical,BROKER_PATH,applyVerified} from './writer_admission.mjs';
import {createBrokerExecutor} from './broker_executor.mjs';
const lines=createInterface({input:process.stdin})[Symbol.asyncIterator]();
const read=async()=>JSON.parse((await lines.next()).value);
const {initial,reservation:r,actor}=await read();
let state=initial;
const change=(role,c)=>{state=transition(state,role,c).state;};
function handoff(){
  change('operator',{op:'freeze',epoch:state.epoch,evidence:'a'.repeat(64)});
  change('operator',{op:'activate',epoch:state.epoch,owner:'northflank',control:state.observed,
    ordinaryCheckpoint:state.ordinaryCheckpoint,evidence:'b'.repeat(64)});
}
if(actor==='northflank')handoff();
change(actor,{op:'observe',control:r.control});
change(actor,r);
const storage={kv:{get:()=>structuredClone(state),put:(_,s)=>{state=s;}},transactionSync:f=>f()};
const executor=createBrokerExecutor(storage,{
  verifyPlan:async(s,c)=>({state:s,stage:c.stage,target:r.plan.targets[c.stage]}),
  async executeStage(claim){
    console.log(JSON.stringify({claim}));
    const msg=await read();
    assert.deepEqual(msg.guard,claim);
    const {stage,epoch,source}=claim;
    const guard=transition(state,claim.actor,{op:'guard',stage,epoch,source}).result.admitted;
    console.log(JSON.stringify({guard}));
    const {readback}=await read();
    return {terminal:true,disposition:'committed',readback};
  }
});
const key=()=>randomBytes(32).toString('hex');
const env={APEX_ADMISSION_ACTIONS_KEY:key(),APEX_ADMISSION_NORTHFLANK_KEY:key()};
let ledger={lastNow:0,entries:[]};
function sign(role,stage,epoch=state.epoch){
  const body=JSON.stringify({op:'dispatch',epoch,stage,source:r.plan.source});
  const stamp=String(Date.now()),nonce=key().slice(0,32);
  const data=canonical(role,stamp,nonce,createHash('sha256').update(body).digest('hex'),BROKER_PATH);
  const signature=createHmac('sha256',Buffer.from(env['APEX_ADMISSION_'+role.toUpperCase()+'_KEY'],'hex')).update(data).digest('hex');
  return {actor:role,body,stamp,nonce,signature};
}
async function send(e){
  const a=await verify(e,env,Date.now(),true);
  if(!a||a.command.op!=='dispatch')return false;
  // Exercise the existing nonce ledger without admitting a direct writer transition.
  const result=applyVerified(state,ledger,{...a,command:{op:'status'}},Date.now());
  ledger=result.nonces;
  if(!result.accepted)return false;
  return (await executor(a)).status==='verified';
}
assert.throws(handoff);
assert.equal(await send(sign(actor==='actions'?'northflank':'actions','recovery')),false);
assert.equal(await send(sign(actor,'recovery',r.epoch)),false);
for(const stage of ['recovery','cloudflare','desec']){
  const e=sign(actor,stage);
  assert.equal(await send({...e,signature:'0'.repeat(64)}),false);
  assert.equal(await send(e),true);
  assert.equal(await send(e),false);
}
change(actor,{op:'complete',epoch:state.epoch,source:r.plan.source});
if(actor==='actions')handoff();
assert.throws(()=>change('actions',{op:'observe',control:state.observed}));
console.log(JSON.stringify({owner:state.owner,active:state.active}));
