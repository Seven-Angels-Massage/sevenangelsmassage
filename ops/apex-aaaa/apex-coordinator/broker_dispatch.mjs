// Shadow-only candidate. No public route or provider credentials.
// Call claim/finish in the SAME durable transaction as the apex state.
// Neither writer may be issued a provider write credential in broker mode.
// A private broker, not the writer, verifies the plan and calls these functions.
import {transition} from './state.mjs';

const exact=(x,keys)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
  Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const stages=['cloudflare','desec','recovery'];
const writers=['actions','northflank'];
const fail=s=>({accepted:false,state:s,dispatch:null});

// Filter AFTER verifying the writer's signed envelope; the normal writer
// route MUST NOT coexist with this mode. No private broker op is exposed.
export function writerAllowed(command){
  return exact(command,['op'])&&command.op==='status' ||
    ['observe','reserve','complete','cancel-unstarted'].includes(command?.op);
}

// The authenticated writer may request only a stage of its own current
// exact reservation; the broker independently reads and validates it.
// verified is produced by the broker's trusted scope/planner validation,
// never received from the writer. State identity and revision are checked
// again inside the transaction after asynchronous verification.
export function claimDispatch(current,actor,command,verified){
  const a=current?.active;
  if(!writers.includes(actor)||!exact(command,['op','epoch','stage','source'])||
     command.op!=='dispatch'||!stages.includes(command.stage)||
     current.owner!==actor||a?.actor!==actor||a.epoch!==command.epoch||
     a.plan?.source!==command.source||!a.plan.journal||
     a.stages[command.stage]!=='reserved'||!exact(verified,['state','stage','target'])||
     JSON.stringify(verified.state)!==JSON.stringify(current)||
     verified.stage!==command.stage||!hex(verified.target)||
     verified.target!==a.plan.targets[command.stage])return fail(current);
  try{
    const {state}=transition(current,actor,{...command,op:'begin-stage'});
    // Persist the in-flight state BEFORE handing the private executor the
    // claim. A crash after claim but before/after network dispatch is held;
    // no replay even if a transport retry has a fresh writer nonce.
    return {accepted:true,state,dispatch:{actor,epoch:a.epoch,stage:command.stage,
      source:a.plan.source,target:verified.target}};
  }catch{return fail(current);}
}

// PRIVATE broker callback. Never bind this directly to a writer endpoint.
// Match-only GET, rejected, timeout and unconfirmed operations remain held;
// only positive terminal success/no-op AND matching readback can verify.
export function finishDispatch(current,claim,evidence){
  const a=current?.active;
  if(!exact(claim,['actor','epoch','stage','source','target'])||
     !writers.includes(claim.actor)||!stages.includes(claim.stage)||
     current.owner!==claim.actor||a?.actor!==claim.actor||a.epoch!==claim.epoch||
     a.plan.source!==claim.source||a.plan.targets[claim.stage]!==claim.target||
     a.stages[claim.stage]!=='in-flight'||
     !exact(evidence,['terminal','disposition','readback']))return fail(current);
  const success=evidence.terminal===true&&['committed','no-op'].includes(evidence.disposition)&&
    hex(evidence.readback)&&evidence.readback===claim.target;
  try{
    const {state,result}=transition(current,claim.actor,{op:'receipt',epoch:claim.epoch,
      stage:claim.stage,readback:success?evidence.readback:null});
    return {accepted:true,state,dispatch:null,status:result.status};
  }catch{return fail(current);}
}
