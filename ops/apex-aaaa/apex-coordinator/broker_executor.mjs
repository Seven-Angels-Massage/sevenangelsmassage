// Private broker execution boundary. Never expose this as a writer RPC.
// Dependencies must be broker-owned, not supplied in an authenticated request.
import {initialState} from './state.mjs';
import {claimDispatch,finishDispatch} from './broker_dispatch.mjs';

export function createBrokerExecutor(storage,{verifyPlan,executeStage}){
  const key='apex-v1';
  const read=()=>storage.kv.get(key)??initialState();
  const denied=()=>({accepted:false,status:'denied'});
  return async (admitted)=>{
    const actor=admitted?.actor;
    const command=structuredClone(admitted?.command);
    if(!['actions','northflank'].includes(actor)||command?.op!=='dispatch')
      return denied();
    const snapshot=read();
    if(snapshot.owner!==actor||snapshot.active?.actor!==actor||
       snapshot.active.stages?.[command.stage]!=='reserved')return denied();
    let verified;
    try{verified=await verifyPlan(structuredClone(snapshot),structuredClone(command));}
    catch{return denied();}
    const reserved=storage.transactionSync(()=>{
      const next=claimDispatch(read(),actor,command,verified);
      if(next.accepted)storage.kv.put(key,next.state);
      return next;
    });
    if(!reserved.accepted)return denied();
    const claim=reserved.dispatch;
    let evidence;
    try{evidence=await executeStage(structuredClone(claim));}
    catch{return {accepted:true,status:'held'};}
    return storage.transactionSync(()=>{
      const next=finishDispatch(read(),claim,evidence);
      if(next.accepted)storage.kv.put(key,next.state);
      return {accepted:true,status:next.accepted?next.status:'held'};
    });
  };
}

// Private adapters compile fixed-scope operations from fresh provider reads.
// No URL, payload, credentials or receipt can be supplied by the caller.
import {transition} from './state.mjs';
export function createProviderBroker(storage,{verifyPlan,cloudflare,desec,recovery}){
  const adapters={cloudflare,desec,recovery};
  return createBrokerExecutor(storage,{verifyPlan,async executeStage(claim){
    const adapter=adapters[claim.stage];
    const prepared=await adapter.prepare(structuredClone(claim));
    if(prepared.target!==claim.target||!['write','no-op'].includes(prepared.kind))
      throw Error('unverified operation');
    // A STOP or changed revision may arrive during the provider inventory read.
    // No await between this final local check and starting the one-shot send.
    storage.transactionSync(()=>{
      const state=storage.kv.get('apex-v1');
      transition(state,claim.actor,{op:'guard',epoch:claim.epoch,
        stage:claim.stage,source:claim.source});
      if(state.active.plan.targets[claim.stage]!==claim.target)throw Error('target changed');
    });
    const write=prepared.kind==='write';
    if(write && await prepared.sendOnce()!==true)throw Error('unconfirmed write');
    const readback=await adapter.readDigest(structuredClone(claim));
    return {terminal:true,disposition:write?'committed':'no-op',readback};
  }});
}
