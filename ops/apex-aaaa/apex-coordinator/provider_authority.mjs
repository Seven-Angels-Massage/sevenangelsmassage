// Private adapter callbacks only. Never export these through writer ingress.
// Keep one permit per sink, not an unbounded set of requests. An epoch is
// strictly increasing and the active claim must also match on every call.
import {snapshot as canonical} from './operator_handoff.mjs';
import {transition} from './state.mjs';
const stages=['cloudflare','desec','recovery'];
const same=(a,b)=>canonical(a)===canonical(b);
const permit=s=>'apex-send-v1:'+s;

export function providerAuthority(storage){
  const kv=storage.kv;
  function read(){
    const state=kv.get('apex-v1'),ledger=kv.get('operator-ledger-v1');
    const grants=ledger?.enrolled?.grants;
    if(!['actions','northflank'].includes(state?.owner)||ledger?.handoff!==null||
       ledger.enrolled?.owner!==state.owner||!grants||Object.keys(grants).length!==3||
       new Set(Object.values(grants)).size!==3||!stages.every(s=>
         typeof grants[s]==='string'&&/^[a-f0-9]{64}$/.test(grants[s])&&
         kv.get('retired-grant-v1:'+grants[s])===undefined))return [null,null];
    return [state,grants];
  }
  function current(c,bundle){
    const [s,g]=read(),a=s?.active;
    if(!a||!same(g,bundle)||!stages.includes(c?.stage)||a.stages[c.stage]!=='in-flight'||
       a.actor!==s.owner||a.epoch!==s.epoch||!same(c,{actor:a.actor,epoch:a.epoch,stage:c.stage,
         source:a.plan.source,target:a.plan.targets[c.stage]}))return null;
    return s;
  }
  function consume(c,bundle,r){
    return storage.transactionSync(()=>{
      const s=current(c,bundle),a=s?.active;
      if(!a)return false;
      const prior=kv.get(permit(c.stage));
      if(prior!==undefined&&(!Number.isSafeInteger(prior?.claim?.epoch)||prior.claim.epoch>=c.epoch))return false;
      if(!same(r,{op:'reserve',epoch:a.epoch-1,kind:a.kind,issue:a.issue,mode:a.mode,
          control:a.control,previousOrdinaryCheckpoint:s.ordinaryCheckpoint?.digest??null,plan:a.plan}))return false;
      try{transition(s,c.actor,{op:'guard',epoch:c.epoch,stage:c.stage,source:c.source});}
      catch{return false;}
      kv.put(permit(c.stage),{claim:c,bundle,ack:false});
      return true;
    });
  }
  function acknowledge(c,bundle){
    return storage.transactionSync(()=>{
      if(!current(c,bundle)||!same(kv.get(permit(c.stage)),{claim:c,bundle,ack:false}))return false;
      kv.put(permit(c.stage),{claim:c,bundle,ack:true});
      return true;
    });
  }
  return {snapshot:()=>storage.transactionSync(read),consume,acknowledge};
}
