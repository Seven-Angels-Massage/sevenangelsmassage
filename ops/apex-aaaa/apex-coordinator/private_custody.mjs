// Private, offline broker candidate. No listener, environment lookup, or DNS client.
// Only dispatch is for controllers. recoverAcknowledged must stay broker-local.
import {createProviderBroker} from './broker_executor.mjs';
import {finishDispatch} from './broker_dispatch.mjs';
import {verify,applyVerified,PRIVATE_PATH} from './writer_admission.mjs';
import {accountContext,snapshot,verifyHandoff,applyHandoff} from './operator_handoff.mjs';

import {prepareBaseline,requireNativeBaseline} from './initial_baseline.mjs';
import {same,digest} from './native_inventory.mjs';
import {reviewRegionalTransfer} from './regional_enrollment.mjs';
import {operatorPolicy,pinnedRoles,reviewCustody} from './native_custody.mjs';

const stages=['cloudflare','desec','recovery'];
const denied=()=>({accepted:false,status:'denied'});
const held=()=>({accepted:false,status:'held'});
const key=stage=>'apex-private-ack-v1:'+stage;
const hash=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);

function matches(state,c){
  const a=state?.active;
  return !!a && state.owner===c.actor && a.actor===c.actor && a.epoch===c.epoch &&
    a.stages[c.stage]==='in-flight' && a.plan.source===c.source &&
    a.plan.targets[c.stage]===c.target;
}

export function bindCustody(storage,{admission,providers,verifyPlan,clock=Date.now,privateMode=false}){
  // IDs refer to pre-audited grants, never raw provider tokens. Provider access
  // exists only inside the fixed adapter closures, never in a writer command.
  const grants=stages.map(s=>providers[s]?.grantId);
  if(!grants.every(hash)||new Set(grants).size!==stages.length||
     stages.some(s=>providers[s].stage!==s||providers[s].scope!=='apex-a-aaaa-only'||
       typeof providers[s].prepare!=='function'||typeof providers[s].readDigest!=='function'))
    throw Error('invalid broker custody');
  const state=()=>storage.kv.get('apex-v1');
  // Operator enrollment and the provider bundle must agree for ALL sinks.
  // Never infer bootstrap authority from an owner string or a missing ledger.
  function enrolled(actor){
    const ledger=storage.kv.get('operator-ledger-v1');
    return ledger?.handoff===null&&ledger.enrolled?.owner===actor&&state()?.owner===actor&&
      stages.every((s,i)=>ledger.enrolled.grants?.[s]===grants[i]&&
        storage.kv.get('retired-grant-v1:'+grants[i])===undefined&&
        providers[s].grantId===grants[i]&&providers[s].scope==='apex-a-aaaa-only');
  }
  function assertBound(c){
    if(!enrolled(c.actor)||!matches(state(),c))throw Error('stale custody');
  }
  const adapters={};
  for(const stage of stages){
    const p=providers[stage],grantId=p.grantId;
    adapters[stage]={
      async readDigest(c){
        assertBound(c);
        const value=await p.readDigest(c);
        assertBound(c);
        return value;
      },
      async prepare(c){
        assertBound(c);
        const op=await p.prepare(structuredClone(c));
        assertBound(c);
        if(op.kind!=='write')return op;
        return {kind:op.kind,target:op.target,async sendOnce(){
          assertBound(c);
          // Positive terminal response for this exact call only, never a GET.
          const result=await op.sendOnce();
          if(result?.committed!==true||!hash(result.receipt)||result.target!==c.target)
            throw Error('unconfirmed');
          storage.transactionSync(()=>{
            assertBound(c);
            storage.kv.put(key(stage),{claim:c,grantId,receipt:result.receipt});
          });
          return true;
        }};
      }
    };
  }
  const execute=createProviderBroker(storage,{verifyPlan,...adapters});
  async function dispatch(envelope){
    const a=await verify(structuredClone(envelope),admission,clock(),privateMode?PRIVATE_PATH:true);
    if(a?.command.op!=='dispatch')return denied();
    // Consume the signed nonce via a read-only transition. A crash before
    // claim loses a request, not a write. The executor rechecks ownership.
    const ok=storage.transactionSync(()=>{
      const current=state(),prior=storage.kv.get('apex-auth-v1');
      if(!current||!prior)return false;
      const n=applyVerified(current,prior,{...a,command:{op:'status'}},clock());
      if(n.nonces!==prior)storage.kv.put('apex-auth-v1',n.nonces);
      return n.accepted&&enrolled(a.actor);
    });
    return ok?execute(a):denied();
  }
  async function recoverAcknowledged(stage){
    if(!stages.includes(stage))return denied();
    let row=storage.kv.get(key(stage));
    const p=providers[stage],a=state()?.active;
    if(a?.stages[stage]!=='in-flight'||!enrolled(a.actor))return held();
    const claim={actor:a.actor,epoch:a.epoch,stage,source:a.plan.source,target:a.plan.targets[stage]};
    if(!same(row?.claim,claim)&&p.terminalReceipt){
      try{
        const receipt=await p.terminalReceipt(structuredClone(claim));
        storage.transactionSync(()=>{
          assertBound(claim);
          if(!hash(receipt)||!same(storage.kv.get(key(stage)),row))throw Error('stale proof');
          row={claim,grantId:p.grantId,receipt};
          storage.kv.put(key(stage),row);
        });
      }catch{return held();}
    }
    if(!row||row.claim?.stage!==stage||row.grantId!==p.grantId||
       !hash(row.receipt)||!matches(state(),row.claim)||!enrolled(row.claim.actor))return held();
    let readback;
    try{readback=await p.readDigest(structuredClone(row.claim));}catch{return held();}
    return storage.transactionSync(()=>{
      if(snapshot(storage.kv.get(key(stage)))!==snapshot(row)||row.grantId!==p.grantId||
         !matches(state(),row.claim)||!enrolled(row.claim.actor))return held();
      const next=finishDispatch(state(),row.claim,{terminal:true,disposition:'committed',readback});
      if(!next.accepted)return held();
      storage.kv.put('apex-v1',next.state);
      return {accepted:true,status:next.status};
    });
  }
  return {dispatch,recoverAcknowledged,enrolled};
}


// Private operator only, never exposed on the controller dispatch interface.
// No first-use enrollment: a missing or incomplete ledger blocks a handoff.
export async function transferCustody(storage,envelope,env,clock=Date.now,input,regional){
  const kv=storage.kv;
  const profile=kv.get('native-custody-v1');
  const admitted=await verifyHandoff(envelope,env,kv.get('apex-v1'),clock(),!!profile);
  if(!admitted)return false;
  const b=admitted.body;
  let fingerprint,requiresReview=false,proof,beforeLedger,beforeCheckpoint;
  if(profile){
    try{
      fingerprint=await digest(profile);
      if(profile.version!==4||profile.operatorPolicy!==operatorPolicy||
         !same(accountContext(env),profile.accounts)||!same(pinnedRoles(env),profile.roles))return false;
      if(b.op==='activate'){
        const config=JSON.parse(env.APEX_WITNESS_PROFILE);
        if(config.authority!==2)return false;
        requiresReview=!!config.deployment;
        const grantsFor=field=>Object.fromEntries(stages.map(k=>[k,b.fences[k][field]]));
        // Require a fresh signed response from the pinned observer on
        // activation in either direction. Freeze never needs that service.
        await reviewCustody(env,{custody:profile,grants:grantsFor('newGrant'),oldGrants:grantsFor('oldGrant')});
      }
    }catch{return false;}
  }
  let seed;
  if(b.seedDigest||input!==undefined){
    try{
      input=structuredClone(input);
      seed=await prepareBaseline(input);
      if(profile)requireNativeBaseline(seed);
      const m=seed.manifest;
      if(b.op!=='activate'||m.seedDigest!==b.seedDigest||!same(m.control,b.control)||
         !same(m.ordinaryCheckpoint,b.ordinaryCheckpoint)||
         stages.some(k=>m.baselines[k]!==b.settlement[k].readback))return false;
    }catch{return false;}
  }
  if(requiresReview){
    try{
      const state=kv.get('apex-v1');
      beforeLedger=kv.get('operator-ledger-v1');
      beforeCheckpoint=kv.get('routine-checkpoint-v1');
      if(!seed||!beforeLedger?.regional||beforeLedger.custodyDigest!==fingerprint||
         !same(beforeCheckpoint?.payload,seed.payload)||!same(beforeCheckpoint.control,b.control)||
         !same(state.observed,b.control)||!same(state.applied,b.control)||
         !same(state.ordinaryCheckpoint,b.ordinaryCheckpoint)||
         !applyHandoff(state,beforeLedger,admitted,clock()).accepted||
         stages.some(k=>kv.get('retired-grant-v1:'+b.fences[k].newGrant)!==undefined))return false;
      const pins=field=>Object.fromEntries(stages.map(k=>[k,b.fences[k][field]]));
      const manifest={custody:profile,grants:pins('newGrant'),oldGrants:pins('oldGrant')};
      if(!same(kv.get('native-pins-v1'),{...manifest.oldGrants,issues:profile.access.issues}))return false;
      proof=await reviewRegionalTransfer({env,input,regional,manifest,history:beforeLedger.regional.history,
        body:b,authorization:admitted.digest,generation:beforeCheckpoint.generation,clock});
    }catch{return false;}
  }else if(regional!==undefined)return false;
  return storage.transactionSync(()=>{
    const current=kv.get('apex-v1'),ledger=kv.get('operator-ledger-v1');
    if(!current||!ledger||ledger.custodyDigest!==fingerprint||
       !same(profile,kv.get('native-custody-v1')))return false;
    const pinned=kv.get('native-pins-v1');
    if(profile?!same(pinned,{...Object.fromEntries(stages.map(k=>[k,b.fences[k].oldGrant])),
         issues:profile.access.issues}):pinned!==undefined)return false;
    if(admitted.body.op==='activate'){
      if(!ledger.handoff||ledger.enrolled!==null)return false;
    }else if(ledger.handoff!==null||!ledger.enrolled)return false;
    const now=clock(),result=applyHandoff(current,ledger,admitted,now);
    if(!result.accepted)return false;
    if(proof){
      if(!same(ledger,beforeLedger)||!same(kv.get('routine-checkpoint-v1'),beforeCheckpoint)||
         env.APEX_PRIVATE_ADMISSION!=='disabled'||now<proof.finished||now-b.drain.evidence.at>=30000)return false;
      result.ledger.regional=proof;
    }else if(ledger.regional){
      if(b.op==='activate')return false;
      result.ledger.regional=ledger.regional;
    }
    // A reverse transfer must never resurrect a retired credential, even
    // across providers, restarts or after operator nonce entries expire.
    const fences=admitted.body.fences;
    const cp=kv.get('routine-checkpoint-v1'),budget=kv.get('globalping-budget-v1');
    if(ledger.nativeBaseline||cp||budget||kv.get('native-mirror-v1')||seed){
      if(ledger.nativeBaseline!==true||!Number.isSafeInteger(cp?.generation)||cp.generation<1||
         !Number.isSafeInteger(budget?.lastNow)||budget.lastNow>now)return false;
      result.ledger.nativeBaseline=true;
      if(b.op==='activate'){
        // Never refresh a stale checkpoint from a controller proposal.
        // Both operator signatures cover the new snapshot and all receipts.
        if(!seed||!same(cp.payload,seed.payload)||!same(cp.control,b.control)||
           !same(current.observed,b.control)||!same(current.applied,b.control)||
           !same(current.ordinaryCheckpoint,b.ordinaryCheckpoint))return false;
      }
    }
    if(admitted.body.op==='activate'){
      if(stages.some(s=>kv.get('retired-grant-v1:'+fences[s].newGrant)!==undefined))return false;
    }else{
      for(const s of stages)kv.put('retired-grant-v1:'+fences[s].oldGrant,admitted.digest);
    }
    if(seed){
      const epoch=result.state.epoch;
      kv.put('routine-checkpoint-v1',{...cp,epoch,verified:false,source:seed.manifest.baselines.cloudflare});
      kv.put('native-mirror-v1',{actor:b.to,epoch,sets:seed.sets,enrollment:admitted.digest,
        baseline:seed.manifest.baselines.desec});
    }
    if(profile){
      result.ledger.custodyDigest=fingerprint;
      if(b.op==='activate')kv.put('native-pins-v1',{...result.ledger.enrolled.grants,issues:profile.access.issues});
      // A successful transfer never re-enables an earlier controller policy.
      kv.put('native-actions-policy-v1',{revision:profile.revision,enabled:false,
        allowRoutine:false,allowBunny:false,allowStart:false});
    }
    kv.put('operator-ledger-v1',result.ledger);
    kv.put('apex-v1',result.state);
    return true;
  });
}
