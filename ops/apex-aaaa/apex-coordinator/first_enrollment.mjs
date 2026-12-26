// One-shot private installer. Run BEFORE constructing the broker or creating
// report tables, only on an independently verified, unused production object.
// Never attach to fetch(), a controller method, or a missing-ledger fallback.
import {initialState,transition} from './state.mjs';
import {verifyFirstEnrollment,sha256,snapshot} from './operator_handoff.mjs';

import {prepareBaseline,requireNativeBaseline} from './initial_baseline.mjs';
import {reviewCustody} from './native_custody.mjs';
import {reviewRegionalEnrollment} from './regional_enrollment.mjs';
import {same,exact} from './native_inventory.mjs';
import {routineOperation,importedMinutes} from './routine_store.mjs';

export function empty({kv,sql}){
  return kv.list({limit:1})[Symbol.iterator]().next().done&&
    !sql.exec("SELECT name FROM sqlite_schema WHERE type <> 'table' OR name NOT IN ('_cf_KV','_cf_METADATA') LIMIT 1").toArray().length;
}

export async function enrollActions(ctx,env,expected,envelope,clock=Date.now,input=undefined,regional){
  const manifest=structuredClone(expected);
  if(!ctx.id.equals(env.APEX_PRIVATE_BROKER.idFromName('sam-apex-private-v1'))||
     ctx.id.toString()!==manifest?.objectId)return false;
  const start=clock();
  const check=await verifyFirstEnrollment(envelope,env,manifest);
  const signed=check?.(start);
  if(!signed)return false;
  let seed,custodyDigest,evidence;
  try{
    // Legacy fixture manifests deliberately cannot start the native Worker.
    input=structuredClone(input);
    seed=await prepareBaseline(input);
    if(Object.hasOwn(manifest,'custody')){
      if(JSON.parse(env.APEX_WITNESS_PROFILE).authority!==2||!manifest.probeHistory)return false;
      requireNativeBaseline(seed);
      custodyDigest=await reviewCustody(env,manifest);
    }else if(env.APEX_PRIVATE_ADMISSION!==undefined)return false;
    if(!Object.entries(seed.manifest).every(([k,v])=>same(manifest[k],v)))return false;
    if(custodyDigest&&JSON.parse(env.APEX_WITNESS_PROFILE).deployment){
      // Installer-local dependencies only. Never accept a saved receipt or
      // allow the caller to override the signed drain, input, clock or grants.
      if(!exact(regional,['pins','reader','readControls','readHistory','expected']))return false;
      const {objectId,oldGrants,probeHistory}=manifest;
      const {storage:s}=ctx;
      if(regional.expected?.manifestDigest!==await sha256(snapshot(manifest))||
         await s.getAlarm()!==null||!empty(s))return false;
      const result=await reviewRegionalEnrollment({...regional,env,input,objectId,oldGrants,
        probeHistory,drained:signed.drained,clock});
      if(result.manifestDigest!==await sha256(snapshot(manifest))||result.finished<start)return false;
      evidence={receipt:result.receipt,history:result.proposedHistory,finished:result.finished,
        authorization:signed.digest};
    }else if(regional!==undefined)return false;
  }catch{return false;}
  const {storage}=ctx,{kv}=storage;
  // Only the private installer may run, never from an alarm handler.
  // Like the observer, check alarms before the synchronous transaction.
  // Recheck proof freshness and the full store after this last await.
  if(typeof storage.getAlarm!=='function'||await storage.getAlarm()!==null)return false;
  return storage.transactionSync(()=>{
    const now=clock(),proof=check(now);
    if(!proof||now<start||!Array.isArray(manifest.ordinaryCheckpoint?.records))return false;
    if(!empty(storage)||evidence&&(now<evidence.finished||now-proof.drained>=30000||
        env.APEX_PRIVATE_ADMISSION!=='disabled'))return false;
    const {control,ordinaryCheckpoint,grants}=manifest;
    const audited=Object.hasOwn(manifest,'probeHistory');
    const minutes=audited?importedMinutes(manifest.probeHistory,seed.payload.bunny.probe_minutes??(custodyDigest?null:{}),
      proof.drained,now):null;
    if(audited&&!minutes)return false;
    if(custodyDigest&&(now-proof.drained>30000||
        Math.floor(now/60000)!==Math.floor(manifest.probeHistory.at/60000)))return false;
    let state;
    try{
      state=transition(initialState(),'operator',{op:'activate',epoch:0,owner:'actions',
        control,ordinaryCheckpoint,evidence:proof.digest}).state;
    }catch{return false;}
    // Let storage exceptions escape so a partial install can never commit.
    const seeded=routineOperation(kv,state,{op:'checkpoint-seed',epoch:state.epoch,
      control,source:manifest.baselines.cloudflare,payload:seed.payload},'actions',now);
    if(seeded?.generation!==1)throw Error('invalid initial checkpoint');
    // Only this dual-signed, one-shot installer can replace the initial
    // conservative charge. No controller operation accepts a history.
    if(audited)kv.put('globalping-budget-v1',{lastNow:now,minutes});
    kv.put('native-mirror-v1',{actor:'actions',epoch:state.epoch,sets:seed.sets,
      enrollment:proof.digest,baseline:manifest.baselines.desec});
    for(const id of Object.values(manifest.oldGrants))kv.put('retired-grant-v1:'+id,proof.digest);
    if(custodyDigest){
      const {custody}=manifest;
      kv.put('native-custody-v1',custody);
      kv.put('native-pins-v1',{...grants,issues:custody.access.issues});
      kv.put('native-actions-policy-v1',{revision:custody.revision,enabled:false,
        allowRoutine:false,allowBunny:false,allowStart:false});
    }
    kv.put('operator-ledger-v1',{lastNow:now,nativeBaseline:true,handoff:null,enrolled:{owner:'actions',grants},
      ...(custodyDigest?{custodyDigest}:{}),...(evidence?{regional:evidence}:{}),
      entries:[{nonce:proof.nonce,until:proof.until}]});
    kv.put('apex-auth-v1',{lastNow:now,entries:[]});
    kv.put('actions-wakes-v1',{last:Math.floor(now/1000),entries:[]});
    kv.put('apex-v1',state);
    return true;
  });
}
