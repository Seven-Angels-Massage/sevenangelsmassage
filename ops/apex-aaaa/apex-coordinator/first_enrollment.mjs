// One-shot private installer. Run BEFORE constructing the broker or creating
// report tables, only on an independently verified, unused production object.
// Never attach to fetch(), a controller method, or a missing-ledger fallback.
import {initialState,transition} from './state.mjs';
import {verifyFirstEnrollment} from './operator_handoff.mjs';

import {prepareBaseline,requireNativeBaseline} from './initial_baseline.mjs';
import {reviewCustody} from './native_custody.mjs';
import {same} from './native_inventory.mjs';
import {routineOperation,importedMinutes} from './routine_store.mjs';

export async function enrollActions(ctx,env,expected,envelope,clock=Date.now,input=undefined){
  const manifest=structuredClone(expected);
  if(!ctx.id.equals(env.APEX_PRIVATE_BROKER.idFromName('sam-apex-private-v1'))||
     ctx.id.toString()!==manifest?.objectId)return false;
  const start=clock();
  const check=await verifyFirstEnrollment(envelope,env,manifest);
  if(!check||!check(start))return false;
  let seed,custodyDigest;
  try{
    // Legacy fixture manifests deliberately cannot start the native Worker.
    seed=await prepareBaseline(input);
    if(Object.hasOwn(manifest,'custody')){
      if(JSON.parse(env.APEX_WITNESS_PROFILE).authority!==2||!manifest.probeHistory)return false;
      requireNativeBaseline(seed);
      custodyDigest=await reviewCustody(env,manifest);
    }else if(env.APEX_PRIVATE_ADMISSION!==undefined)return false;
    if(!Object.entries(seed.manifest).every(([k,v])=>same(manifest[k],v)))return false;
  }catch{return false;}
  const {storage}=ctx,{kv,sql}=storage;
  // Only the private installer may run, never from an alarm handler.
  // Like the observer, check alarms before the synchronous transaction.
  // Recheck proof freshness and the full store after this last await.
  if(typeof storage.getAlarm!=='function'||await storage.getAlarm()!==null)return false;
  return storage.transactionSync(()=>{
    const now=clock(),proof=check(now);
    if(!proof||now<start||!Array.isArray(manifest.ordinaryCheckpoint?.records))return false;
    if(!kv.list({limit:1})[Symbol.iterator]().next().done)return false;
    if(sql.exec("SELECT name FROM sqlite_schema WHERE type <> 'table' OR name NOT IN ('_cf_KV','_cf_METADATA') LIMIT 1").toArray().length)return false;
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
      ...(custodyDigest?{custodyDigest}:{}),
      entries:[{nonce:proof.nonce,until:proof.until}]});
    kv.put('apex-auth-v1',{lastNow:now,entries:[]});
    kv.put('actions-wakes-v1',{last:Math.floor(now/1000),entries:[]});
    kv.put('apex-v1',state);
    return true;
  });
}
