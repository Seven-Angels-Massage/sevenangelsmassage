// Private, non-installing release review. Supply the exact UTF-8 Git blobs,
// a warm_checkpoint.validated payload and independent provider readbacks.
// No network, signing, permit consumption or storage mutations.
import {blobSha,check,encode,same} from './native_inventory.mjs';
import {prepareBaseline,requireNativeBaseline} from './initial_baseline.mjs';
import {reviewedPin,reviewedRecoveryGrant} from './recovery_binding.mjs';
import {verifyFirstEnrollment,sha256,snapshot} from './operator_handoff.mjs';
import {importedMinutes} from './routine_store.mjs';

export async function reviewSnapshot({input,ordinaryFile,recoveryFile}){
  const data=structuredClone(input);
  const {A,AAAA,bunny,alerts}=data.payload;
  for(const queue of [A.pending,bunny.pending,alerts])check(Array.isArray(queue)&&queue.length===0);
  check(A.alert===null&&(!Object.hasOwn(AAAA,'pending')||same(AAAA.pending,[])));
  const bytes=encode(data.saved);
  check(bytes.length<=98304&&ordinaryFile===bytes&&recoveryFile===bytes);
  const seed=await prepareBaseline(data);
  requireNativeBaseline(seed);
  const blob=await blobSha(new TextEncoder().encode(bytes));
  return {blob,manifest:seed.manifest,installed:false};
}

// The existing two-role envelope binds both the provider seed and the exact
// minute ledger. A successful report is informational, never an install input.
// The installer independently checks custody, regional proof and replay state.
export async function reviewSignedSnapshot({env,envelope,manifest,input,ordinaryFile,recoveryFile,clock=Date.now}){
  const start=clock();
  const m=structuredClone(manifest),data=structuredClone(input),signed=structuredClone(envelope);
  check(env.APEX_PRIVATE_ADMISSION==='disabled'&&env.APEX_RECOVERY_ROLE==='enrollment'&&
    env.APEX_RECOVERY_KEY_PIN===reviewedPin('enrollment')&&m.custody?.accounts&&
    env.APEX_PRIVATE_BROKER.idFromName('sam-apex-private-v1').toString()===m.objectId&&
    m.grants.recovery===await reviewedRecoveryGrant('enrollment',reviewedPin('enrollment')));
  const verify=await verifyFirstEnrollment(signed,env,m);
  check(verify?.(start));
  const result=await reviewSnapshot({input:data,ordinaryFile,recoveryFile});
  for(const [k,v] of Object.entries(result.manifest))check(same(m[k],v));
  const manifestDigest=await sha256(snapshot(m));
  const end=clock(),proof=verify(end);
  check(end>=start&&proof&&end>=proof.drained&&end-proof.drained<=30000&&
    Math.floor(end/60000)===Math.floor(m.probeHistory.at/60000));
  const minutes=importedMinutes(m.probeHistory,data.payload.bunny.probe_minutes,proof.drained,end);
  check(minutes&&env.APEX_PRIVATE_ADMISSION==='disabled');
  return {blob:result.blob,manifestDigest,buckets:Object.keys(m.probeHistory.minutes).length,
    reserved:Object.values(minutes).reduce((sum,n)=>sum+n,0),admission:'disabled',installed:false};
}

// Planning only. Checkpoints overlap, so summing the files double-counts
// reservations. A missing minute is unknown. Never emit an importable ledger.
export function reservationFloor(samples,at){
  check(Number.isSafeInteger(at)&&at>0&&Array.isArray(samples)&&samples.length>0);
  const end=Math.floor(at/60000),peak=new Map();
  for(const {checked_at,probe_minutes} of samples){
    const observed=Date.parse(checked_at);
    check(typeof checked_at==='string'&&Number.isFinite(observed)&&observed<=at&&
      probe_minutes&&typeof probe_minutes==='object'&&!Array.isArray(probe_minutes));
    for(const [k,n] of Object.entries(probe_minutes)){
      const minute=Number(k);
      check(/^(0|[1-9][0-9]{0,9})$/.test(k)&&minute<=Math.floor(observed/60000)&&
        Number.isSafeInteger(n)&&n>0&&n<=250);
      if(minute>=end-63)peak.set(minute,Math.max(peak.get(minute)??0,n));
    }
  }
  const minimum=[...peak.values()].reduce((sum,n)=>sum+n,0);
  return {minimum,observed:peak.size,unknown:64-peak.size,overLimit:minimum>250,canImport:false};
}
