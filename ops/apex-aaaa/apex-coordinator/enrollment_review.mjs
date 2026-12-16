// Private operator preparation only. No signing, storage writes or installation.
// Input payload must first pass the existing warm_checkpoint.validated import.
import {prepareBaseline} from './initial_baseline.mjs';
import {prepareCustody,reviewCustody} from './native_custody.mjs';
import {importedMinutes} from './routine_store.mjs';
import {snapshot,sha256} from './operator_handoff.mjs';
import {check,exact,same,types} from './native_inventory.mjs';
export async function enrollmentReview({env,input,objectId,oldGrants,probeHistory,drained,clock=Date.now}){
  const now=clock(),stages=['cloudflare','desec','recovery'];
  check(env.APEX_PRIVATE_ADMISSION==='disabled'&&JSON.parse(env.APEX_WITNESS_PROFILE).authority===2&&
    typeof objectId==='string'&&/^[a-f0-9]{64}$/.test(objectId)&&!/^0+$/.test(objectId)&&
    env.APEX_PRIVATE_BROKER.idFromName('sam-apex-private-v1').toString()===objectId&&exact(oldGrants,stages));
  const seed=await prepareBaseline(input);
  const {grants,custody}=await prepareCustody(env);
  check(new Set([...Object.values(grants),...Object.values(oldGrants)]).size===6);
  for(const k of types){
    const saved=seed.payload[k],managed=saved.desec_managed??[];
    check(same(saved.providers.cloudflare,managed)&&same(saved.providers.desec,seed.sets[k]?.records??[])&&
      (input.control['4'].mode==='START'?managed.length>0:managed.length===0));
    if(input.control['25'].mode==='START')check(seed.payload.bunny.reported_publication[k]?.length>0);
  }
  const history=importedMinutes(probeHistory,seed.payload.bunny.probe_minutes,drained,now);
  check(history&&now>=drained&&now-drained<=30000);
  const manifest=structuredClone({...seed.manifest,objectId,oldGrants,grants,custody,probeHistory});
  await reviewCustody(env,manifest);
  const manifestDigest=await sha256(snapshot(manifest));
  const end=clock();
  check(end>=now&&end-drained<=30000&&Math.floor(end/60000)===Math.floor(probeHistory.at/60000));
  // Return the digest only. Independent approval, revocation and settlement
  // evidence are required separately by the one-shot installer.
  return {manifestDigest,owner:'actions',reserved:Object.values(history).reduce((a,b)=>a+b,0),
    admission:'disabled',installed:false};
}
