// Installer-only rehearsal. Never pass an activation capability, signer,
// provider token or full environment here. No broker state or plans are saved.
import {blobSha,check,digest,encode,exact,inventory,same,types} from './native_inventory.mjs';
import {prepareBaseline,requireNativeBaseline} from './initial_baseline.mjs';
import {path,isolatedRecoveryGrant} from './recovery_binding.mjs';
import {verifyObservation} from './signed_observer.mjs';
import {witnessProfile} from './private_witness.mjs';

const hex=data=>Array.from(data,x=>x.toString(16).padStart(2,'0')).join('');

// The caller supplies the validated managed payload, independent review pins,
// a one-use privateRecoveryReader, and the authenticated observer channel.
// The observer independently reads the same staged context at both ends.
export async function reviewPrivateBaseline({input,pins,reader,observer,readControls,owner='actions',recoveryRole,clock=Date.now}){
  try{
    const start=clock();
    let last=start;
    function current(){
      const t=clock();
      check(Number.isSafeInteger(t)&&t>=last&&t-start<30000);
      return last=t;
    }
    const data=structuredClone(input),review=structuredClone(pins);
    check(exact(review,['admission','baseline','blob','recoveryPin','profile','epoch','generation'])&&
      ['actions','northflank'].includes(owner)&&review.admission==='disabled'&&review.profile.authority===2&&
      [start,review.epoch,review.generation].every(v=>Number.isSafeInteger(v)&&v>0)&&
      observer.pin===review.profile.observer&&data.control['4'].mode==='START');
    const profile=await witnessProfile(review.profile);
    const seed=await prepareBaseline(data);
    requireNativeBaseline(seed);
    check(await digest(seed.manifest)===review.baseline);
    const content=encode(data.saved);
    check(content.length<=98304&&await blobSha(new TextEncoder().encode(content))===review.blob);
    // The private installer supplies the role. Never trust a role in a request.
    const grant=await isolatedRecoveryGrant({APEX_RECOVERY_ROLE:recoveryRole,
      APEX_RECOVERY_KEY_PIN:review.recoveryPin,APEX_PRIVATE_ADMISSION:review.admission});
    check(same(await readControls(),data.control)&&await reader.identify()===grant);
    current();
    const sample=inventory(data.cloudflare),initial=seed.sets;
    async function observe(){
      const q={nonce:hex(crypto.getRandomValues(new Uint8Array(32))),at:current(),owner,
        epoch:review.epoch,generation:review.generation,checkpoint:await digest(seed.payload),
        control:await digest(['4','25','32'].map(k=>[k,data.control[k]])),
        source:await digest(sample),initial:await digest(initial),scope:'4'};
      const response=await observer.exchange(structuredClone(q),()=>false,initial,sample);
      const result=await verifyObservation(review.profile.observer,q,response,current());
      check(result.witnessProfile===profile&&result.sourceReady===true&&exact(result.desired,types));
      for(const k of types){
        const expected=seed.payload[k].desec_managed;
        check(same(result.desired[k],expected)&&expected.every(ip=>same(result.verified[ip],
          {issue:'4',dns:true,https:true,redirect:true,quarantined:false})));
      }
      if(review.profile.deployment)check(typeof result.replica==='string'&&
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(result.replica));
      return {response,replica:result.replica};
    }
    // Challenge two instances concurrently before spending the single
    // recovery read. Never retry for a more favorable placement or answer.
    let preflight;
    if(review.profile.deployment){
      const probes=await Promise.allSettled([observe(),observe()]);
      check(probes.every(p=>p.status==='fulfilled')&&probes[0].value.replica!==probes[1].value.replica);
      preflight=await digest(probes.map(p=>p.value.response));
      check(same(await readControls(),data.control));
      current();
    }
    // The private reader returns only after revocation and denial are verified.
    // Sequence this before the witness to keep the signed result fresh.
    const file=await reader.read(grant);
    check(exact(file,['type','path','encoding','content','sha'])&&file.type==='file'&&
      file.path===path&&file.encoding==='base64'&&file.sha===review.blob&&file.content===btoa(content));
    const {response}=await observe();
    check(same(await readControls(),data.control));
    const proof=await digest(preflight?{preflight,response}:response);
    const finished=current();
    return Object.freeze({baseline:review.baseline,proof,finished,admission:'disabled',installed:false});
  }catch{throw Error('Private baseline review held');}
}
