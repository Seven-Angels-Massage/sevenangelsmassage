// Installer-only rehearsal. Never pass an activation capability, signer,
// provider token or full environment here. No broker state or plans are saved.
import {blobSha,check,digest,encode,exact,inventory,same,types} from './native_inventory.mjs';
import {prepareBaseline,requireNativeBaseline} from './initial_baseline.mjs';
import {path,recoveryGrant} from './recovery_binding.mjs';
import {verifyObservation} from './signed_observer.mjs';
import {witnessProfile} from './private_witness.mjs';

const hex=data=>Array.from(data,x=>x.toString(16).padStart(2,'0')).join('');

// The caller supplies the validated managed payload, independent review pins,
// a one-use privateRecoveryReader, and the authenticated observer channel.
// The observer independently reads the same staged context at both ends.
export async function reviewPrivateBaseline({input,pins,reader,observer,readControls,clock=Date.now}){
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
      review.admission==='disabled'&&review.profile.authority===2&&
      [start,review.epoch,review.generation].every(v=>Number.isSafeInteger(v)&&v>0)&&
      observer.pin===review.profile.observer&&data.control['4'].mode==='START');
    const profile=await witnessProfile(review.profile);
    const seed=await prepareBaseline(data);
    requireNativeBaseline(seed);
    check(await digest(seed.manifest)===review.baseline);
    const content=encode(data.saved);
    check(content.length<=98304&&await blobSha(new TextEncoder().encode(content))===review.blob);
    const grant=await recoveryGrant(review.recoveryPin);
    check(same(await readControls(),data.control)&&await reader.identify()===grant);
    current();
    // The private reader returns only after revocation and denial are verified.
    // Sequence this before the witness to keep the signed result fresh.
    const file=await reader.read(grant);
    check(exact(file,['type','path','encoding','content','sha'])&&file.type==='file'&&
      file.path===path&&file.encoding==='base64'&&file.sha===review.blob&&file.content===btoa(content));
    const sample=inventory(data.cloudflare),initial=seed.sets;
    const q={nonce:hex(crypto.getRandomValues(new Uint8Array(32))),at:current(),owner:'actions',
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
    check(same(await readControls(),data.control));
    const proof=await digest(response);
    const finished=current();
    return Object.freeze({baseline:review.baseline,proof,finished,admission:'disabled',installed:false});
  }catch{throw Error('Private baseline review held');}
}
