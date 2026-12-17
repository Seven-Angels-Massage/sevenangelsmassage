// Offline/private issuer adapter only. No fetch handler, timer, registration
// code, secret export, controller binding or automatic retry. The trusted
// caller supplies a fresh, independently reviewed public manifest.
import {Buffer} from 'node:buffer';
import {app,installation,repository,owner} from './recovery_binding.mjs';
import {check,exact} from './native_inventory.mjs';
import {qualifyImportedRecovery} from './recovery_import.mjs';

const claim='vault-read-trial-v1';
const origin='https://sam-apex-recovery-intake.sevenangelsmassage.workers.dev';
export async function qualifySealedRecovery(db,env,review){
  let raw,plain;
  try{
    const r=structuredClone(review), now=Date.now();
    check(exact(r,['app','installation','repository','fingerprint','blob','from','until'])&&
      r.app===app&&r.installation===installation&&r.repository===repository&&
      Number.isSafeInteger(r.from)&&Number.isSafeInteger(r.until)&&
      r.from<=now&&now<r.until&&r.until-r.from<=300000&&
      env.MODE==='read-trial'&&env.ORIGIN===origin&&/^[0-9a-f]{64}$/.test(env.AUD)&&
      typeof r.fingerprint==='string'&&/^[A-Za-z0-9+/]{43}=$/.test(r.fingerprint)&&
      typeof r.blob==='string'&&/^[a-f0-9]{40}$/.test(r.blob)&&!/^0+$/.test(r.blob));
    // This is a one-shot attempt, including on restart or uncertain response.
    // Never update or delete the original status or vault rows.
    const row=await db.transaction(async tx=>{
      const status=await tx.get('status'),row=await tx.get('vault');
      check(await tx.get(claim)===undefined&&status?.phase==='sealed'&&
        status.id===app&&status.pin===r.fingerprint&&row?.metadata?.id===app&&
        row.metadata.owner===owner&&row.metadata.pin===r.fingerprint&&
        row.iv?.byteLength===12&&row.data?.byteLength<=8208);
      await tx.put(claim,{state:'claimed',at:now});
      return row;
    });
    raw=Uint8Array.from(atob(env.WRAP),c=>c.charCodeAt(0));
    check(raw.length===32);
    const wrapping=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
    raw.fill(0);
    const additionalData=new TextEncoder().encode(JSON.stringify(['vault',origin,env.AUD,row.metadata]));
    plain=Buffer.from(await crypto.subtle.decrypt({name:'AES-GCM',iv:row.iv,additionalData},wrapping,row.data));
    const t=Date.now();
    check(t>=now&&t<r.until);
    const result=await qualifyImportedRecovery(plain,{app,installation,repository,
        fingerprint:r.fingerprint,blob:r.blob},{from:t,until:r.until});
    check(Date.now()>=t&&Date.now()<r.until);
    await db.put(claim,{state:'verified',at:now,receipt:result});
    return result;
  }catch{
    throw Error('Sealed recovery review held');
  }finally{raw?.fill(0);plain?.fill(0);}
}
