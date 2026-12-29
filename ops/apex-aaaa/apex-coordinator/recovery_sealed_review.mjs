// Offline/private issuer adapter only. No fetch handler, timer, registration
// code, secret export, controller binding or automatic retry. The trusted
// caller supplies a fresh, independently reviewed public manifest.
import {Buffer} from 'node:buffer';
import {app,installation,repository,owner,recoveryGrant} from './recovery_binding.mjs';
import {check,exact} from './native_inventory.mjs';
import {qualifyImportedRecovery,importedReader} from './recovery_import.mjs';

const stageKey='vault-private-read-v1';
const origin='https://sam-apex-recovery-intake.sevenangelsmassage.workers.dev';
export function qualifySealedRecovery(db,env,review){
  return openVault(db,env,review,false);
}

function validateReview(r,env,staging,now){
  check(exact(r,['app','installation','repository','fingerprint','blob','from','until'])&&
    r.app===app&&r.installation===installation&&r.repository===repository&&
    Number.isSafeInteger(r.from)&&Number.isSafeInteger(r.until)&&
    r.from<=now&&now<r.until&&r.until-r.from<=300000&&
    env.MODE===(staging?'private-read':'read-trial')&&env.ORIGIN===origin&&/^[0-9a-f]{64}$/.test(env.AUD)&&
    typeof r.fingerprint==='string'&&/^[A-Za-z0-9+/]{43}=$/.test(r.fingerprint)&&
    typeof r.blob==='string'&&/^[a-f0-9]{40}$/.test(r.blob)&&!/^0+$/.test(r.blob));
}
async function validatedRow(tx,r,staging,claim){
  const status=await tx.get('status'),row=await tx.get('vault');
  const previous=await tx.get(claim);
  if(staging){
    const trial=await tx.get('vault-read-trial-v2');
    const expected=[['installation',200],['issue',201],['scope',200],['file',200],['retire',204],['denial',401]];
    check(trial?.state==='verified'&&trial.receipt?.repository===repository&&
      trial.receipt.contents==='read'&&trial.receipt.cycles===2&&
      trial.receipt.sha===r.blob&&Number.isSafeInteger(trial.at)&&trial.at<r.from&&
      Array.isArray(trial.checks)&&trial.checks.length===12&&trial.checks.every((v,i)=>
        v.phase===expected[i%6][0]&&v.status===expected[i%6][1]));
    check(previous===undefined||(previous.state==='retired'&&previous.at<r.from));
  }else check(previous===undefined);
  check(status?.phase==='sealed'&&
    status.id===app&&status.pin===r.fingerprint&&row?.metadata?.id===app&&
    row.metadata.owner===owner&&row.metadata.pin===r.fingerprint&&
    row.iv?.byteLength===12&&row.data?.byteLength<=8208);
  return row;
}

async function openVault(db,env,review,staging){
  const claim=staging?stageKey:'vault-read-trial-v1';
  let raw,plain;
  try{
    const r=structuredClone(review), now=Date.now();
    validateReview(r,env,staging,now);
    // This is a one-shot attempt, including on restart or uncertain response.
    // Never update or delete the original status or vault rows.
    const row=await db.transaction(async tx=>{
      const row=await validatedRow(tx,r,staging,claim);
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
    if(staging){
      const service=await importedReader(plain,{app,installation,repository,
        fingerprint:r.fingerprint,blob:r.blob},r.until);
      let file;
      try{
        file=await service.rpc.read(await service.rpc.identify());
        check(file.sha===r.blob);
      }finally{await service.close();}
      const end=Date.now();
      check(end>=t&&end<r.until);
      await db.put(claim,{state:'retired',at:end});
      return file;
    }
    const result=await qualifyImportedRecovery(plain,{app,installation,repository,
        fingerprint:r.fingerprint,blob:r.blob},{from:t,until:r.until});
    check(Date.now()>=t&&Date.now()<r.until);
    await db.put(claim,{state:'verified',at:now,receipt:result});
    return result;
  }catch{
    throw Error('Sealed recovery review held');
  }finally{raw?.fill(0);plain?.fill(0);}
}

// Construct inside the existing private storage host from an installer-pinned
// review. Only these three methods cross the private recovery binding. A new
// read needs fresh approval. An unresolved claim stays locked across restarts.
export async function privateRecoveryReader(db,env,review){
  const r=structuredClone(review);
  check(env.MODE==='private-read'&&typeof r.fingerprint==='string'&&
    /^[A-Za-z0-9+/]{43}=$/.test(r.fingerprint));
  const pin=Buffer.from(r.fingerprint,'base64');
  check(pin.length===32&&pin.toString('base64')===r.fingerprint);
  const grant=await recoveryGrant(pin.toString('hex'));
  let spent=false;
  function ready(){
    const now=Date.now();
    check(!spent&&now>=r.from&&now<r.until&&r.until-r.from<=300000);
  }
  return Object.freeze({
    async identify(){
      ready();validateReview(r,env,true,Date.now());
      await db.transaction(async tx=>{await validatedRow(tx,r,true,stageKey);});
      ready();return grant;
    },
    async read(id){
      ready();check(id===grant);spent=true;
      return openVault(db,env,r,true);
    },
    async replace(){throw Error('Recovery writes disabled');}
  });
}
