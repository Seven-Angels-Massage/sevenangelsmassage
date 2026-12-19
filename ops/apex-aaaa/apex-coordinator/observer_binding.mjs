// Operator-only assembly for an isolated observer. Expose only observe and
// attest over a private binding. No HTTP handler or provider adapter fallback.
import {regionalResolver} from './regional_observer.mjs';
import {managedReader} from './managed_reader.mjs';
import {asyncObserver} from './async_observer.mjs';
import {check} from './native_inventory.mjs';
import {privateWitness} from './private_witness.mjs';

async function load(data,algorithm){
  check(typeof data==='string'&&data.length<=512&&/^[A-Za-z0-9+/]+=*$/.test(data));
  const raw=Uint8Array.from(atob(data),c=>c.charCodeAt(0));
  try{return await crypto.subtle.importKey('pkcs8',raw,algorithm,false,['sign']);}
  finally{raw.fill(0);}
}
export async function isolatedObserver({env,storage,read,managed,clock=Date.now,send=fetch}){
  const config=JSON.parse(env.APEX_WITNESS_PROFILE);
  check(env.APEX_OBSERVER_PUBLIC_KEY===config.observer&&
    ['APEX_REQUEST_SIGNING_PKCS8','SAM_WITNESS_PKCS8','APEX_PRIVATE_CLOUDFLARE','APEX_PRIVATE_DESEC',
     'APEX_PRIVATE_RECOVERY','APEX_RECOVERY_SERVICE','SAM_RECOVERY_PKCS8','APEX_ADMISSION_ACTIONS_KEY','APEX_ADMISSION_NORTHFLANK_KEY',
     'APEX_ACTIONS_WAKE_KEY','APEX_PRIVATE_CHAT','APEX_PRIVATE_HEARTBEAT'].every(n=>env[n]===undefined));
  // A pinned observer cannot attest a caller-supplied discovery adapter.
  // Empty readers are used only for profile attestation and preparation.
  if(config.deployment){
    check(!read||Object.keys(read).length===0);
    // Preserve the pinned deployment identity. The visibility reader
    // has no RPC on the eligibility path, including during enrollment.
    regionalResolver(env,config.deployment,clock);
    read=managed?managedReader(managed):Object.freeze({});
  }else{
    check(env.APEX_REGIONAL_STORE===undefined);
    if(managed)read=managedReader(managed);
  }
  if(managed)check(config.authority===2);
  const pins={observer:config.observer,broker:env.APEX_REQUEST_PUBLIC_KEY,audit:env.APEX_AUDIT_PUBLIC_KEY};
  check(!Object.values(pins).includes(config.witness));
  const key=await load(env.SAM_OBSERVER_PKCS8,'Ed25519');
  const identityKey=await load(env.SAM_WIF_PKCS8,{name:'ECDSA',namedCurve:'P-256'});
  const witness=await privateWitness({config,key,identityKey,clock,send,diagnostics:storage.kv});
  return asyncObserver({storage,key,pins,read,witness,clock});
}
