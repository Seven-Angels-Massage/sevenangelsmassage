import {check,exact} from './native_inventory.mjs';
const name='sam-wrapped-operator-v1';
const valid=(role,id)=>['approval','verification'].includes(role)&&typeof id==='string'&&/^[a-f0-9]{64}$/.test(id)&&!/^0+$/.test(id);
const bytes=new TextEncoder();
const aad=(role,id,pin)=>bytes.encode([name,role,id,pin].join('\n'));
const validKey=(key,usage)=>key instanceof CryptoKey&&key.type==='secret'&&
  key.algorithm.name==='AES-GCM'&&key.algorithm.length===256&&!key.extractable&&
  key.usages.includes(usage)&&key.usages.every(v=>v==='wrapKey'||v==='unwrapKey');

// Only the installer needs a transiently extractable key.
async function seal(role,id,kek){
  const pair=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
  const pub=await crypto.subtle.exportKey('raw',pair.publicKey);
  const pin=Array.from(new Uint8Array(pub),v=>v.toString(16).padStart(2,'0')).join('');
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const data=await crypto.subtle.wrapKey('pkcs8',pair.privateKey,kek,{name:'AES-GCM',iv,additionalData:aad(role,id,pin)});
  return {role,id,pin,iv,data};
}
export async function installWrapped(storage,role,id,kek){
  check(valid(role,id)&&validKey(kek,'wrapKey')&&validKey(kek,'unwrapKey'));
  const row=await seal(role,id,kek);
  await storage.transaction(async tx=>{
    check((await tx.list({limit:1})).size===0&&await tx.getAlarm()===null);
    await tx.put(name,row);
  });
  // Issue the public pin only after a persisted read and signing challenge.
  await openWrapped(storage,role,id,row.pin,kek);
  return row.pin;
}
export async function openWrapped(storage,role,id,pin,kek){
  check(valid(role,id)&&typeof pin==='string'&&/^[a-f0-9]{64}$/.test(pin)&&
    validKey(kek,'unwrapKey'));
  const row=await storage.get(name);
  check(exact(row,['role','id','pin','iv','data'])&&row.role===role&&row.id===id&&row.pin===pin&&
    row.iv instanceof Uint8Array&&row.iv.length===12&&row.data instanceof ArrayBuffer&&row.data.byteLength<=256);
  const key=await crypto.subtle.unwrapKey('pkcs8',row.data,kek,{name:'AES-GCM',iv:row.iv,additionalData:aad(role,id,pin)},
    'Ed25519',false,['sign']);
  const peer=await crypto.subtle.importKey('raw',Uint8Array.from(pin.match(/../g),b=>parseInt(b,16)),'Ed25519',false,['verify']);
  const challenge=bytes.encode(name+'\n'+crypto.randomUUID());
  check(!key.extractable&&await crypto.subtle.verify('Ed25519',peer,await crypto.subtle.sign('Ed25519',key,challenge),challenge));
  return key;
}

// Host-side only. Never export these as RPC methods. Keep each wrapping
// key in a separate trusted host binding, outside the object and its backups.
import {accountReview} from './account_review.mjs';
import {evidenceVerifier} from './account_approval.mjs';
export async function wrappedOwnerSession(storage,settings,{kek,review,observe,deliver,clock}){
  const cfg=structuredClone(settings);
  const handle=await openWrapped(storage,'approval',cfg.objectId,cfg.pin,kek);
  return accountReview(cfg,{handle,review,observe,deliver,clock});
}
export async function wrappedVerificationSession(storage,settings,{kek,review,clock}){
  const cfg=structuredClone(settings);
  const handle=await openWrapped(storage,'verification',cfg.objectId,cfg.pin,kek);
  return evidenceVerifier(cfg,{handle,review,clock});
}
