// Operator-host library only. One role per private store and deployment.
// The installer is never an RPC method. No fallback to an exportable key.
// The store must support atomic create-if-empty and CryptoKey persistence.
import {accountReview} from './account_review.mjs';
import {evidenceVerifier} from './account_approval.mjs';
import {check,exact} from './native_inventory.mjs';
const name='sam-operator-key-v1';
const bytes=new TextEncoder();
const raw=s=>Uint8Array.from(s.match(/../g),x=>parseInt(x,16));
const pin=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)&&!/^0+$/.test(s);

async function open(storage,role,objectId,expected){
  check(['approval','verification'].includes(role)&&pin(objectId)&&pin(expected));
  const row=await storage.get(name);
  check(exact(row,['role','objectId','pin','handle'])&&row.role===role&&row.objectId===objectId&&row.pin===expected);
  const k=row.handle;
  check(k instanceof CryptoKey&&k.type==='private'&&!k.extractable&&k.algorithm.name==='Ed25519'&&
    k.usages.length===1&&k.usages[0]==='sign');
  const peer=await crypto.subtle.importKey('raw',raw(expected),'Ed25519',false,['verify']);
  const data=bytes.encode(['sam-apex-operator-custody-v1',role,objectId,crypto.randomUUID()].join('\n'));
  check(await crypto.subtle.verify('Ed25519',peer,await crypto.subtle.sign('Ed25519',k,data),data));
  return k;
}
export async function installRole(storage,role,objectId){
  check(['approval','verification'].includes(role)&&pin(objectId));
  const pair=await crypto.subtle.generateKey('Ed25519',false,['sign','verify']);
  const pub=await crypto.subtle.exportKey('raw',pair.publicKey);
  const expected=Array.from(new Uint8Array(pub),v=>v.toString(16).padStart(2,'0')).join('');
  await storage.transaction(async txn=>{
    check((await txn.list({limit:1})).size===0&&(await txn.getAlarm())===null);
    await txn.put(name,{role,objectId,pin:expected,handle:pair.privateKey});
  });
  await open(storage,role,objectId,expected);
  return expected;
}
// Reopen uses an independently pinned public key. Only the protocol-specific
// entry point is returned. Never accept settings or transports from a caller.
export async function ownerSession(storage,settings,{review,observe,deliver,clock}){
  const cfg=structuredClone(settings);
  const handle=await open(storage,'approval',cfg.objectId,cfg.pin);
  return accountReview(cfg,{handle,review,observe,deliver,clock});
}
export async function verificationSession(storage,settings,{review,clock}){
  const cfg=structuredClone(settings);
  const handle=await open(storage,'verification',cfg.objectId,cfg.pin);
  return evidenceVerifier(cfg,{handle,review,clock});
}
