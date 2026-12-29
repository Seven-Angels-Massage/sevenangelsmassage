// Operator-side only. Create one role per independent signing context.
// The caller must approve these exact bytes after reviewing the evidence.
// No RPC endpoint, secret export, key loading or provider access.
import {signedBytes,sha256} from './operator_handoff.mjs';
const bytes=new TextEncoder();
const hex=buf=>Array.from(new Uint8Array(buf),b=>b.toString(16).padStart(2,'0')).join('');

export async function operatorSigner(role,handle,publicPin){
  if(!['approval','verification'].includes(role)||handle?.type!=='private'||handle.extractable||
     handle.algorithm.name!=='Ed25519'||!handle.usages.includes('sign')||
     typeof publicPin!=='string'||!/^[0-9a-f]{64}$/.test(publicPin))throw Error('invalid operator signer');
  const key=await crypto.subtle.importKey('raw',Uint8Array.from(publicPin.match(/../g),b=>parseInt(b,16)),
    'Ed25519',false,['verify']);
  return async (body,context)=>{
    if(typeof body!=='string'||bytes.encode(body).length>96*1024)throw Error('invalid operator body');
    const data=bytes.encode(signedBytes(role,await sha256(body),context));
    const sig=await crypto.subtle.sign('Ed25519',handle,data);
    if(!await crypto.subtle.verify('Ed25519',key,sig,data))throw Error('operator key mismatch');
    return hex(sig);
  };
}
