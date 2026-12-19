// Synthetic tests ONLY. Production signers must never share a process.
import {operatorSigner} from './operator_signer.mjs';
async function temporary(role){
  const pair=await crypto.subtle.generateKey('Ed25519',false,['sign','verify']);
  const raw=await crypto.subtle.exportKey('raw',pair.publicKey);
  const pin=Array.from(new Uint8Array(raw),b=>b.toString(16).padStart(2,'0')).join('');
  return {pin,sign:await operatorSigner(role,pair.privateKey,pin)};
}
export async function temporaryOperators(){
  const [a,v]=await Promise.all([temporary('approval'),temporary('verification')]);
  return {pins:{APEX_OPERATOR_APPROVAL_PUBLIC_KEY:a.pin,APEX_OPERATOR_VERIFIER_PUBLIC_KEY:v.pin},
    async sign(body,context){
      const [approval,verification]=await Promise.all([a.sign(body,context),v.sign(body,context)]);
      return {body,approval,verification};
    }};
}
