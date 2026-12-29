// Private coordinator, separate from both key holders and from the broker.
// The owner sends only its proof. Body and verifier are independently bound
// here. The broker must still authorize the operation in its own transaction.
import {accountContext,sha256,signedBytes} from './operator_handoff.mjs';
import {check,exact} from './native_inventory.mjs';
import {pairApprovals} from './account_pair.mjs';

const raw=value=>Uint8Array.from(value.match(/../g),b=>parseInt(b,16));
const enc=new TextEncoder();
const fields=['APEX_OPERATOR_OBJECT_ID','APEX_REVIEWED_REVISION',
  'APEX_OPERATOR_ACCESS_BINDING','APEX_OPERATOR_EVIDENCE_BINDING',
  'APEX_OPERATOR_APPROVAL_PUBLIC_KEY','APEX_OPERATOR_VERIFIER_PUBLIC_KEY'];

async function validate(proof,role,pin,digest,context){
  check(exact(proof,['role','digest','signature'])&&proof.role===role&&proof.digest===digest&&
    typeof proof.signature==='string'&&/^[a-f0-9]{128}$/.test(proof.signature));
  const key=await crypto.subtle.importKey('raw',raw(pin),'Ed25519',false,['verify']);
  check(await crypto.subtle.verify('Ed25519',key,raw(proof.signature),enc.encode(signedBytes(role,digest,context))));
}

export function signingChannel({pins,review,peer,journal,submit,clock=Date.now}){
  check(exact(pins,fields)&&[review,peer?.verify,journal?.transaction,submit,clock].every(v=>typeof v==='function'));
  const ctx=accountContext(pins);
  const owner=pins.APEX_OPERATOR_APPROVAL_PUBLIC_KEY,verifier=pins.APEX_OPERATOR_VERIFIER_PUBLIC_KEY;
  check(owner!==verifier&&[owner,verifier].every(s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)&&!/^0+$/.test(s)));
  return Object.freeze({async deliver(input){
    try{
      const proof=structuredClone(input),body=await review();
      check(typeof body==='string'&&enc.encode(body).length<=96*1024);
      const b=JSON.parse(body),digest=await sha256(body);
      check(JSON.stringify(b)===body&&b.version===1&&b.scope==='apex-a-aaaa-only'&&
        ['enroll-actions','activate','freeze','recover'].includes(b.op)&&
        typeof b.nonce==='string'&&/^[0-9a-f]{32}$/.test(b.nonce)&&Number.isSafeInteger(b.stamp));
      let last=b.stamp;
      function fresh(){
        const now=clock();
        check(Number.isSafeInteger(now)&&now>=last&&now-b.stamp<=30000);
        last=now;
      }
      fresh();
      await validate(proof,'approval',owner,digest,ctx);
      // Retain a consumed nonce even if a service restarts or loses its reply.
      // The journal holds neither the request body nor the signatures.
      const key='apex-approval-v1/'+ctx.objectId+'/'+b.nonce;
      await journal.transaction(async tx=>{
        fresh();check(await tx.get(key)===undefined);
        await tx.put(key,{digest,state:'claimed'});
      });
      fresh();
      const reply=structuredClone(await peer.verify(structuredClone(proof)));
      await validate(reply,'verification',verifier,digest,ctx);
      const pair=await pairApprovals(body,async envelope=>{
        check(await review()===body);
        fresh();
        return await submit(envelope)===true;
      },clock);
      check(await pair.approval(proof)&&await pair.verification(reply));
      await journal.transaction(async tx=>{
        const v=await tx.get(key);
        check(v?.digest===digest&&v.state==='claimed');
        await tx.put(key,{digest,state:'submitted'});
      });
      return true;
    }catch{return false;}
  }});
}
