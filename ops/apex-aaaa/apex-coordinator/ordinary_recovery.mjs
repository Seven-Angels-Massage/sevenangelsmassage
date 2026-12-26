import {recordTerminal,terminal} from './terminal_receipt.mjs';
// Wrap the private issuer inside the Vault. Only the functions below
// are bound to the broker. No general replacement or signing RPC.
import {blobSha,check,digest,encode,exact,recovery,same} from './native_inventory.mjs';
import {path} from './recovery_binding.mjs';
const bytes=new TextEncoder();
export async function validatePrior(prior){
  check(Array.isArray(prior)&&prior.length===2&&
    await blobSha(bytes.encode(encode(recovery(prior[0]))))===prior[1]);
  return digest(prior[0]);
}
export function ordinaryVault({role,issuer,consume,storage}){
  check(typeof storage?.transactionSync==='function'&&typeof storage.kv?.put==='function'&&typeof storage.kv.get==='function');
  check(['enrollment','rollback'].includes(role)&&typeof consume==='function'&&
    ['identify','read','replace'].every(k=>typeof issuer?.[k]==='function'));
  return Object.freeze({
    identify:()=>issuer.identify(),
    read:grant=>issuer.read(grant),
    async terminal(input){
      const q=structuredClone(input);
      check(q.claim.stage==='recovery');
      return terminal(storage,role,await issuer.identify(),q);
    },
    async replaceClaim(input){
      const msg=structuredClone(input);
      check(exact(msg,['grant','role','claim','prior','target']));
      const {grant,claim,prior,target}=msg;
      check(role===msg.role&&grant===await issuer.identify()&&
        exact(claim,['stage','epoch','actor','source','target'])&&claim.stage==='recovery'&&
        ['actions','northflank'].includes(claim.actor)&&Number.isSafeInteger(claim.epoch)&&claim.epoch>0&&
        await digest(recovery(target))===claim.target&&!target.retired.length);
      await validatePrior(prior);
      const data=encode(target),expected=await blobSha(bytes.encode(data)),seal=await digest(msg);
      check(data.length<=98304&&prior[1]!==expected);
      check(await consume(seal,structuredClone(claim))===true);
      const r=await issuer.replace(grant,{sha:prior[1],content:btoa(data)},{seal,claim});
      check(r.content?.path===path&&r.content.sha===expected);
      return recordTerminal(storage,msg,{seal,receipt:await digest({seal,path,sha:expected})},r.settle);
    }
  });
}
export async function submitRecovery(vault,permits,role,grant,claim,prior,target){
  const msg=structuredClone({role,grant,claim,prior,target}),seal=await permits.arm(msg);
  const result=await vault.replaceClaim(structuredClone(msg));
  const sha=await blobSha(bytes.encode(encode(target)));
  check(permits.spent(seal,msg.claim)&&same(result,{seal,receipt:await digest({seal,path,sha})}));
  return result;
}
