// Private coordinator only. Bind each input to its own authenticated service
// channel. No signing keys, DNS access, browser endpoint or retry. Broker
// must still verify both signatures, freshness and state in its transaction.
import {sha256} from './operator_handoff.mjs';
import {exact} from './native_inventory.mjs';

export async function pairApprovals(body,submit,clock=Date.now){
  if(typeof body!=='string'||body.length>96*1024||typeof submit!=='function')throw Error('pair held');
  const {stamp}=JSON.parse(body),digest=await sha256(body),envelope={body};
  let last=clock(),closed=false;
  function receive(role){
    return async proof=>{
      if(closed)return false;
      closed=true;
      const now=clock();
      if(![stamp,last,now].every(Number.isSafeInteger)||now<last||last<stamp||now-stamp>30000||
        Object.hasOwn(envelope,role)||!exact(proof,['role','digest','signature'])||
        proof.role!==role||proof.digest!==digest||typeof proof.signature!=='string'||
        !/^[a-f0-9]{128}$/.test(proof.signature))return false;
      last=now;
      envelope[role]=proof.signature;
      if(!envelope.approval||!envelope.verification){closed=false;return true;}
      if(envelope.approval===envelope.verification)return false;
      return await submit(Object.freeze(envelope))===true;
    };
  }
  return Object.freeze({approval:receive('approval'),verification:receive('verification')});
}
