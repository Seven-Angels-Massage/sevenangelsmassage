// Separate, undeployed production-candidate DO. No external fetch route and
// no public operator method. Do not bind to the shadow or WWW namespace.
import { DurableObject } from 'cloudflare:workers';
import { initialState } from './state.mjs';
import { verify, applyVerified } from './writer_admission.mjs';
export class ApexWriterCoordinator extends DurableObject {
  async writerRequest(envelope) {
    const admitted=await verify(envelope,this.env);
    if(!admitted)return {accepted:false};
    const storage=this.ctx.storage;
    return storage.transactionSync(()=>{
      const current=storage.kv.get('apex-v1')??initialState();
      const old=storage.kv.get('apex-auth-v1')??{lastNow:0,entries:[]};
      const next=applyVerified(current,old,admitted,Date.now());
      if(next.state!==current)storage.kv.put('apex-v1',next.state);
      if(next.nonces!==old)storage.kv.put('apex-auth-v1',next.nonces);
      return {accepted:next.accepted,result:next.result};
    });
  }
}
// Private candidate must stay inaccessible until separate endpoint, trust,
// independent operator admission, provider fencing and settlement approval.
export default {fetch(){return new Response('Not found',{status:404});}};
