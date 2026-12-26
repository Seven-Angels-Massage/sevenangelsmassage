// Separate, undeployed production-candidate DO. No external fetch route and
// no public operator method. Do not bind to the shadow or WWW namespace.
import { DurableObject } from 'cloudflare:workers';
import { verify } from './writer_admission.mjs';
import { controllerAllowed } from './broker_boundary.mjs';
import { initializeReports } from './report_store.mjs';
import { commitWriterRequest } from './writer_transaction.mjs';
export class ApexWriterCoordinator extends DurableObject {
  constructor(ctx,env){
    super(ctx,env);
    ctx.blockConcurrencyWhile(async()=>initializeReports(ctx.storage.sql));
  }
  async writerRequest(envelope) {
    const admitted=await verify(envelope,this.env);
    if(!admitted||!controllerAllowed(admitted.command))return {accepted:false};
    return commitWriterRequest(this.ctx.storage,admitted,Date.now());
  }
}
// Private candidate must stay inaccessible until separate endpoint, trust,
// independent operator admission, provider fencing and settlement approval.
export default {fetch(){return new Response('Not found',{status:404});}};
