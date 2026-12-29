// Private, dependency-injected broker. No public fetch, operator RPC,
// bootstrap, or fallback to the legacy writer. One storage per apex.
import {verify,PRIVATE_PATH} from './writer_admission.mjs';
import {bindCustody} from './private_custody.mjs';
import {controllerAllowed,consumeWake} from './broker_boundary.mjs';
import {commitWriterRequest} from './writer_transaction.mjs';
import {initializeReports} from './report_store.mjs';
import {snapshot} from './operator_handoff.mjs';

const denied=()=>({accepted:false,result:null});

export function createPrivateBroker(storage,{admission,providers,verifyPlan,authorize,clock=Date.now}){
  if(typeof verifyPlan!=='function'||typeof authorize!=='function')
    throw Error('missing independent broker checks');
  const custody=bindCustody(storage,{admission,providers,verifyPlan,clock,privateMode:true});
  initializeReports(storage.sql);

  // Only a trusted, co-located Actions receiver may call this AFTER
  // signature, event and policy validation. Never expose it on writer RPC.
  function consume(run,nonce,stamp){
    return custody.enrolled('actions') &&
      consumeWake(storage,run,nonce,stamp,Math.floor(clock()/1000));
  }

  async function request(input){
    const envelope=structuredClone(input);
    const a=await verify(envelope,admission,clock(),PRIVATE_PATH);
    if(!a||!custody.enrolled(a.actor))return denied();
    const dispatch=a.command.op==='dispatch';
    if(!dispatch&&!controllerAllowed(a.command))return denied();
    const read=()=>storage.kv.get('apex-v1');
    const before=read();
    // Independent policy must rebuild plans and attest live controls and
    // checkpoint evidence. A controller signature alone cannot do this.
    if(await authorize(structuredClone(a),structuredClone(before))!==true||
       !custody.enrolled(a.actor))return denied();
    if(dispatch){
      // Custody consumes the nonce, revalidates the exact plan and claims
      // each stage once, including sibling progress during ordinary fan-out.
      const {accepted,status}=await custody.dispatch(envelope);
      return accepted?{accepted:true,result:{status}}:denied();
    }
    // No await between final state comparison and the synchronous commit.
    if(snapshot(before)!==snapshot(read())||!storage.kv.get('apex-auth-v1'))return denied();
    return commitWriterRequest(storage,a,clock());
  }
  // Internal continuation only. Never expose receipt lookup as a controller op.
  return {request,consume,recoverAcknowledged:custody.recoverAcknowledged};
}

// The deployment host supplies the DurableObject base and a trusted adapter
// factory. No caller-supplied URL, provider, grant, or operator interface.
export function privateCoordinatorClass(DurableObject,buildAdapters){
  return class ApexPrivateBroker extends DurableObject {
    #broker;
    constructor(ctx,env){
      super(ctx,env);
      if(!ctx.id.equals(env.APEX_PRIVATE_BROKER.idFromName('sam-apex-private-v1')))
        throw Error('unexpected private broker instance');
      const {providers,verifyPlan,authorize}=buildAdapters(env);
      this.#broker=createPrivateBroker(ctx.storage,{admission:env,providers,verifyPlan,authorize});
    }
    brokerRequest(envelope){return this.#broker.request(envelope);}
  };
}
