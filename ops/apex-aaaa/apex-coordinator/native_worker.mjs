import {wakeGateway,wakePath} from './native_actions.mjs';
// Private deployment entrypoint. Never bind to public routes or previews.
// Production grant installation and active ownership are separate actions.
import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {nativeCoordinatorClass} from './native_providers.mjs';
import {localEvidence} from './native_policy.mjs';
import {privateGateway} from './writer_admission.mjs';
function protectedOnly(env){
  return env.APEX_PROVIDER_SERVICE&&env.APEX_PRIVATE_ADMISSION==='enabled'&&
    !Object.hasOwn(env,'APEX_PRIVATE_CLOUDFLARE')&&!Object.hasOwn(env,'APEX_PRIVATE_DESEC');
}
export class ApexPrivateBroker extends nativeCoordinatorClass(DurableObject,localEvidence){
  constructor(ctx,env){
    if(!protectedOnly(env))throw Error('protected provider service required');
    super(ctx,env);
  }
}
// Return binding for the store alone. No HTTP redemption path.
export class ManagedPermit extends WorkerEntrypoint{
  fetch(){return new Response(null,{status:404});}
  async consume(seal,claim){
    if(!protectedOnly(this.env))return false;
    return this.env.APEX_PRIVATE_BROKER.getByName('sam-apex-private-v1').consumeManaged(seal,claim);
  }
}
export default {fetch(request,env){
  if(!protectedOnly(env))return new Response('Not found',{status:404});
  if(new URL(request.url).pathname===wakePath)return wakeGateway(request,env);
  return privateGateway(request,env);
}};
