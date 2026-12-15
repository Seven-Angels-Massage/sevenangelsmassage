import {wakeGateway,wakePath} from './native_actions.mjs';
// Private deployment entrypoint. Never bind to public routes or previews.
// Production grant installation and active ownership are separate actions.
import {DurableObject} from 'cloudflare:workers';
import {nativeCoordinatorClass} from './native_providers.mjs';
import {localEvidence} from './native_policy.mjs';
import {privateGateway} from './writer_admission.mjs';
export class ApexPrivateBroker extends nativeCoordinatorClass(DurableObject,localEvidence){}
export default {fetch(request,env){
  if(env.APEX_PRIVATE_ADMISSION!=='enabled')return new Response('Not found',{status:404});
  if(new URL(request.url).pathname===wakePath)return wakeGateway(request,env);
  return privateGateway(request,env);
}};
