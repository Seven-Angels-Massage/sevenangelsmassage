import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {holdWake} from './disabled_wake.mjs';
const closed=()=>new Response(null,{status:404});
const id=e=>e.APEX_PRIVATE_BROKER.idFromName('disabled-wake-v1-'+e.APEX_REVIEWED_REVISION);
export default {fetch:closed};
export class DisabledActions extends WorkerEntrypoint{
  fetch(){return closed();}
  async holdWake(body,sig){
    return this.env.APEX_PRIVATE_BROKER.get(id(this.env)).holdWake(body,sig);
  }
}
export class ApexPrivateBroker extends DurableObject{
  async holdWake(body,sig){
    if(!this.ctx.id.equals(id(this.env)))throw Error('wrong object');
    return holdWake(this.env,this.ctx.storage,body,sig);
  }
}
