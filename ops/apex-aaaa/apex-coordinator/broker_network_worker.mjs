// Temporary deployment to the pre-existing isolated class/namespace only.
// No old gateway or direct writer route is exposed in this version.
import {DurableObject} from 'cloudflare:workers';
import {invoke,gateway} from './broker_network_core.mjs';
export class ApexCoordinator extends DurableObject{
  #instance=crypto.randomUUID();
  brokerNetwork(envelope){
    return invoke(this.ctx.storage,this.env,envelope,this.#instance,()=>this.ctx.abort('synthetic broker restart'));
  }
}
export default {fetch:gateway};
