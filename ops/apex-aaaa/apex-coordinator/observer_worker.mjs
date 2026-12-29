import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {objectName,observerRuntime} from './observer_runtime.mjs';
export class ApexObserverStore extends DurableObject{
  async attest(nonce){return (await observerRuntime(this.ctx,this.env)).attest(nonce);}
  async observe(...args){return (await observerRuntime(this.ctx,this.env)).observe(...args);}
}
export default class ApexObserver extends WorkerEntrypoint{
  fetch(){return new Response(null,{status:404});}
  attest(nonce){return this.env.APEX_OBSERVER_STORE.getByName(objectName).attest(nonce);}
  observe(...args){return this.env.APEX_OBSERVER_STORE.getByName(objectName).observe(...args);}
}
