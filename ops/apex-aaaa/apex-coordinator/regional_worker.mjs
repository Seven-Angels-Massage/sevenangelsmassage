import {DurableObject} from 'cloudflare:workers';
import {regionalHost} from './regional_observer.mjs';

export class ApexRegionalStore extends DurableObject {
  lookup(request){ return regionalHost(this.ctx,this.env).lookup(request); }
}
export default {fetch(){return new Response(null,{status:404});}};
