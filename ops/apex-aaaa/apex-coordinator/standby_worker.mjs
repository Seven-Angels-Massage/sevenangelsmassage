// Isolated entry point. There is intentionally no deployment configuration.
import {DurableObject} from 'cloudflare:workers';
import {setup,expire} from './standby_registration.mjs';
import {slot,check} from './standby_envelope.mjs';
export {default} from './standby_registration.mjs';

export class StandbyRegistration extends DurableObject {
  async setup(input){
    try{
      const id=this.ctx.id.toString();
      check(id===this.env.STANDBY_STORE.idFromName(slot).toString());
      return await setup(this.ctx.storage,id,this.env,input);
    }catch{throw Error('Standby request held');}
  }
  async alarm(){await expire(this.ctx.storage);}
}
