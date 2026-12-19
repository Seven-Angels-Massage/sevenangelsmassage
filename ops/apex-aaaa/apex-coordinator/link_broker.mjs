import {WorkerEntrypoint,DurableObject} from 'cloudflare:workers';
import {authenticate,open,hex,buf,binary,check} from './link_auth.mjs';
const closed=()=>new Response(null,{status:404});
export default {fetch:closed};
const lookup=e=>e.APEX_PRIVATE_BROKER.idFromName('private-readiness-v1-'+e.REVIEWED_HEAD);
export class ActionsReadiness extends WorkerEntrypoint{
  fetch(){return closed();}
  async prove(body,token){
    await authenticate(body,token,this.env);
    return this.env.APEX_PRIVATE_BROKER.get(lookup(this.env)).confirm(body,token);
  }
}
export class ApexPrivateBroker extends DurableObject{
  async confirm(body,token){
    const e=this.env;
    check(this.ctx.id.equals(lookup(e)));
    const digest=await authenticate(body,token,e);
    const raw=e.APEX_REQUEST_SIGNING_PKCS8;
    const der=/^[\da-f]{96}$/i.test(raw)?Uint8Array.from(raw.match(/../g),v=>parseInt(v,16)):binary(raw);
    const key=await crypto.subtle.importKey('pkcs8',der,'Ed25519',false,['sign']);
    der.fill(0);
    const kv=this.ctx.storage.kv;
    check(open(e));
    const status=kv.get('seen')?409:423;
    if(status===423)kv.put('seen',true);
    const proof=hex(await crypto.subtle.sign('Ed25519',key,buf('sam-private-link-v1\n'+status+'\n'+digest)));
    check(open(e));
    return {status,proof};
  }
}
