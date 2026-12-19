import {recordTerminal,terminal} from './terminal_receipt.mjs';
// Original hosts expose only reads. An isolated rehearsal may inject its own
// one-use ledger and synthetic transport. There is no default write transport.
import {privateDispatch} from './provider_dispatch.mjs';
import {check,domain,exact} from './native_inventory.mjs';
import {storePath} from './provider_binding.mjs';

const zone='71c82fe983658e4aea213fc38acfe425';
const text=new TextEncoder();
const bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const hash=async b=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),
  x=>x.toString(16).padStart(2,'0')).join('');

export function protectedStore(ctx,env,options){
  return buildStore(ctx,env,false,options);
}

// Explicitly separate installation. The read-only host cannot acquire a
// write method by changing a flag, and a missing binding is a hard stop.
export function managedStore(ctx,env,{clock=Date.now,send=fetch}={}){
  check(typeof ctx.storage?.transactionSync==='function'&&typeof ctx.storage.kv?.put==='function'&&typeof ctx.storage.kv.get==='function');
  check(['managed-only','managed-and-ordinary'].includes(env.ADMISSION)&&typeof env.MANAGED_PERMIT?.consume==='function');
  return buildStore(ctx,env,true,{clock,send});
}
function buildStore(ctx,env,managed,{clock=Date.now,send=fetch,rehearsal}={}){
  const role=env.ROLE,mode=managed?env.ADMISSION:'disabled';
  const owner=env.STORE.idFromName('sam-apex-provider-v1/'+role);
  function guard(expires){
    const now=clock(),from=managed?0:Number(env.START),until=Number(env.END);
    check(['enrollment','rollback'].includes(role)&&env.ROLE===role&&env.ADMISSION===mode&&
      ctx.id.equals(owner)&&Number.isSafeInteger(now)&&Number.isSafeInteger(from)&&
      (managed||Number.isSafeInteger(until)&&until-from<=300000&&from<=now&&now<until)&&
      Number.isSafeInteger(expires)&&expires>now);
  }
  async function load(){
    const cf=JSON.parse(env.CF_BOX);
    guard(cf.exp);
    const de=await ctx.storage.get('desec');
    guard(de.exp);
    check(cf.id===env.CF_ID&&de.id===env.DE_ID&&de.policy===env.DE_POLICY&&
      [cf.proof,de.proof,de.policy].every(s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s))&&
      cf.proof!==de.proof&&typeof env.NS==='string'&&env.NS.length>0);
    const info={...(mode==='managed-and-ordinary'?{ordinary:true}:{}),role,domain,expires:Math.min(cf.exp,de.exp),cloudflare:cf.proof,desec:de.proof};
    return {cf,de,info};
  }
  async function call(cloud,grant,transport,{url,method,body}){
    const {cf,de,info}=await load(),box=cloud?cf:de;
    check(grant===box.proof);
    let clear,wrapping;
    try{
      wrapping=bytes(env.WRAP);
      check(wrapping.length===32&&await hash(wrapping)===cf.wrapper);
      const key=await crypto.subtle.importKey('raw',wrapping,'AES-GCM',false,['decrypt']);
      const aad=['sam-apex-'+(cloud?'cf':'desec')+'-v1',role,env.NS,zone,box.id,box.exp].join('|');
      clear=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:cloud?bytes(box.iv):box.iv,
        additionalData:text.encode(aad)},key,cloud?bytes(box.box):box.box));
      check(await hash(clear)===box.proof);
      guard(info.expires);
      const auth=(cloud?'Bearer ':'Token ')+new TextDecoder('utf-8',{fatal:true}).decode(clear);
      const res=await transport(url,{method,redirect:'manual',cache:'no-store',
        signal:AbortSignal.timeout(8000),headers:{Authorization:auth,...(body?{'Content-Type':'application/json'}:{})},
        ...(body?{body:JSON.stringify(body)}:{})});
      guard(info.expires);
      return {res,expires:info.expires};
    }finally{wrapping?.fill(0);clear?.fill(0);}
  }
  const identify=async()=>(await load()).info;
  const host={identify,
    async read(input){
      try{
        const request=structuredClone(input);
        check(exact(request,['op','role','grant'])&&request.role===role);
        const url=storePath(request.op),cloud=request.op!=='mirror';
        const {res,expires}=await call(cloud,request.grant,send,{url,method:'GET'});
        check(!res.redirected);
        if(res.status===429){
          const delay=res.headers.get('Retry-After');
          return new Response(null,{status:429,headers:delay?{'Retry-After':delay}:{}});
        }
        check(res.status===200&&!res.headers.has('link'));
        const data=await res.json();
        guard(expires);
        check(cloud?data.success===true&&Array.isArray(data.result):Array.isArray(data));
        return Response.json(data);
      }catch{throw Error('Private provider read held');}
    }
  };
  if(managed){
    const dispatch=privateDispatch({role,identify,allowOrdinary:mode==='managed-and-ordinary',
      consume:(seal,claim)=>env.MANAGED_PERMIT.consume(seal,claim),
      submit:async(stage,grant,op)=>(await call(stage==='cloudflare',grant,send,op)).res});
    host.terminal=async input=>{
      const q=structuredClone(input),info=await identify();
      check(['cloudflare','desec'].includes(q.claim.stage));
      return terminal(ctx.storage,role,info[q.claim.stage],q);
    };
    host.dispatch=async input=>{
      try{
        const msg=structuredClone(input),response=await dispatch(msg);
        if(response.status!==200)return response;
        return Response.json(await recordTerminal(ctx.storage,msg,await response.json()));
      }
      catch{throw Error('Private dispatch held');}
    };
  }else if(rehearsal!==undefined){
    check(typeof rehearsal.transport==='function'&&rehearsal.transport!==fetch);
    const dispatch=privateDispatch({role,identify,consume:rehearsal.consume,
      submit:async(stage,grant,op)=>(await call(stage==='cloudflare',grant,rehearsal.transport,op)).res});
    host.dispatch=async input=>{
      try{return await dispatch(input);}
      catch{throw Error('Private dispatch held');}
    };
  }
  return Object.freeze(host);
}

// Bind only the private broker to the service. The role and object name
// come from the installation. The caller never supplies either binding.
export function providerHosts(WorkerEntrypoint,DurableObject){
  class ProviderStore extends DurableObject{
    identify(){return protectedStore(this.ctx,this.env).identify();}
    read(input){return protectedStore(this.ctx,this.env).read(input);}
  }
  class Service extends WorkerEntrypoint{
    fetch(){return new Response(null,{status:404});}
    #store(){
      const {ROLE,STORE,ADMISSION}=this.env;
      check(ADMISSION==='disabled'&&['enrollment','rollback'].includes(ROLE));
      return STORE.getByName('sam-apex-provider-v1/'+ROLE);
    }
    identify(){return this.#store().identify();}
    read(input){return this.#store().read(input);}
  }
  return {ProviderStore,Service};
}

// Installed only in the two private provider services after supervised
// provisioning. No external route, caller-defined URL or recovery writer.
export function managedProviderHosts(WorkerEntrypoint,DurableObject){
  class ProviderStore extends DurableObject{
    identify(){return managedStore(this.ctx,this.env).identify();}
    read(input){return managedStore(this.ctx,this.env).read(input);}
    terminal(input){return managedStore(this.ctx,this.env).terminal(input);}
    dispatch(input){return managedStore(this.ctx,this.env).dispatch(input);}
  }
  class Service extends WorkerEntrypoint{
    fetch(){return new Response(null,{status:404});}
    #store(){
      const {ROLE,STORE,ADMISSION}=this.env;
      check(['managed-only','managed-and-ordinary'].includes(ADMISSION)&&['enrollment','rollback'].includes(ROLE));
      return STORE.getByName('sam-apex-provider-v1/'+ROLE);
    }
    identify(){return this.#store().identify();}
    read(input){return this.#store().read(input);}
    terminal(input){return this.#store().terminal(input);}
    dispatch(input){return this.#store().dispatch(input);}
  }
  return {ProviderStore,Service};
}
