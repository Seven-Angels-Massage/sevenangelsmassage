// Installer-selected private services. There is no permit binding or write
// transport on the review path, even when presented with a valid claim.
import {Buffer} from 'node:buffer';
import {check,blobSha,encode,recovery} from './native_inventory.mjs';
import {ordinaryVault} from './ordinary_recovery.mjs';
import {reviewedPin,reviewedIdentity,reviewedRecoveryGrant,repository,owner,path} from './recovery_binding.mjs';
import {importedReader} from './recovery_import.mjs';
import {standbyReader,hash,slot} from './standby_envelope.mjs';
import {privateDispatch} from './provider_dispatch.mjs';
import {protectedStore} from './provider_store.mjs';
import {terminal} from './terminal_receipt.mjs';

const marker='private-recovery-read-v1';
const origin='https://sam-apex-recovery-intake.sevenangelsmassage.workers.dev';
const deny=()=>false;
const held=()=>{throw Error('Private recovery held');};
const valid=(v,n)=>typeof v==='string'&&v.length===n&&/^[a-f0-9]+$/.test(v)&&!/^0+$/.test(v);
function fixed(env,role,kind,now){
  const start=Number(env.START),end=Number(env.END);
  check(['enrollment','rollback'].includes(role)&&['provider','vault'].includes(kind)&&
    env.LANE===role&&env.ADMISSION==='disabled'&&env.MANAGED_PERMIT===undefined&&
    valid(env.ID,64)&&[start,end,now].every(Number.isSafeInteger)&&start>0&&
    start<=now&&now<end&&end-start<=300000);
  const standby=kind==='vault'&&role==='rollback';
  const ns=standby?env.STANDBY_STORE:env.STORE;
  const id=ns.idFromName(kind==='provider'?'sam-apex-provider-v1/'+role:
    standby?slot:'recovery-intake-v1');
  check(id.toString()===env.ID);
  if(kind==='provider')check(env.ROLE===role&&valid(env.DE_POLICY,64));
  else check(valid(env.REVIEW_BLOB,40));
  return {ns,id,start,end};
}

async function metadata(db,role){
  const pin=reviewedPin(role),{app}=reviewedIdentity(role,pin);
  if(role==='enrollment'){
    const state=await db.get('status'),row=await db.get('vault');
    check(state?.phase==='sealed'&&state.id===app&&state.pin===Buffer.from(pin,'hex').toString('base64')&&
      row?.metadata?.pin===state.pin&&row.metadata.id===app&&row.metadata.owner===owner&&
      row.iv?.byteLength===12&&row.data?.byteLength>16&&row.data.byteLength<=8208);
    return row;
  }
  const state=await db.get(slot+'/state'),row=await db.get(slot+'/credential');
  check(state?.phase==='verified'&&state.id===app&&state.pin===pin&&row?.pin===pin&&row.id===app&&
    row.data instanceof ArrayBuffer&&state.digest===hash(Buffer.from(row.data)));
  return row;
}
async function reader(env,role,row,end){
  if(role==='rollback')return standbyReader(env,env.ID,row,end);
  const {app,installation}=reviewedIdentity(role,reviewedPin(role));
  check(env.ORIGIN===origin&&valid(env.AUD,64));
  const raw=Buffer.from(env.WRAP,'base64');
  let plain;
  try{
    check(raw.length===32&&raw.toString('base64')===env.WRAP&&raw.some(v=>v));
    const wrap=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
    const additionalData=Buffer.from(JSON.stringify(['vault',origin,env.AUD,row.metadata]));
    plain=Buffer.from(await crypto.subtle.decrypt({name:'AES-GCM',iv:row.iv,additionalData},wrap,row.data));
    return await importedReader(plain,{app,installation,repository,
      fingerprint:row.metadata.pin,blob:env.REVIEW_BLOB},end);
  }finally{raw.fill(0);plain?.fill(0);}
}

// Dependencies are local test seams only. Neither RPC class takes options.
export function adapter(ctx,env,role,kind,{clock=Date.now,open=reader,send=fetch}={}){
  const db=ctx.storage,blob=env.REVIEW_BLOB;
  const {start,end}=fixed(env,role,kind,clock());
  function guard(){
    const current=fixed(env,role,kind,clock());
    check(ctx.id.equals(current.id)&&current.start===start&&current.end===end&&env.REVIEW_BLOB===blob);
  }
  guard();
  if(kind==='provider'){
    const service=protectedStore(ctx,env,{clock,send:(url,options)=>{
      guard();check(options.method==='GET'&&options.redirect==='manual');return send(url,options);
    }});
    const identify=async()=>{
      guard();const info=await service.identify();guard();return {...info,ordinary:true};
    };
    const dispatch=privateDispatch({role,identify,allowOrdinary:true,consume:deny,submit:held});
    return Object.freeze({identify,dispatch:msg=>{guard();return dispatch(msg);},
      async read(q){guard();const result=await service.read(q);guard();return result;},
      async terminal(input){
        const q=structuredClone(input),info=await identify();
        check(['desec','cloudflare'].includes(q.claim.stage));
        return terminal(db,role,info[q.claim.stage],q);
      }});
  }
  const grant=reviewedRecoveryGrant(role,reviewedPin(role));
  const issuer={replace:held,
    async identify(){guard();await metadata(db,role);guard();return grant;},
    async read(id){
      try{
        guard();check(id===await grant);
        // Persist before opening the credential. Uncertain outcomes remain
        // latched through restarts. Only a later disjoint window may follow
        // an acknowledged retirement.
        const row=await db.transaction(async tx=>{
          guard();
          const prior=await tx.get(marker);
          check(prior===undefined||prior.state==='closed'&&Number.isSafeInteger(prior.end)&&prior.end<=start);
          const row=await metadata(tx,role);
          await tx.put(marker,{state:'claimed',end});
          return row;
        });
        guard();
        const service=await open(env,role,row,end);
        let result;
        try{
          guard();check(await service.rpc.identify()===id);guard();
          const file=await service.rpc.read(id);
          check(file.type==='file'&&file.path===path&&file.encoding==='base64'&&file.sha===blob&&
            typeof file.content==='string'&&file.content.length<=131072&&!file.submodule_git_url);
          const data=atob(file.content);
          check(btoa(data)===file.content&&encode(recovery(JSON.parse(data)))===data&&
            await blobSha(new TextEncoder().encode(data))===blob);
          result={type:'file',path,encoding:'base64',content:file.content,sha:blob};
        }finally{await service.close();}
        guard();await db.put(marker,{state:'closed',end});guard();return result;
      }catch{return held();}
    }};
  return ordinaryVault({role,issuer,consume:deny,storage:db});
}

// Four fixed entrypoints preserve the existing Durable Object class names.
// A broker can select neither role nor namespace. No generic replace RPC.
export function reviewHosts(Worker,Durable,role,kind){
  const service=worker=>{
    const {ns,id}=fixed(worker.env,role,kind,Date.now());
    return ns.get(id);
  };
  const store=host=>adapter(host.ctx,host.env,role,kind);
  class Base extends Worker{
    fetch(){return new Response(null,{status:404});}
    identify(){return service(this).identify();}
    read(q){return service(this).read(q);}
    terminal(q){return service(this).terminal(q);}
  }
  class Local extends Durable{
    identify(){return store(this).identify();}
    read(q){return store(this).read(q);}
    terminal(q){return store(this).terminal(q);}
  }
  if(kind==='provider')return {
    Service:class extends Base{dispatch(q){return service(this).dispatch(q);}},
    Store:class extends Local{dispatch(q){return store(this).dispatch(q);}}};
  return {
    Service:class extends Base{replaceClaim(q){return service(this).replaceClaim(q);}},
    Store:class extends Local{replaceClaim(q){return store(this).replaceClaim(q);}}};
}
