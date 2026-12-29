// Synthetic-only encrypted providers. No network, service credentials or issuer.
import {randomBytes,createHash} from 'node:crypto';
import {managedStore} from './provider_store.mjs';
import {managedPermits} from './managed_permit.mjs';
import {reviewedRecoveryGrant} from './recovery_binding.mjs';
import {ordinaryVault} from './ordinary_recovery.mjs';
import {check} from './native_inventory.mjs';
const pins={enrollment:'32ea6ba360d3234eed232dee8fb7fe618b92fa3771127921aa6cacbeb276fea2',
  rollback:'550325acb30250b4e596e581b782a918a5de83dd96153d233d3ac1bde1018f23'};
const hash=s=>createHash('sha256').update(s).digest('hex');
export const fixtureRecovery=role=>reviewedRecoveryGrant(role,pins[role]);

export async function fixtureProviders(storage,role,tokens,grants,clock,transport,fault,file){
  const raw=randomBytes(32),key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt']);
  async function box(cloud){
    const id=cloud?'cf':'desec',iv=randomBytes(12),exp=clock()+(file?180000:120000);
    const aad=['sam-apex-'+id+'-v1',role,'fixture','71c82fe983658e4aea213fc38acfe425',id,exp].join('|');
    const clear=tokens[cloud?'cloudflare':'desec'];
    const cipher=Buffer.from(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:Buffer.from(aad)},key,Buffer.from(clear)));
    return {id,exp,iv:cloud?iv.toString('base64'):iv,box:cloud?cipher.toString('base64'):cipher,
      proof:hash(clear),wrapper:hash(raw),policy:hash('policy')};
  }
  const cf=await box(true),de=await box(false);
  const ctx={id:{equals:id=>id===role},storage:{get:k=>k==='desec'?de:null,kv:new Map(),transactionSync:fn=>fn()}};
  ctx.storage.kv.put=ctx.storage.kv.set;
  const env={ROLE:role,STORE:{idFromName:n=>n.split('/')[1]},ADMISSION:file?'managed-and-ordinary':'managed-only',NS:'fixture',
    CF_BOX:JSON.stringify(cf),CF_ID:cf.id,DE_ID:de.id,DE_POLICY:de.policy,WRAP:raw.toString('base64'),
    MANAGED_PERMIT:{consume:async(seal,c)=>{
      const redeem=()=>managedPermits(storage,role,grants,clock,!!file).consume(seal,c);
      if(fault==='wrong-seal')return managedPermits(storage,role,grants,clock,!!file).consume('0'.repeat(64),c);
      if(fault==='expired')return managedPermits(storage,role,grants,()=>clock()+10001,!!file).consume(seal,c);
      if(fault==='retired')storage.kv.put('retired-grant-v1:'+grants[c.stage],true);
      if(fault==='handoff')storage.kv.put('operator-ledger-v1',{...storage.kv.get('operator-ledger-v1'),handoff:{}});
      const result=redeem();
      check(redeem()===false);
      return result;
    }}};
  const send=async(url,opt)=>{
    if(opt.method==='PATCH'&&fault==='throttle')return new Response(null,{status:429,headers:{'retry-after':'75'}});
    const r=await transport(url,opt);
    if(opt.method==='POST'&&fault==='lost')throw Error('ambiguous');
    return r;
  };
  const service=managedStore(ctx,env,{clock,send});
  const vault=file?ordinaryVault({role,storage:ctx.storage,issuer:{identify:async()=>grants.recovery,read:file,replace:file},
    consume:env.MANAGED_PERMIT.consume}):null;
  const interrupt=(store,method)=>['rpc-drop','proof-mismatch'].includes(fault)?{...store,
    async [method](msg){
      await store[method](msg);
      throw Error('lost after upstream receipt');
    },async terminal(query){
      const ack=await store.terminal(query);
      return fault==='proof-mismatch'?{...ack,seal:'0'.repeat(64)}:ack;
    }}:store;
  return {...(file?{APEX_ORDINARY_ADMISSION:'enabled',APEX_RECOVERY_SERVICE:interrupt(vault,'replaceClaim')}:{}),APEX_PRIVATE_ADMISSION:'enabled',APEX_RECOVERY_ROLE:role,APEX_RECOVERY_KEY_PIN:pins[role],
    APEX_PROVIDER_SERVICE:interrupt(service,'dispatch')};
}
