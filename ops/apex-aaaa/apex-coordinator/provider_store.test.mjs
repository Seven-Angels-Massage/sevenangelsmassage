import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHash} from 'node:crypto';
import {protectedStore} from './provider_store.mjs';
import {identifyStore,reviewStore,storePath,storeReader,cf,ds} from './provider_binding.mjs';
import {submitClaim,providerOperation} from './provider_dispatch.mjs';
import {digest,domain,inventory,view,rrsets,pair,protectedA} from './native_inventory.mjs';

const roles={
  enrollment:'32ea6ba360d3234eed232dee8fb7fe618b92fa3771127921aa6cacbeb276fea2',
  rollback:'550325acb30250b4e596e581b782a918a5de83dd96153d233d3ac1bde1018f23'
};
const sha=b=>createHash('sha256').update(b).digest('hex');
const zone='71c82fe983658e4aea213fc38acfe425';
async function fixture(role,stage='cloudflare',fault=''){
  const ns='test',clock=()=>100,raw=randomBytes(32),key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt']);
  const secrets=[randomBytes(24).toString('hex'),randomBytes(24).toString('hex')];
  async function box(cloud){
    const id=cloud?'cf':'desec',iv=randomBytes(12),exp=1000,clear=secrets[cloud?0:1];
    const aad=['sam-apex-'+id+'-v1',role,ns,zone,id,exp].join('|');
    const encrypted=Buffer.from(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:Buffer.from(aad)},key,Buffer.from(clear)));
    return {id,exp,iv:cloud?iv.toString('base64'):iv,box:cloud?encrypted.toString('base64'):encrypted,
      proof:sha(clear),wrapper:sha(raw),policy:sha('policy')};
  }
  const a=await box(true),b=await box(false);
  const ctx={id:{equals:id=>id===role},storage:{get:k=>k==='desec'?b:null}};
  const env={ROLE:role,STORE:{idFromName:n=>n.split('/')[1]},ADMISSION:'disabled',NS:ns,START:'1',END:'200',
    CF_BOX:JSON.stringify(a),CF_ID:a.id,DE_ID:b.id,DE_POLICY:b.policy,WRAP:raw.toString('base64')};
  const cloudflare=[protectedA,'99.83.231.61','8.8.8.8'].map((content,i)=>({id:String(i).repeat(32),content,type:'A',name:domain,ttl:900,proxied:false}));
  const desec=[{domain,subname:'',touched:'2026-12-01T00:00:00Z',records:cloudflare.map(r=>r.content).sort(),type:'A',ttl:900}];
  const before=inventory(cloudflare),initial=rrsets(desec);
  const target=stage==='cloudflare'?view(inventory(cloudflare.slice(0,2))):{A:{ttl:900,records:[protectedA,'99.83.231.61']},AAAA:null};
  const claim={actor:'actions',epoch:1,stage,source:await digest(before),target:await digest(target)};
  const grant=stage==='cloudflare'?a.proof:b.proof;
  const request={role,grant,claim,before,initial:stage==='desec'?pair(initial):null,target};
  const permits=new Set([await digest(request)]),sent=[];
  const send=async (url,opts)=>{
    assert.equal(opts.redirect,'manual');
    const cloud=url.startsWith(cf);
    assert.ok(opts.headers.Authorization===(cloud?'Bearer '+secrets[0]:'Token '+secrets[1]));
    sent.push([url,opts.method,opts.body]);
    if(opts.method!=='GET'){
      if(fault==='lost')throw Error(secrets[0]);
      if(fault==='throttle')return new Response(null,{status:429,headers:{'Retry-After':'75'}});
      return cloud?Response.json({success:true}):new Response(null,{status:204});
    }
    if(url===storePath('mirror'))return Response.json(desec);
    const result=url===storePath('apex')?cloudflare:[{name:'cloudflare.'+domain,type:'CNAME',content:'public.r2.dev',proxied:true}];
    return Response.json({result,success:true,result_info:{page:1,total_pages:1,total_count:result.length,count:result.length}});
  };
  const bound={APEX_PRIVATE_ADMISSION:'disabled',APEX_RECOVERY_ROLE:role,APEX_RECOVERY_KEY_PIN:roles[role]};
  const readOnly=protectedStore(ctx,env,{clock,send});
  const service=protectedStore(ctx,env,{clock,send,rehearsal:{consume:seal=>permits.delete(seal),transport:send}});
  const dispatch=()=>submitClaim(service,role,grant,claim,before,initial,target);
  return {ctx,send,bound:{...bound,APEX_PROVIDER_SERVICE:readOnly},clock,env,service,dispatch,request,sent,input:{cloudflare,desec}};
}
for(const role of Object.keys(roles)){
  test(role+' binds only the reviewed Vault and fixed provider reads',async()=>{
    const {bound,clock,input,sent,env}=await fixture(role);
    await reviewStore(bound,input,clock);
    assert.equal(sent.length,3);
    assert.equal(new URL(storePath('source')).searchParams.get('name'),'cloudflare.'+domain);
    assert.equal(sent.filter(([url])=>url===storePath('source')).length,1);
    assert.equal(bound.APEX_PROVIDER_SERVICE.dispatch,undefined);
    const pins=await identifyStore(bound,clock),read=await storeReader(bound,pins,clock);
    for(const args of [['cloudflare',cf,'GET'],['cloudflare',storePath('apex'),'POST'],['desec',storePath('apex'),'GET']])
      await assert.rejects(read(...args));
    await assert.rejects(identifyStore({...bound,APEX_PRIVATE_DESEC:'unexpected'},clock));
    await assert.rejects(identifyStore({...bound,APEX_RECOVERY_KEY_PIN:roles[role==='rollback'?'enrollment':'rollback']},clock));
    env.END='100';
    await assert.rejects(read('cloudflare',storePath('apex'),'GET'));
    assert.equal(sent.length,3);
  });
  for(const stage of ['cloudflare','desec']){
    test(role+' '+stage+' reconstructs one exact request across concurrent calls',async()=>{
      const {dispatch,sent}=await fixture(role,stage);
      const results=await Promise.allSettled([dispatch(),dispatch()]);
      assert.equal(results.filter(r=>r.status==='fulfilled'&&r.value.status===200).length,1);
      assert.deepEqual(sent,stage==='cloudflare'?[[cf+'/batch','POST',JSON.stringify({deletes:[{id:'2'.repeat(32)}]})]]:
        [[ds,'PATCH',JSON.stringify([{subname:'',type:'A',ttl:900,records:[protectedA,'99.83.231.61']}])]]);
    });
    test(role+' '+stage+' denies scope, proof, target and expiry changes',async()=>{
      const {service,request,sent,env}=await fixture(role,stage);
      for(const change of [{role:'other'},{grant:'b'.repeat(64)},{url:ds},{claim:{...request.claim,epoch:9}},{target:{}}])
        await assert.rejects(service.dispatch({...request,...change}));
      const tampered={...request,target:stage==='cloudflare'?{}:{A:null,AAAA:null}};
      tampered.claim={...request.claim,target:await digest(tampered.target)};
      await assert.rejects(providerOperation(tampered));
      env.DE_POLICY=sha('rotated');
      await assert.rejects(service.dispatch(request));
      assert.equal(sent.length,0);
    });
    for(const fault of ['lost','throttle'])test(role+' '+stage+' no replay after '+fault,async()=>{
      const {dispatch,sent}=await fixture(role,stage,fault);
      if(fault==='lost')await assert.rejects(dispatch(),{message:'Private dispatch held'});
      else assert.equal((await dispatch()).headers.get('retry-after'),'75');
      await assert.rejects(dispatch());
      assert.equal(sent.length,1);
    });
  }
}

import {adapter} from './recovery_adapter.mjs';
for(const role of Object.keys(roles))for(const stage of ['cloudflare','desec']){
  test(role+' private adapter permits fixed reads but denies '+stage+' before submission',async()=>{
    const {bound,ctx,env,send,clock,input,sent,request}=await fixture(role,stage);
    const id='1'.repeat(64);
    ctx.id.equals=x=>x===id;
    env.STORE.idFromName=name=>name==='sam-apex-provider-v1/'+role?id:null;
    Object.assign(env,{ID:id,LANE:role});
    const host=adapter(ctx,env,role,'provider',{clock,send});
    const broker={...bound,APEX_ORDINARY_ADMISSION:'enabled',APEX_PROVIDER_SERVICE:host};
    await reviewStore(broker,input,clock);
    assert.equal(sent.length,3);
    await assert.rejects(host.dispatch({...request,scope:'ordinary'}));
    assert.ok(sent.every(([,method])=>method==='GET'));
    assert.equal(sent.length,3);
    env.ADMISSION='managed-and-ordinary';
    await assert.rejects(host.identify());
  });
}
