import {test} from 'node:test';
import assert from 'node:assert/strict';
import {recoveryService} from './recovery_service.mjs';
import {app,installation,repository,owner,name,path} from './recovery_binding.mjs';
import {encode,blobSha} from './native_inventory.mjs';

const pair=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',hash:'SHA-256',
  modulusLength:2048,publicExponent:new Uint8Array([1,0,1])},false,['sign','verify']);
const raw=s=>new TextEncoder().encode(s);
const data=encode({version:3,phase:'active',records:[],retired:[],closed_at:null});
const sha=await blobSha(raw(data)),permissions={contents:'write',metadata:'read'};
const content=btoa(encode({...JSON.parse(data),phase:'paused',closed_at:'2026-12-17T00:00:00Z'}));
async function trial(fault='',enabled=false){
  let now=1800000000000,count=0,token;
  const calls=[],repo={id:repository,full_name:name,owner:{id:owner},default_branch:'main',
    archived:false,disabled:false,private:false,fork:false};
  const send=async(url,{method,headers,body,redirect})=>{
    assert.equal(redirect,'manual');
    const route=url.replace('https://api.github.com','');
    calls.push(method+' '+route);
    if(route.startsWith('/app/')){
      const [h,b,s]=headers.Authorization.slice(7).split('.');
      assert.ok(await crypto.subtle.verify('RSASSA-PKCS1-v1_5',pair.publicKey,Buffer.from(s,'base64url'),raw(h+'.'+b)));
      const claims=JSON.parse(Buffer.from(b,'base64url'));
      assert.equal(claims.iss,String(app));
      assert.ok(claims.iat<=now/1000&&claims.exp>now/1000&&claims.exp<=now/1000+600);
      if(method==='GET'){
        assert.equal(route,'/app/installations/'+installation);
        return Response.json({app_id:app,id:installation,account:{id:owner},target_type:'Organization',
          suspended_at:fault==='suspend'?'now':null,repository_selection:fault==='global'?'all':'selected',
          permissions:fault==='admin'?{...permissions,administration:'write'}:permissions});
      }
      assert.equal(method,'POST');
      assert.equal(route,'/app/installations/'+installation+'/access_tokens');
      assert.deepEqual(JSON.parse(body),{repository_ids:[repository],permissions});
      token='qualification-only-token-'+(++count);
      return Response.json({token,expires_at:new Date(now+(fault==='expired'?0:3600000)).toISOString(),
        permissions:fault==='broad'?{...permissions,workflows:'write'}:permissions,
        repositories:[fault==='substitute'?{...repo,id:1}:repo]},{status:201});
    }
    assert.equal(headers.Authorization,'Bearer '+token);
    if(route==='/installation/token'){
      assert.equal(method,'DELETE');
      return new Response(null,{status:fault==='revoke'?403:204});
    }
    if(route==='/installation/repositories?per_page=2'){
      return Response.json({total_count:fault==='more'?2:1,repositories:[repo]},
        {headers:fault==='pagination'?{link:'next'}:{}});
    }
    assert.equal(route,'/repos/'+name+'/contents/'+path+(method==='GET'?'?ref=main':''));
    if(method==='GET'){
      if(fault==='redirect')return Response.redirect('https://example.invalid');
      return Response.json({type:'file',path,sha,content:btoa(data)+'\n',encoding:'base64'});
    }
    assert.equal(method,'PUT');
    assert.deepEqual(JSON.parse(body),{message:'Update ordinary apex inventory',branch:'main',sha,content});
    if(fault==='lost')throw Error(token);
    return Response.json({content:{path,sha:fault==='mismatch'?sha:await blobSha(raw(atob(content)))}});
  };
  const {rpc,close}=await recoveryService({key:pair.privateKey,publicKey:pair.publicKey,clock:()=>now,send,allowWrite:enabled});
  const grant=await rpc.identify();
  return {rpc,grant,calls,close,advance:ms=>now+=ms,count:()=>count};
}
test('only the pinned file crosses the binding and the stable grant survives early renewal',async()=>{
  const f=await trial('',true);
  const result=await f.rpc.read(f.grant);
  assert.deepEqual(result,{type:'file',path,sha,content:btoa(data),encoding:'base64'});
  f.advance(54*60000);
  await f.rpc.read(f.grant);
  assert.equal(f.count(),1);
  f.advance(60000);
  await f.rpc.replace(f.grant,{sha,content});
  assert.equal(f.count(),2);
  assert.equal(await f.rpc.identify(),f.grant);
  await f.close();
  assert.equal(f.calls.filter(c=>c.startsWith('DELETE')).length,2);
  await assert.rejects(f.rpc.read(f.grant));
});
test('expired leases get replaced without reusing an expired token',async()=>{
  const f=await trial();
  await f.rpc.read(f.grant);f.advance(3600001);await f.rpc.read(f.grant);
  assert.equal(f.count(),2);
  assert.equal(f.calls.some(c=>c.startsWith('DELETE')),false);
});
test('no default write, arbitrary path, raw payload, stale grant or concurrency',async()=>{
  const f=await trial();
  await assert.rejects(f.rpc.replace(f.grant,{sha,content}));
  assert.equal(f.calls.length,0);
  for(const input of [{sha,content,path:'another'},{sha,content:btoa('bad')},{content}]){
    const t=await trial('',true);
    await assert.rejects(t.rpc.replace(t.grant,input));assert.equal(t.calls.length,0);
  }
  const t=await trial();
  await assert.rejects(t.rpc.read('a'.repeat(64)));
  const first=t.rpc.read(t.grant);
  await assert.rejects(t.rpc.read(t.grant));await first;
});
for(const fault of ['suspend','global','admin','broad','expired','substitute','more','pagination','redirect']){
  test('deny '+fault+' with no file mutation',async()=>{
    const f=await trial(fault,true);
    await assert.rejects(f.rpc.read(f.grant),/recovery service held/);
    await assert.rejects(f.rpc.identify());
    assert.equal(f.calls.filter(c=>c.startsWith('PUT')).length,0);
    if(['suspend','global','admin'].includes(fault))assert.equal(f.count(),0);
    else assert.equal(f.calls.at(-1),'DELETE /installation/token');
  });
}
for(const fault of ['lost','mismatch']){
  test('hold without replay after '+fault+' receipt',async()=>{
    const f=await trial(fault,true);
    await assert.rejects(f.rpc.replace(f.grant,{sha,content}),{message:'recovery service held'});
    await assert.rejects(f.rpc.replace(f.grant,{sha,content}));
    assert.equal(f.calls.filter(c=>c.startsWith('PUT')).length,1);
  });
}
test('revoke failure and clock rollback cannot silently renew',async()=>{
  for(const [fault,delta] of [['revoke',3300000],['clock',-5]]){
    const f=await trial(fault);
    await f.rpc.read(f.grant);f.advance(delta);await assert.rejects(f.rpc.read(f.grant));
    assert.equal(f.count(),1);await assert.rejects(f.rpc.identify());
  }
});
