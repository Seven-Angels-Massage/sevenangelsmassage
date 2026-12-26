import {test} from 'node:test';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {qualifyImportedRecovery} from './recovery_import.mjs';
import assert from 'node:assert/strict';
import {recoveryService,qualifyRecoveryRead} from './recovery_service.mjs';
import {app,installation,repository,owner,name,path} from './recovery_binding.mjs';
import {encode,blobSha} from './native_inventory.mjs';

const pair=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',hash:'SHA-256',
  modulusLength:2048,publicExponent:new Uint8Array([1,0,1])},false,['sign','verify']);
const raw=s=>new TextEncoder().encode(s);
const data=encode({version:3,phase:'active',records:[],retired:[],closed_at:null});
const sha=await blobSha(raw(data)),permissions={contents:'write',metadata:'read'};
const content=btoa(encode({...JSON.parse(data),phase:'paused',closed_at:'2026-12-17T00:00:00Z'}));
async function trial(fault='',enabled=false,issuer=pair,start=1800000000000){
  const tip='a'.repeat(40),next='b'.repeat(40);
  let changed=false,now=start,count=0,token,revoked=false,expires;
  const scope=enabled?permissions:{contents:'read',metadata:'read'};
  const calls=[],repo={id:repository,full_name:name,owner:{id:owner},default_branch:'main',
    archived:false,disabled:false,private:false,fork:false};
  const send=async(url,{method,headers,body,redirect})=>{
    assert.equal(redirect,'manual');
    const route=url.replace('https://api.github.com','');
    calls.push(method+' '+route);
    if(route.startsWith('/app/')){
      const [h,b,s]=headers.Authorization.slice(7).split('.');
      assert.ok(await crypto.subtle.verify('RSASSA-PKCS1-v1_5',issuer.publicKey,Buffer.from(s,'base64url'),raw(h+'.'+b)));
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
      assert.deepEqual(JSON.parse(body),{repository_ids:[repository],permissions:scope});
      revoked=false;expires=now+3600000;
      token='qualification-only-token-'+(++count);
      return Response.json({token,expires_at:new Date(now+(fault==='expired'?0:3600000)).toISOString(),
        permissions:fault==='broad'?{...permissions,workflows:'write'}:fault==='write'?permissions:scope,
        repositories:[fault==='substitute'?{...repo,id:1}:repo]},{status:201,headers:fault==='grant-link'?{link:'next'}:{}});
    }
    assert.equal(headers.Authorization,'Bearer '+token);
    if(route==='/installation/token'){
      assert.equal(method,'DELETE');
      revoked=true;
      if(fault==='lost-delete')throw Error(token);
      return new Response(null,{status:fault==='revoke'?403:204});
    }
    if(route.startsWith('/installation/repositories?')){
      assert.equal(route,'/installation/repositories?per_page='+((revoked||now>=expires)?1:2));
      if((revoked||now>=expires)&&fault!=='alive')return new Response(null,{status:fault==='unclear'?403:401});
      return Response.json({total_count:fault==='more'?2:1,repositories:[repo]},
        {headers:fault==='pagination'?{link:'next'}:{}});
    }
    if(route==='/repos/'+name+'/git/ref/heads/main'){
      assert.equal(method,'GET');
      const stale=fault==='stale'||changed&&fault==='moved';
      return Response.json({ref:'refs/heads/main',object:{type:'commit',sha:stale?'c'.repeat(40):changed?next:tip}});
    }
    if(route==='/graphql'){
      assert.equal(method,'POST');
      const {query,variables}=JSON.parse(body);
      assert.match(query,/createCommitOnBranch/);
      assert.deepEqual(variables.input,{branch:{repositoryNameWithOwner:name,branchName:'main'},expectedHeadOid:tip,
        message:{headline:'Update ordinary apex inventory'},fileChanges:{additions:[{path,contents:content}]}});
      if(fault==='lost')throw Error(token);
      changed=true;
      const commit={oid:next,parents:{totalCount:1,nodes:[{oid:fault==='parent'?next:tip}]}};
      return Response.json({data:{createCommitOnBranch:{commit}},...fault==='race'?{errors:[{}]}:{}});
    }
    assert.equal(route,'/repos/'+name+'/contents/'+path+'?ref='+(enabled?changed?next:tip:'main'));
    assert.equal(method,'GET');
    if(fault==='redirect')return Response.redirect('https://example.invalid');
    const value=changed&&fault!=='mismatch'||!changed&&fault==='wrong-blob'?content:btoa(data);
    return Response.json({type:'file',path,sha:await blobSha(raw(atob(value))),content:value+'\n',encoding:'base64'});
  };
  const {rpc,close}=await recoveryService({key:issuer.privateKey,publicKey:issuer.publicKey,clock:()=>now,send,settle:async()=>{},allowWrite:enabled,...enabled?{expectedHead:tip,expectedBlob:sha}:{}});
  const grant=await rpc.identify();
  return {rpc,grant,calls,close,options:{key:issuer.privateKey,publicKey:issuer.publicKey,send,clock:()=>now,
    settle:async()=>{},expectedPin:Buffer.from(await crypto.subtle.digest('SHA-256',await crypto.subtle.exportKey('spki',issuer.publicKey))).toString('hex'),
    expectedBlob:sha},advance:ms=>now+=ms,count:()=>count};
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
test('expired leases require denial before replacement and never reach the file',async()=>{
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
    assert.equal(f.calls.filter(c=>c==='POST /graphql'||c.startsWith('PUT')).length,0);
    if(['suspend','global','admin'].includes(fault))assert.equal(f.count(),0);
    else assert.equal(f.calls.filter(c=>c==='DELETE /installation/token').length,1);
  });
}
for(const fault of ['lost','mismatch','moved','race','parent']){
  test('hold without replay after '+fault+' receipt',async()=>{
    const f=await trial(fault,true);
    await assert.rejects(f.rpc.replace(f.grant,{sha,content}),{message:'recovery service held'});
    await assert.rejects(f.rpc.replace(f.grant,{sha,content}));
    assert.equal(f.calls.filter(c=>c==='POST /graphql'||c.startsWith('PUT')).length,1);
  });
}
test('revoke failure and clock rollback cannot silently renew',async()=>{
  for(const [fault,delta] of [['revoke',3300000],['clock',-5]]){
    const f=await trial(fault);
    await f.rpc.read(f.grant);f.advance(delta);await assert.rejects(f.rpc.read(f.grant));
    assert.equal(f.count(),1);await assert.rejects(f.rpc.identify());
  }
});

test('qualification requests read only, checks two fresh sessions and confirms denial twice',async()=>{
  const t=await trial();
  assert.deepEqual(await qualifyRecoveryRead({...t.options,allowWrite:true}),{repository,sha,contents:'read',cycles:2});
  const cycle=['GET /app/installations/'+installation,'POST /app/installations/'+installation+'/access_tokens',
    'GET /installation/repositories?per_page=2','GET /repos/'+name+'/contents/'+path+'?ref=main',
    'DELETE /installation/token','GET /installation/repositories?per_page=1'];
  assert.deepEqual(t.calls,[...cycle,...cycle]);
  assert.equal(t.count(),2);
});
for(const fault of ['grant-link','write','alive','unclear','lost-delete','revoke','inventory','pin']){
  test('read qualification stops on '+fault+' without a second grant',async()=>{
    const t=await trial(fault);
    if(fault==='inventory')t.options.expectedBlob='1'.repeat(40);
    if(fault==='pin')t.options.expectedPin='1'.repeat(64);
    await assert.rejects(qualifyRecoveryRead(t.options),e=>!String(e).includes('qualification-only-token'));
    assert.equal(t.count(),fault==='pin'?0:1);
    assert.equal(t.calls.filter(c=>c.startsWith('DELETE')).length,t.count());
    if(fault==='write')assert.ok(!t.calls.some(c=>c.includes('/contents/')));
    assert.ok(!t.calls.some(c=>c==='POST /graphql'||c.startsWith('PUT')));
  });
}
test('failed retirement during renewal cannot cause a second revoke or issuance',async()=>{
  const t=await trial('alive');
  await t.rpc.read(t.grant);
  t.advance(3300000);
  await assert.rejects(t.rpc.read(t.grant));
  await assert.rejects(t.rpc.identify());
  await assert.rejects(t.close(),/recovery service held/);
  assert.equal(t.count(),1);
  assert.equal(t.calls.filter(c=>c.startsWith('DELETE')).length,1);
});

test('local expiry cannot override a token still accepted by GitHub',async()=>{
  const t=await trial('alive');
  await t.rpc.read(t.grant);
  t.advance(3601000);
  await assert.rejects(t.rpc.read(t.grant));
  assert.equal(t.count(),1);
  assert.equal(t.calls.at(-1),'GET /installation/repositories?per_page=1');
});

function importFixture(bits=2048){
  const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:bits});
  const alg={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'};
  const fingerprint=createHash('sha256').update(publicKey.export({format:'der',type:'spki'})).digest('base64');
  return {review:{app,installation,repository,blob:sha,fingerprint},
    pem:()=>Buffer.from(privateKey.export({format:'pem',type:'pkcs1'})),
    issuer:{publicKey:publicKey.toCryptoKey(alg,true,['verify']),privateKey:privateKey.toCryptoKey(alg,false,['sign'])}};
}
test('isolated import consumes its input before I/O and returns only a read receipt',async t=>{
  const f=importFixture(),pem=f.pem();
  const mock=await trial('',false,f.issuer,Date.now());
  t.mock.method(globalThis,'fetch',async(...args)=>{
    assert.ok(pem.every(v=>v===0));
    return mock.options.send(...args);
  });
  const result=await qualifyImportedRecovery(pem,f.review);
  assert.deepEqual(result,{repository,sha,contents:'read',cycles:2});
  assert.equal(mock.count(),2);
  assert.equal(mock.calls.filter(x=>x.startsWith('DELETE')).length,2);
  assert.equal(mock.calls.filter(x=>x.startsWith('PUT')).length,0);
});
test('bad key, fingerprint, selection or injected privileges fail before any request',async t=>{
  const f=importFixture(),weak=importFixture(1024);
  const fetch=t.mock.method(globalThis,'fetch',async()=>assert.fail('unexpected request'));
  const held={message:'Recovery import or qualification held'};
  for(const [pem,review] of [
    [weak.pem(),weak.review],[Buffer.alloc(1500,65),f.review],
    [Buffer.concat([f.pem(),f.pem()]),f.review],[Buffer.concat([f.pem(),Buffer.from('extra')]),f.review],
    ...[{app:6257558,installation:193850427},{fingerprint:weak.review.fingerprint},{app:1},{installation:2},{repository:3},{allowWrite:true},
      {blob:'0'.repeat(40)},{fingerprint:undefined}].map(edit=>[f.pem(),{...f.review,...edit}])
  ]){
    await assert.rejects(qualifyImportedRecovery(pem,review),held);
    assert.ok(pem.every(v=>v===0));
  }
  assert.equal(fetch.mock.callCount(),0);
});
test('import never exposes upstream errors and holds if a retired grant remains active',async t=>{
  const f=importFixture(),mock=await trial('alive',false,f.issuer,Date.now());
  t.mock.method(globalThis,'fetch',mock.options.send);
  await assert.rejects(qualifyImportedRecovery(f.pem(),f.review),{message:'Recovery import or qualification held'});
  assert.equal(mock.count(),1);
  assert.equal(mock.calls.at(-1),'GET /installation/repositories?per_page=1');
});

test('approved vault identity only, no legacy installation fallback',async()=>{
  assert.deepEqual([app,installation,repository,owner],[6264634,194116681,1499844047,235253333]);
  for(const old of [{app_id:6257558},{id:193850427}]){
    const m=await trial();
    const send=async(...args)=>{
      const res=await m.options.send(...args);
      return Response.json({...await res.json(),...old});
    };
    await assert.rejects(qualifyRecoveryRead({...m.options,send}));
    assert.deepEqual(m.calls,['GET /app/installations/194116681']);
  }
});

import {qualifySealedRecovery} from './recovery_sealed_review.mjs';
async function sealedTrial(t,fault=''){
  const f=importFixture(),m=await trial(fault,false,f.issuer,Date.now());
  t.mock.method(globalThis,'fetch',m.options.send);
  const raw=crypto.getRandomValues(new Uint8Array(32));
  const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt']);
  const env={MODE:'read-trial',ORIGIN:'https://sam-apex-recovery-intake.sevenangelsmassage.workers.dev',
    AUD:'1'.repeat(64),WRAP:Buffer.from(raw).toString('base64')};
  const review={...f.review,from:Date.now()-1000,until:Date.now()+60000};
  const metadata={id:app,owner,pin:review.fingerprint},iv=crypto.getRandomValues(new Uint8Array(12));
  const additionalData=rawText(JSON.stringify(['vault',env.ORIGIN,env.AUD,metadata]));
  function rawText(s){return new TextEncoder().encode(s)}
  const pem=f.pem(),data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData},key,pem);
  pem.fill(0);raw.fill(0);
  const rows=new Map([['status',{phase:'sealed',id:app,pin:review.fingerprint}],['vault',{metadata,iv,data}]]);
  const db={get:async k=>structuredClone(rows.get(k)),put:async(k,v)=>{assert.ok(['vault-read-trial-v1','vault-private-read-v1'].includes(k));rows.set(k,v)},
    transaction:async fn=>fn(db)};
  return {m,db,env,review,rows,run:()=>qualifySealedRecovery(db,env,review)};
}
test('sealed review confirms two read-only leases, consumes the attempt, never changes the vault',async t=>{
  const f=await sealedTrial(t),before=structuredClone(f.rows.get('vault'));
  const receipt=await f.run();
  assert.deepEqual(receipt,{repository,sha,contents:'read',cycles:2});
  await assert.rejects(f.run());
  assert.deepEqual(f.rows.get('vault'),before);
  assert.equal(f.m.count(),2);
  assert.equal(f.m.calls.filter(c=>c.startsWith('DELETE')).length,2);
  assert.ok(!f.m.calls.some(c=>c==='POST /graphql'||c.startsWith('PUT')));
});
test('sealed review rejects stale approvals, changed identity, wrong context and tampering before issuance',async t=>{
  const f=await sealedTrial(t);
  for(const diff of [{app:6257558},{installation:193850427},{repository:1},{allowWrite:true},
    {until:Date.now()-1},{from:Date.now()+5000},{fingerprint:'a'.repeat(43)+'='}]){
    await assert.rejects(qualifySealedRecovery(f.db,f.env,{...f.review,...diff}));
  }
  await assert.rejects(qualifySealedRecovery(f.db,{...f.env,MODE:'register'},f.review));
  assert.equal(f.rows.size,2);
  new Uint8Array(f.rows.get('vault').data)[0]^=1;
  await assert.rejects(f.run());
  assert.equal(f.m.calls.length,0);
  assert.equal(f.rows.get('vault-read-trial-v1').state,'claimed');
});
test('sealed review holds after lost retirement, restart cannot repeat issuance',async t=>{
  const f=await sealedTrial(t,'lost-delete');
  for(let attempt=0;attempt<2;attempt++)await assert.rejects(f.run(),{message:'Sealed recovery review held'});
  assert.equal(f.m.count(),1);
  assert.equal(f.rows.get('vault-read-trial-v1').state,'claimed');
});
test('deadline between sessions allows retirement but denies a second lease',async t=>{
  const f=importFixture(),start=Date.now(),m=await trial('',false,f.issuer,start);
  let now=start;
  t.mock.method(Date,'now',()=>now);
  t.mock.method(globalThis,'fetch',async(...args)=>{
    const response=await m.options.send(...args);
    if(args[1].method==='POST')now=start+10000;
    return response;
  });
  await assert.rejects(qualifyImportedRecovery(f.pem(),f.review,{from:start,until:start+10000}));
  assert.equal(m.count(),1);
  assert.equal(m.calls.filter(c=>c.startsWith('DELETE')).length,1);
  assert.ok(m.calls.some(c=>c==='GET /installation/repositories?per_page=1'));
});

import {privateRecoveryReader} from './recovery_sealed_review.mjs';
import {recoveryBinding} from './recovery_binding.mjs';
async function privateTrial(t,fault){
  const f=await sealedTrial(t,fault);
  f.env.MODE='private-read';
  const checks=[['installation',200],['issue',201],['scope',200],['file',200],['retire',204],['denial',401]]
    .map(([phase,status])=>({phase,status}));
  f.rows.set('vault-read-trial-v2',{state:'verified',at:f.review.from-1000,checks:[...checks,...checks],
    receipt:{repository,contents:'read',cycles:2,sha}});
  f.start=async()=>recoveryBinding({APEX_RECOVERY_SERVICE:await privateRecoveryReader(f.db,f.env,f.review)});
  return f;
}
test('private binding returns only the pinned inventory after retirement and never grants writes',async t=>{
  const f=await privateTrial(t),reader=await f.start();
  const grant=await reader.identify();
  await assert.rejects(reader.replace(grant,{sha,content}));
  await assert.rejects(reader.read('unknown'));
  assert.equal(f.m.count(),0);
  const pending=reader.read(grant);
  await assert.rejects(reader.read(grant));
  assert.deepEqual(await pending,{type:'file',path,sha,content:btoa(data),encoding:'base64'});
  assert.equal(f.m.calls.at(-1),'GET /installation/repositories?per_page=1');
  assert.equal(f.rows.get('vault-private-read-v1').state,'retired');
  await assert.rejects((await f.start()).read(grant));
  assert.equal(f.m.count(),1);
});
for(const fault of ['lost-delete','alive','unclear','grant-link','write']){
  test('private read refuses replay after '+fault,async t=>{
    const f=await privateTrial(t,fault);
    for(let i=0;i<2;i++){
      const reader=await f.start();
      await assert.rejects(async()=>reader.read(await reader.identify()));
    }
    assert.equal(f.rows.get('vault-private-read-v1').state,'claimed');
    assert.equal(f.m.count(),1);
    assert.equal(f.m.calls.filter(v=>v.startsWith('DELETE')).length,1);
  });
}
test('a partial or stale qualification cannot open a private lease',async t=>{
  const f=await privateTrial(t),row=f.rows.get('vault-read-trial-v2');
  for(const patch of [{state:'claimed'},{checks:row.checks.slice(1)},{receipt:{...row.receipt,sha:'a'.repeat(40)}}]){
    f.rows.set('vault-read-trial-v2',{...row,...patch});
    const reader=await f.start();
    await assert.rejects(reader.identify());
  }
  assert.equal(f.m.calls.length,0);
});

for(const fault of ['stale','wrong-blob','lost-delete','alive']){
  test('recovery cannot settle '+fault,async()=>{
    const f=await trial(fault,true);
    if(['stale','wrong-blob'].includes(fault)){
      await assert.rejects(f.rpc.replace(f.grant,{sha,content}));
      assert.ok(!f.calls.includes('POST /graphql'));
    }else{
      await f.rpc.replace(f.grant,{sha,content});
      await assert.rejects(f.close());
      await assert.rejects(f.close());
    }
    assert.equal(f.calls.filter(c=>c.startsWith('DELETE')).length,1);
  });
}
test('no writable issuer without both a pinned parent commit and the independent previous blob',async()=>{
  const f=await trial();
  for(const override of [{},{expectedHead:'0'.repeat(40)},{expectedHead:'1'.repeat(40),expectedBlob:undefined}])
    await assert.rejects(recoveryService({...f.options,allowWrite:true,...override}));
  assert.deepEqual(f.calls,[]);
});
