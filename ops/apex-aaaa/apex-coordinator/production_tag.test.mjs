import {test} from 'node:test';
import assert from 'node:assert/strict';
import {privateWitness,witnessProfile} from './private_witness.mjs';

test('production witness pins the tag but authenticates to the service',async()=>{
  const pair=alg=>crypto.subtle.generateKey(alg,false,['sign','verify']);
  const observer=await pair('Ed25519'),witness=await pair('Ed25519');
  const identity=await pair({name:'ECDSA',namedCurve:'P-256'});
  const pub=async k=>Buffer.from(await crypto.subtle.exportKey('raw',k.publicKey)).toString('hex');
  const {kty,crv,x,y}=await crypto.subtle.exportKey('jwk',identity.publicKey);
  const deployment={resolver:'1'.repeat(64),revision:'2'.repeat(40),release:'sam-apex-ipv6-witness-prod-02',version:1};
  const config={observer:await pub(observer),witness:await pub(witness),authority:2,
    jwk:{kty,crv,x,y,kid:'example',alg:'ES256',use:'sig'},deployment};
  for(const change of [{version:2},{release:deployment.release+'x'}])
    await assert.rejects(witnessProfile({...config,deployment:{...deployment,...change}}));
  const urls=[];
  let audience;
  const send=async(url,init)=>{
    urls.push(url);
    assert.equal(init.redirect,'manual');
    if(urls.length===1)return Response.json({access_token:'a'.repeat(32),token_type:'Bearer'});
    if(urls.length===2){
      audience=JSON.parse(init.body).audience;
      return Response.json({token:'b'.repeat(32)});
    }
    return new Response(null,{status:403});
  };
  const client=await privateWitness({config,identityKey:identity.privateKey,key:observer.privateKey,send});
  await assert.rejects(client.confirm({source:true,request:'3'.repeat(64),at:Date.now(),signal:new AbortController().signal}));
  assert.equal(audience,'https://sam-apex-ipv6-witness-796339105798.us-central1.run.app');
  assert.equal(urls.length,3);
  assert.equal(urls[2],'https://prod---sam-apex-ipv6-witness-796339105798.us-central1.run.app/v1/cloudflare');
});
