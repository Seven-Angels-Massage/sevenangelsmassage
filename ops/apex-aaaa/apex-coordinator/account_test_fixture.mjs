// Synthetic inputs only. Real deployments keep both keys and evidence sources apart.
import {accessPolicy,accessBinding,evidenceBinding,evidenceVerifier} from './account_approval.mjs';
import {accountReview} from './account_review.mjs';
import {pairApprovals} from './account_pair.mjs';
import {randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
export const inputs=html=>Object.fromEntries([...html.matchAll(/type="hidden" name="(\w+)" value="([^"]+)"/g)].map(m=>[m[1],m[2]]));
export const random=()=>randomBytes(32).toString('hex');
async function key(){
  const pair=await crypto.subtle.generateKey('Ed25519',false,['sign','verify']);
  const pin=Buffer.from(await crypto.subtle.exportKey('raw',pair.publicKey)).toString('hex');
  return [pin,pair.privateKey];
}
export async function simulatedAccounts(objectId=random(),clock=Date.now){
  const [pin,handle]=await key(),[second,privateKey]=await key(),origin='https://owner.example.invalid';
  const bindings={APEX_OPERATOR_OBJECT_ID:objectId,APEX_REVIEWED_REVISION:'3'.repeat(40)};
  const cfg={origin,email:'owner@example.invalid',user:random().slice(0,32),audience:random(),
    objectId,policy:random(),pin,bindings};
  const controls={organization:{mfa_config:{allowed_authenticators:['totp']}},provider:{type:'onetimepin',id:'idp'},
    worker:'c'.repeat(32),rules:[{id:'allow-owner',decision:'allow',include:[{email:{email:cfg.email}}]}],
    app:{aud:cfg.audience,type:'self_hosted',session_duration:'30m',allowed_idps:['idp'],policies:[{id:'allow-owner'}],
      destinations:[{type:'worker',worker_id:'c'.repeat(32)}],
      mfa_config:{allowed_authenticators:['totp'],session_duration:'5m'}}};
  const observe=async()=>({...controls,at:clock()});
  cfg.policy=(await accessPolicy(await observe())).digest;
  const verifier={pin:second,approvalPin:pin,source:random(),objectId,bindings};
  bindings.APEX_OPERATOR_ACCESS_BINDING=await accessBinding(cfg);
  bindings.APEX_OPERATOR_EVIDENCE_BINDING=await evidenceBinding(verifier);
  const pins={...bindings,APEX_OPERATOR_APPROVAL_PUBLIC_KEY:pin,APEX_OPERATOR_VERIFIER_PUBLIC_KEY:second};
  const identity={email:cfg.email,user_uuid:cfg.user};
  const ctx={access:{aud:cfg.audience,getIdentity:async()=>({...identity})}};
  const verify=(body,patch={})=>evidenceVerifier(verifier,{handle:privateKey,clock,
    review:async()=>({body,source:verifier.source,accepted:true,...patch})});
  async function browser(body,options={}){
    const process=await accountReview(cfg,{handle,clock,observe,review:async()=>body,...options});
    const get=(context=ctx,path='/')=>process(new Request(origin+path),context);
    const post=(path,data,cookie,context=ctx,requestOrigin=origin)=>process(new Request(origin+path,
      {method:'POST',headers:{cookie,origin:requestOrigin},body:new URLSearchParams(data)}),context);
    return {get,post};
  }
  async function sign(body){
    let envelope;
    const channel=await pairApprovals(body,async x=>{envelope=x;return true;},clock);
    const verifyOwner=await verify(body);
    const {get,post}=await browser(body,{deliver:async proof=>
      await channel.approval(proof)&&await channel.verification(await verifyOwner(proof))});
    const login=await get();
    const cookie=login.headers.get('Set-Cookie').split(';')[0];
    const preview=await post('/preview',inputs(await login.text()),cookie);
    const reply=await post('/confirm',{...inputs(await preview.text()),decision:'approve'},cookie);
    assert.equal(reply.status,200);
    assert.ok(envelope);
    return envelope;
  }
  return {controls,pins,sign,cfg,verifier,ctx,identity,handle,observe,verify,browser};
}
