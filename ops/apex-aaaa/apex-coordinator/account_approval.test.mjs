import {test} from 'node:test';
import assert from 'node:assert/strict';
import {beginApproval,accessBinding,evidenceBinding} from './account_approval.mjs';
import {accountContext,sha256} from './operator_handoff.mjs';
import {simulatedAccounts,random} from './account_test_fixture.mjs';
const now=1797123200000;
const action=patch=>JSON.stringify({version:1,scope:'apex-a-aaaa-only',op:'freeze',from:'actions',to:'northflank',
  epoch:1,nonce:'a'.repeat(32),stateDigest:'b'.repeat(64),stamp:now,...patch});
async function setup(){
  let time=now,body=action(),patch={};
  const clock=()=>time;
  const f=await simulatedAccounts(undefined,clock);
  const options={handle:f.handle,clock,review:async()=>body,observe:async()=>({...await f.observe(),...patch})};
  const start=()=>beginApproval(f.cfg,options);
  const ready=async()=>{
    const api=await start();await api.start(f.ctx);
    const {csrf,digest}=await api.preview(f.ctx);
    return [api,{csrf,digest,origin:f.cfg.origin,method:'POST',decision:'approve'}];
  };
  return {...f,options,start,ready,tick:t=>time=t,policy:p=>patch=p,body:b=>body=b};
}
test('Access application, owner ID, origin, policy and verifier remain pinned without OAuth',async()=>{
  const f=await setup();
  for(const patch of [{user:random()},{email:'other@example.invalid'},{audience:random()},{pin:random()},
    {origin:'https://other.invalid'},{policy:random()},{objectId:random()}]){
    await assert.rejects(beginApproval({...f.cfg,...patch},f.options));
  }
  await assert.rejects(accessBinding({...f.cfg,origin:'http://owner.example.invalid'}));
  await assert.rejects(evidenceBinding({...f.verifier,pin:f.cfg.pin}));
  for(const key of ['APEX_OPERATOR_GITHUB_BINDING','APEX_OPERATOR_GOOGLE_BINDING'])
    assert.throws(()=>accountContext({...f.pins,[key]:random()}));
});
test('no email-only or stale policy fallback at any review stage',async()=>{
  for(const patch of [{organization:null},{rules:[]},{app:null},{provider:null},
    {worker:random().slice(0,32)},{at:now-30001},{at:now+1}]){
    const f=await setup(),a=await f.start(),b=await f.start(),[c,req]=await f.ready();
    await b.start(f.ctx);f.policy(patch);
    await assert.rejects(a.start(f.ctx));
    await assert.rejects(b.preview(f.ctx));
    await assert.rejects(c.confirm(f.ctx,req));
    f.policy({});await assert.rejects(c.confirm(f.ctx,req));
  }
});
test('native identity required on each step even with the correct session',async()=>{
  const f=await setup();
  for(const ctx of [null,{},{access:{...f.ctx.access,aud:random()}},
    {access:{...f.ctx.access,getIdentity:async()=>({email:f.cfg.email})}},
    {access:{...f.ctx.access,getIdentity:async()=>({...f.identity,email:'other@example.invalid'})}},
    {access:{...f.ctx.access,getIdentity:async()=>({...f.identity,user_uuid:random()})}}]){
    const a=await f.start(),b=await f.start(),[c,req]=await f.ready();
    await b.start(f.ctx);
    await assert.rejects(a.start(ctx));await assert.rejects(b.preview(ctx));await assert.rejects(c.confirm(ctx,req));
  }
});
test('reject changed evidence, stale nonce time, other scopes, expiry, session timeout and clock rollback',async()=>{
  for(const patch of [{scope:'www'},{op:'issue'},{to:'actions'},{stamp:now-30001},{stamp:now+1},{nonce:''}]){
    const f=await setup();f.body(action(patch));await assert.rejects(f.ready());
  }
  for(const change of [f=>f.tick(now-1),f=>f.tick(now+30001),f=>f.body(action({epoch:2}))]){
    const f=await setup(),[api,req]=await f.ready();change(f);await assert.rejects(api.confirm(f.ctx,req));
  }
  const f=await setup(),a=await f.start();f.tick(now+300000);await assert.rejects(a.start(f.ctx));
});
test('confirmation is explicit and cannot race another delivery',async()=>{
  const f=await setup();
  for(const change of [{origin:'https://other.example.invalid'},{csrf:'other'},{method:'GET'},
    {decision:'cancel'},{digest:random()},{body:action()}]){
    const [a,req]=await f.ready();await assert.rejects(a.confirm(f.ctx,{...req,...change}));
  }
  const [a,req]=await f.ready();
  const replies=await Promise.allSettled([a.confirm(f.ctx,req),a.confirm(f.ctx,req)]);
  assert.equal(replies.filter(r=>r.status==='fulfilled').length,1);
});
test('separate verifier requires valid approval and independently accepted identical evidence',async()=>{
  const f=await setup(),[a,req]=await f.ready(),proof=await a.confirm(f.ctx,req);
  for(const patch of [{role:'verification'},{signature:'0'.repeat(128)},{digest:await sha256(action({epoch:2}))}]){
    const verify=await f.verify(action());await assert.rejects(verify({...proof,...patch}));await assert.rejects(verify(proof));
  }
  for(const patch of [{accepted:false},{source:random()},{body:action({epoch:2})}]){
    const verify=await f.verify(action(),patch);await assert.rejects(verify(proof));
  }
  const ok=await f.verify(action());assert.equal((await ok(proof)).role,'verification');await assert.rejects(ok(proof));
  f.tick(now+30001);await assert.rejects((await f.verify(action()))(proof));
});

test('reject broad Access policies, wrong Workers, email-only login, disabled MFA or an alternate provider',async()=>{
  for(const change of [
    c=>delete c.organization.mfa_config,c=>delete c.app.mfa_config,
    c=>c.app.mfa_config.mfa_disabled=true,c=>c.app.mfa_config.session_duration='24h',
    c=>c.app.mfa_config.allowed_authenticators=[],c=>c.organization.mfa_config.amr_matching_session_duration='1h',
    c=>c.rules[0].decision='bypass',c=>c.rules.push(c.rules[0]),c=>c.rules[0].mfa_config={mfa_disabled:true},
    c=>c.app.allowed_idps.push('other'),c=>c.provider.type='github',c=>c.app.allow_authenticate_via_warp=true,
    c=>c.app.destinations[0].worker_id='b'.repeat(32),c=>c.rules[0].include.push({everyone:{}}),
    c=>c.rules[0].include[0].email.email='other@example.invalid']){
    const f=await setup(),[a,req]=await f.ready();change(f.controls);
    await assert.rejects(a.confirm(f.ctx,req));
  }
});
