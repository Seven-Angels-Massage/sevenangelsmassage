import {test} from 'node:test';
import assert from 'node:assert/strict';
import {simulatedAccounts} from './account_test_fixture.mjs';
const now=1797123200000;
const action=extra=>JSON.stringify({version:1,scope:'apex-a-aaaa-only',op:'freeze',from:'actions',to:'northflank',
  epoch:1,nonce:'a'.repeat(32),stateDigest:'b'.repeat(64),stamp:now,...extra});

for(const provider of ['github','google']){
  test(provider+' checks stable owner, token scope, response and single-use code exchange',async()=>{
    const f=await simulatedAccounts(undefined,()=>now);
    for(const fault of ['network','scope','status','owner','refresh',...(provider==='github'?['bot']:[])]){
      const x=await f.flow(provider,action,fault);
      await assert.rejects(x.login(),/^Error: account approval held$/);
      await assert.rejects(x.preview());
    }
    const x=await f.flow(provider,action);
    await assert.rejects(x.api.callback(x.api.session,{...x.reply,state:'wrong'}));
    await assert.rejects(x.login());
    const y=await f.flow(provider,action);
    await assert.rejects(y.api.callback(x.api.session,y.reply));
    const z=await f.flow(provider,action);
    await assert.rejects(z.api.callback(z.api.session,{...z.reply,owner:'self'}));
    const ok=await f.flow(provider,action);
    await ok.login();
    await assert.rejects(ok.login());
    await assert.rejects(ok.preview());
  });
  test(provider+' sign-in alone and invalid explicit confirmation never sign',async()=>{
    const f=await simulatedAccounts(undefined,()=>now);
    const x=await f.flow(provider,action);
    await assert.rejects(x.preview());
    for(const patch of [{origin:'https://wrong.invalid'},{csrf:'wrong'},{method:'GET'},{decision:'cancel'},
      {digest:'f'.repeat(64)},{body:action()}]){
      const y=await f.flow(provider,action);
      await y.login();
      const reviewed=await y.preview();
      await assert.rejects(y.api.confirm(y.api.session,{...reviewed,...patch}));
      await assert.rejects(y.api.confirm(y.api.session,reviewed));
    }
    const z=await f.flow(provider,action);
    await z.login();
    const reviewed=await z.preview();
    const results=await Promise.allSettled([1,2].map(()=>z.api.confirm(z.api.session,reviewed)));
    assert.equal(results.filter(x=>x.status==='fulfilled').length,1);
  });
  test(provider+' refuses substituted evidence, stale approval, clock rollback and cross-scope intent',async()=>{
    let time=now;
    const f=await simulatedAccounts(undefined,()=>time);
    for(const change of [{scope:'www'},{op:'issue'},{to:'actions'},{stamp:now-30001},{stamp:now+1}]){
      const x=await f.flow(provider,()=>action(change));
      await x.login();await assert.rejects(x.preview());
    }
    for(const delta of [0,30001,-1]){
      time=now;
      let body=action();
      const x=await f.flow(provider,()=>body);
      await x.login();const post=await x.preview();
      if(!delta)body=action({nonce:'c'.repeat(32)});
      time+=delta;await assert.rejects(x.api.confirm(x.api.session,post));
    }
    time=now;
    const x=await f.flow(provider,action);
    time+=300000;await assert.rejects(x.login());
    time=now;
    f.settings[provider].owner='111';
    await assert.rejects(f.flow(provider,action));
  });
}
