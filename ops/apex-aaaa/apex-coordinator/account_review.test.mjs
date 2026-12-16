import {test} from 'node:test';
import assert from 'node:assert/strict';
import {inputs,simulatedAccounts} from './account_test_fixture.mjs';
const now=1797123200000;
const body=JSON.stringify({version:1,scope:'apex-a-aaaa-only',op:'freeze',from:'actions',to:'northflank',
  epoch:1,nonce:'a'.repeat(32),stateDigest:'b'.repeat(64),stamp:now});
for(const provider of ['github','google']){
  test(provider+' browser isolation, explicit review, no leaked secrets or automatic delivery',async()=>{
    const f=await simulatedAccounts(undefined,()=>now);
    for(const fault of ['none','cookie','callback','cancel','origin','tamper','duplicate','uncertain']){
      const delivered=[];
      const {get,post,callback,login}=await f.flow(provider,()=>body,'',{
        deliver:async x=>{delivered.push(x);return fault!=='uncertain';}
      });
      assert.match(login.headers.get('set-cookie'),/Secure; HttpOnly; Path=\/; SameSite=Lax/);
      if(fault==='cookie'||fault==='callback'){
        const r=fault==='cookie'?await get(callback,''):await get(callback+'&code=wrong');
        assert.equal(r.status,409);
        assert.equal(delivered.length,0);continue;
      }
      const redirect=await get(callback);
      assert.equal(redirect.headers.get('location'),'/ready');
      const ready=await (await get('/ready')).text();
      const page=await post('/preview',inputs(ready)),html=await page.text();
      assert.equal(page.headers.get('cache-control'),'no-store');
      assert.match(page.headers.get('content-security-policy'),/frame-ancestors 'none'/);
      assert.match(html,/Freeze GitHub Actions before transfer to Northflank/);
      assert.doesNotMatch(html,/mock-code|mock-access|signature|private.pem/);
      assert.equal(delivered.length,0);
      const fields={...inputs(html),decision:fault==='cancel'?'cancel':'approve'};
      if(fault==='tamper')fields.digest='c'.repeat(64);
      const req=new URLSearchParams(fields);
      if(fault==='duplicate')req.append('decision','approve');
      const r=await post('/confirm',req,fault==='origin'?'https://other.example.invalid':undefined);
      assert.equal(r.status,['none','cancel'].includes(fault)?200:409);
      assert.doesNotMatch(await r.text(),/mock-code|mock-access|signature|[a-f0-9]{128}/);
      assert.equal((await post('/confirm',fields)).status,409);
      assert.equal(delivered.length,['none','uncertain'].includes(fault)?1:0);
    }
  });
}

import {pairApprovals} from './account_pair.mjs';
import {sha256} from './operator_handoff.mjs';
test('pair only once, same exact action, distinct roles, fresh evidence and no retry on ambiguity',async()=>{
  const digest=await sha256(body);
  const a={role:'approval',digest,signature:'a'.repeat(128)};
  const v={role:'verification',digest,signature:'b'.repeat(128)};
  for(const fault of ['none','wrong','duplicate','changed','expired','rollback','same','uncertain']){
    let at=now,count=0;
    const p=await pairApprovals(body,async envelope=>{
      assert.deepEqual(envelope,{body,approval:a.signature,verification:v.signature});
      count++;return fault!=='uncertain';
    },()=>at);
    assert.equal(await p.verification(v),true);
    assert.equal(count,0);
    if(fault==='expired')at+=30001;
    if(fault==='rollback')at--;
    const proof=fault==='wrong'?v:fault==='changed'?{...a,digest:'0'.repeat(64)}:
      fault==='same'?{...a,signature:v.signature}:a;
    assert.equal(await (fault==='duplicate'?p.verification(v):p.approval(proof)),fault==='none');
    assert.equal(await p.approval(a),false);
    assert.equal(count,['none','uncertain'].includes(fault)?1:0);
  }
});
