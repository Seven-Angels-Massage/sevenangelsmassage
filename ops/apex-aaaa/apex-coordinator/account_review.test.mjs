import {test} from 'node:test';
import assert from 'node:assert/strict';
import {inputs,simulatedAccounts} from './account_test_fixture.mjs';
const now=1797123200000;
const body=JSON.stringify({version:1,scope:'apex-a-aaaa-only',op:'freeze',from:'actions',to:'northflank',
  epoch:1,nonce:'a'.repeat(32),stateDigest:'b'.repeat(64),stamp:now});
test('one owner page, opaque confirmation, no OAuth callbacks, automatic delivery or browser secrets',async()=>{
  const f=await simulatedAccounts(undefined,()=>now);
  for(const path of ['/login','/callback/github','/callback/google','/confirm','/?user=owner']){
    const b=await f.browser(body);assert.equal((await b.get(f.ctx,path)).status,409);
  }
  for(const fault of ['none','cookie','missing-gate','cancel','origin','tamper','duplicate','uncertain']){
    const delivered=[];
    const {get,post}=await f.browser(body,{deliver:async x=>{delivered.push(x);return fault!=='uncertain';}});
    const start=await get();
    assert.match(start.headers.get('set-cookie'),/Secure; HttpOnly; Path=\/; SameSite=Strict/);
    const cookie=start.headers.get('set-cookie').split(';')[0];
    const ready=await start.text();assert.match(ready,/Cloudflare Access/);
    const page=await post('/preview',inputs(ready),fault==='cookie'?'':cookie);
    if(fault==='cookie'){assert.equal(page.status,409);continue;}
    const html=await page.text();
    assert.equal(page.headers.get('cache-control'),'no-store');
    assert.match(page.headers.get('content-security-policy'),/frame-ancestors 'none'/);
    assert.match(html,/Freeze GitHub Actions before transfer to Northflank/);
    assert.doesNotMatch(html,/signature|private.pem|@example.invalid|access_token|client_secret/);
    assert.equal(delivered.length,0);
    const fields={...inputs(html),decision:fault==='cancel'?'cancel':'approve'};
    if(fault==='tamper')fields.digest='c'.repeat(64);
    const req=new URLSearchParams(fields);
    if(fault==='duplicate')req.append('decision','approve');
    const response=await post('/confirm',req,cookie,fault==='missing-gate'?{}:f.ctx,
        fault==='origin'?'https://other.example.invalid':undefined);
    assert.equal(response.status,['none','cancel'].includes(fault)?200:409);
    assert.doesNotMatch(await response.text(),/signature|[a-f0-9]{128}|@example.invalid/);
    assert.equal((await post('/confirm',fields,cookie)).status,409);
    assert.equal(delivered.length,['none','uncertain'].includes(fault)?1:0);
  }
});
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
