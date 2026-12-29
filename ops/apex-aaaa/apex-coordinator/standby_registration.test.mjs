import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes} from 'node:crypto';
import intake,{setup,expire} from './standby_registration.mjs';
import {slot,hash,nonce,prove} from './standby_envelope.mjs';

const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const pin=hash(publicKey.export({type:'spki',format:'der'}));
const fake={owner:{id:235253333,login:'Seven-Angels-Massage',type:'Organization'},
  id:900000001,name:'SAM Apex Standby Vault',slug:'sam-apex-standby-vault',
  html_url:'https://github.com/apps/sam-apex-standby-vault',
  external_url:'https://github.com/Seven-Angels-Massage/sam-apex-recovery',
  events:[],permissions:{contents:'write',metadata:'read'},public:false,
  pem:privateKey.export({type:'pkcs1',format:'pem'}),client_secret:'unused-client',webhook_secret:'unused-hook'};
const origin='https://sam-apex-standby-intake.sevenangelsmassage.workers.dev';
const key=slot+'/credential',status=slot+'/state',cookie='__Host-sam-standby=';
const code='SyntheticCode123456789';
function fixture(t,mode='register'){
  let rows=new Map(),due=null,queue=Promise.resolve(),now=Date.now(),sid,state;
  const object=nonce(),raw=randomBytes(32),calls=[];
  const env={MODE:mode,ORIGIN:origin,AUD:nonce(),PRIMARY_AUD:nonce(),OWNER:'owner@example.invalid',
    OWNER_UUID:nonce(),PRIMARY_PIN:nonce(),WRAP_DIGEST:hash(raw),STANDBY_WRAP:raw.toString('base64'),
    FROM:String(now-1),UNTIL:String(now+120000)};
  const identity={email:env.OWNER,user_uuid:env.OWNER_UUID};
  const ctx={access:{aud:env.AUD,getIdentity:async()=>identity}};
  const db={
    get:async k=>structuredClone(rows.get(k)),
    transaction(fn){
      const next=queue.then(async()=>{
        const copy=structuredClone(rows);
        let alarm=due;
        const result=await fn({get:async k=>copy.get(k),list:async()=>copy,
          put:async(k,v)=>copy.set(k,structuredClone(v)),getAlarm:async()=>alarm,
          setAlarm:async at=>{alarm=at;},deleteAlarm:async()=>{alarm=null;}});
        const creating=copy.has(key)&&!rows.has(key);
        if(creating&&db.fault==='before')throw Error('storage unavailable');
        rows=copy;due=alarm;
        if(creating&&db.fault==='after')throw Error('lost receipt');
        return result;
      });
      queue=next.catch(()=>{});
      return next;
    }
  };
  env.STANDBY_STORE={getByName:name=>{
    assert.equal(name,slot);
    return {setup:input=>setup(db,object,env,input)};
  }};
  const app=structuredClone(fake);
  const f={env,ctx,identity,object,db,calls,app,get rows(){return rows;},get due(){return due;},
    get record(){return rows.get(status);},get sid(){return sid;},get state(){return state;},
    elapse:()=>{now=Number(env.UNTIL);},
    reply:()=>Response.json(app,{status:201}),
    async run(path='/',post=false,headers={},body='csrf='+sid){
      const req=new Request(origin+path,{method:post?'POST':'GET',
        headers:{Cookie:cookie+sid,Origin:origin,'Content-Type':'application/x-www-form-urlencoded',...headers},
        body:post?body:undefined});
      const r=await intake.fetch(req,env,ctx),html=await r.text();
      assert.match(r.headers.get('Cache-Control'),/no-store/);
      assert.equal(r.headers.get('Referrer-Policy'),r.status===200&&html.includes('<form')?'strict-origin':'no-referrer');
      assert.doesNotMatch(html+JSON.stringify([...r.headers]),/PRIVATE KEY|unused-client|unused-hook|SyntheticCode/);
      if(path==='/'&&r.status===200)sid=r.headers.get('set-cookie').split(';')[0].slice(cookie.length);
      return {html,status:r.status,location:r.headers.get('location')};
    },
    post:(op,...args)=>f.run('/'+op,true,...args),
    async prepare(){
      assert.equal((await f.run()).status,200);
      assert.equal((await f.post('prepare')).status,200);
      assert.equal(due,Number(env.UNTIL));
    },
    async begin(){
      await f.prepare();
      const {html}=await f.post('begin');
      state=html.match(/state=([0-9a-f]{64})/)?.[1];
      assert.ok(state);
      assert.equal(f.record.phase,'pending');
      assert.ok(!JSON.stringify(f.record).includes(state));
      return html;
    },
    finish:(query='state='+state+'&code='+code,...args)=>f.run('/finish?'+query,false,...args),
    review:()=>Object.assign(env,{MODE:'verify',REVIEWED_APP:String(fake.id),REVIEWED_PIN:pin,
      PRIVATE_CONFIRMED:'true',REVIEWED_SLUG:fake.slug})
  };
  t.mock.method(Date,'now',()=>now);
  t.mock.method(globalThis,'fetch',async(url,opts)=>{calls.push({url,opts});return f.reply();});
  return f;
}
test('standby requires isolated bindings, a short window and the pinned owner and audience',async t=>{
  const f=fixture(t),original={...f.env};
  for(const patch of [{MODE:'off'},{MODE:undefined},{ORIGIN:origin+'/'},{PRIMARY_AUD:f.env.AUD},
      {UNTIL:String(Date.now()+900001)},{FROM:String(Date.now()+1)},{APEX_RECOVERY_SERVICE:{}},
      {DNS_TOKEN:'unexpected'},{OWNER_UUID:nonce()},{OWNER:'other@example.invalid'}]){
    Object.assign(f.env,patch);
    assert.equal((await f.run()).status,403);
    for(const k of Object.keys(patch))delete f.env[k];
    Object.assign(f.env,original);
  }
  f.ctx.access.aud=nonce();
  assert.equal((await f.run()).status,403);
  delete f.ctx.access;
  assert.equal((await f.run()).status,403);
  assert.equal(f.rows.size+f.calls.length,0);
});
test('standby rejects bad CSRF, repeated cookies, mixed origins and oversized posts',async t=>{
  const f=fixture(t);
  await f.run();
  for(const h of [{Origin:'null'},{Origin:'https://example.invalid'},{Cookie:cookie+nonce()},
    {Cookie:cookie+f.sid+'; '+cookie+f.sid},{'Content-Type':'text/plain'}])
    assert.equal((await f.post('prepare',h)).status,403);
  assert.equal((await f.post('prepare',{},'csrf='+f.sid+'&extra=1')).status,403);
  assert.equal(f.rows.size,0);
});
test('prepare-only trial closes and clears its canary, with no manifest or network',async t=>{
  const f=fixture(t,'prepare');
  await f.prepare();
  assert.doesNotMatch((await f.post('begin')).html,/github.com/);
  assert.deepEqual(f.record,{phase:'tested'});
  assert.equal(f.due,null);
  assert.equal((await f.post('prepare')).status,403);
  assert.equal(f.calls.length,0);
});
test('create-once storage refuses foreign data and will not overwrite a stale row',async t=>{
  const f=fixture(t);
  f.rows.set('other',123);
  await f.run();
  assert.equal((await f.post('prepare')).status,403);
  assert.deepEqual([...f.rows],[['other',123]]);
  assert.equal(f.due,null);
});
test('wrong wrapping secret blocks registration and the owner can close the trial',async t=>{
  const f=fixture(t);
  await f.prepare();
  f.env.STANDBY_WRAP=randomBytes(32).toString('base64');
  assert.equal((await f.post('begin')).status,403);
  assert.equal((await f.post('abort')).status,200);
  assert.deepEqual(f.record,{phase:'aborted'});
  assert.equal(f.due,null);
});
test('one private manifest, one exchange, encrypted storage and separately reviewed proof',async t=>{
  const f=fixture(t);
  const html=await f.begin();
  assert.match(html,/github.com\/organizations\/Seven-Angels-Massage\/settings\/apps\/new/);
  const manifest=JSON.parse(html.match(/name="manifest" value="([^"]+)"/)[1].replaceAll('&quot;','"'));
  assert.equal(manifest.public,false);
  assert.equal(manifest.redirect_url,origin+'/finish');
  assert.deepEqual(manifest.default_permissions,fake.permissions);
  assert.equal(manifest.hook_attributes.active,false);
  assert.deepEqual(manifest.default_events,[]);
  assert.equal((await f.post('begin')).status,403);
  const receipts=await Promise.all([f.finish(),f.finish()]);
  assert.deepEqual(receipts.map(r=>r.location).sort(),[origin+'/',origin+'/held']);
  assert.equal(f.calls.length,1);
  const {url,opts}=f.calls[0];
  assert.equal(url,'https://api.github.com/app-manifests/'+code+'/conversions');
  assert.equal(opts.method,'POST');
  assert.equal(opts.redirect,'manual');
  assert.equal(opts.headers.Authorization,undefined);
  assert.equal(f.due,null);
  assert.equal(f.record.phase,'sealed');
  const row=f.rows.get(key);
  assert.deepEqual(Object.keys(row).sort(),['data','id','iv','pin']);
  assert.equal(row.pin,pin);
  assert.equal(Buffer.from(row.data).includes('PRIVATE KEY'),false);
  assert.doesNotMatch(JSON.stringify([...f.rows]),/PRIVATE KEY|unused-client|unused-hook|SyntheticCode|sessionHash/);
  assert.equal((await f.post('abort')).status,403);
  assert.equal((await f.post('verify')).status,403);
  f.review();
  await f.run();
  for(const patch of [{REVIEWED_APP:'6264634'},{REVIEWED_PIN:nonce()},{PRIVATE_CONFIRMED:'false'},
    {REVIEWED_SLUG:'sam-apex-recovery-vault'},{REVIEWED_APP:'123456'}]){
    Object.assign(f.env,patch);
    assert.equal((await f.post('verify')).status,403);
    f.review();
  }
  assert.equal((await f.post('verify')).status,200);
  assert.equal(f.record.phase,'verified');
  assert.equal((await f.post('verify')).status,403);
  f.elapse();await expire(f.db);
  assert.deepEqual(f.rows.get(key),row);
  assert.equal(f.calls.length,1);
});
test('callback requires exact browser, state and code before conversion',async t=>{
  const f=fixture(t);
  await f.begin();
  const q='state='+f.state+'&code='+code;
  for(const bad of [q+'&code='+code,q+'&state='+f.state,q+'&extra=test',q.replace(f.state,nonce()),
    q.replace(code,'../other'),q.replace(code,'short')])
    assert.equal((await f.finish(bad)).location,origin+'/held');
  assert.equal((await f.finish(q,{Cookie:cookie+nonce()})).location,origin+'/held');
  assert.equal((await f.post('abort')).status,200);
  assert.equal((await f.finish()).location,origin+'/held');
  assert.deepEqual(f.record,{phase:'held'});
  assert.equal(f.calls.length,0);
  assert.equal(f.due,null);
});
for(const phase of ['trial','pending','claimed']){
  test('alarm scrubs '+phase+' and prevents late completion',async t=>{
    const f=fixture(t);
    if(phase==='trial')await f.prepare();else await f.begin();
    await expire(f.db);
    assert.equal(f.due,Number(f.env.UNTIL));
    async function alarm(){f.elapse();await expire(f.db);}
    if(phase==='claimed'){
      f.reply=async()=>{
        assert.equal(f.record.phase,'claimed');
        await alarm();
        return Response.json(fake,{status:201});
      };
      assert.equal((await f.finish()).location,origin+'/held');
    }else await alarm();
    assert.equal((await f.post('begin')).status,403);
    assert.deepEqual(f.record,{phase:phase==='trial'?'expired':'held'});
    assert.equal(f.due,null);
    assert.equal(f.rows.size,1);
    assert.equal(f.calls.length,phase==='claimed'?1:0);
  });
}
for(const [name,patch] of Object.entries({
  primary:{id:6264634},legacy:{id:6257558},owner:{owner:{...fake.owner,id:123}},
  public:{public:true},slug:{slug:'sam-apex-recovery-vault'},events:{events:['push']},
  permissions:{permissions:{...fake.permissions,administration:'read'}},repository:{external_url:'https://example.invalid'},
  malformed:{pem:'bad'},'primary fingerprint':{}
})){
  test('standby quarantines '+name+' mismatch without a stored credential',async t=>{
    const f=fixture(t);
    if(name==='primary fingerprint')f.env.PRIMARY_PIN=pin;
    Object.assign(f.app,patch);
    await f.begin();
    assert.equal((await f.finish()).location,origin+'/held');
    assert.deepEqual(f.record,{phase:'held'});
    assert.equal(f.rows.has(key),false);
    assert.equal(f.due,null);
  });
}
for(const [label,reply] of Object.entries({
  timeout:()=>{throw Error('lost reply');},
  redirect:()=>Response.redirect('https://example.invalid'),
  oversized:()=>Response.json({padding:'a'.repeat(65536)},{status:201}),
  invalid:()=>new Response('{',{status:201,headers:{'Content-Type':'application/json'}}),
  denied:()=>Response.json(fake,{status:403})
})){
  test('conversion '+label+' stays held without retry',async t=>{
    const f=fixture(t);
    await f.begin();f.reply=reply;
    for(let i=0;i<2;i++)assert.equal((await f.finish()).location,origin+'/held');
    assert.deepEqual(f.record,{phase:'held'});
    assert.equal(f.calls.length,1);
    assert.equal(f.rows.size,1);
    assert.equal(f.due,null);
  });
}
for(const fault of ['before','after']){
  test('storage error '+fault+' commit never retries or erases an existing key',async t=>{
    const f=fixture(t);
    await f.begin();f.db.fault=fault;
    assert.equal((await f.finish()).location,origin+'/held');
    assert.equal((await f.finish()).location,origin+'/held');
    assert.equal((await f.post('abort')).status,403);
    assert.equal(f.calls.length,1);
    assert.equal(f.due,null);
    assert.equal(f.rows.has(key),fault==='after');
    assert.equal(f.record.phase,fault==='after'?'sealed':'held');
    if(fault==='after'){
      f.review();await f.run();
      assert.equal((await f.post('verify')).status,200);
    }
  });
}
test('a missing visibility field requires review and envelope substitution fails',async t=>{
  const f=fixture(t);
  delete f.app.public;
  await f.begin();await f.finish();f.review();
  delete f.env.PRIVATE_CONFIRMED;
  assert.equal((await f.post('verify')).status,403);
  const row=f.rows.get(key);
  await assert.rejects(prove(f.env,nonce(),row,row.id,pin));
  for(const patch of [{AUD:nonce()},{PRIMARY_PIN:nonce()},{OWNER_UUID:nonce()},{ORIGIN:'https://example.invalid'},
    {STANDBY_WRAP:randomBytes(32).toString('base64')}]){
    await assert.rejects(prove({...f.env,...patch},f.object,row,row.id,pin));
  }
  f.review();
  new Uint8Array(row.data)[0]^=1;
  assert.equal((await f.post('verify')).status,403);
  assert.equal(f.record.phase,'sealed');
});
test('binding drift after manifest review stops before consuming the code',async t=>{
  const f=fixture(t);
  await f.begin();
  const original={...f.env};
  for(const patch of [{STANDBY_WRAP:randomBytes(32).toString('base64')},{PRIMARY_PIN:nonce()},
    {WRAP_DIGEST:nonce()},{PRIMARY_AUD:nonce()}]){
    Object.assign(f.env,patch);
    assert.equal((await f.finish()).location,origin+'/held');
    assert.equal(f.record.phase,'pending');
    Object.assign(f.env,original);
  }
  assert.equal(f.calls.length,0);
  f.elapse();await expire(f.db);
  assert.deepEqual(f.record,{phase:'held'});
});
