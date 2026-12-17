import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes,createHash} from 'node:crypto';
import intake,{RecoveryIntake} from './recovery_intake.mjs';
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const pin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('base64');
const fake={id:999999999,owner:{id:235253333,login:'Seven-Angels-Massage',type:'Organization'},name:'SAM Apex Recovery Vault',
  slug:'sam-apex-recovery-vault',html_url:'https://github.com/apps/sam-apex-recovery-vault',
  external_url:'https://github.com/Seven-Angels-Massage/sam-apex-recovery',events:[],public:false,
  permissions:{contents:'write',metadata:'read'},pem:privateKey.export({format:'pem',type:'pkcs1'}),client_secret:'never-send-this',webhook_secret:'unused-secret'};
const random=()=>randomBytes(32).toString('hex');
async function fixture(t,mode='register'){
  const env={AUD:random(),OWNER:'user@example.invalid',UNTIL:String(Date.now()+1800000),MODE:mode,
    ORIGIN:'https://issuer.example.invalid',WRAP:randomBytes(32).toString('base64')};
  const actor={email:env.OWNER,user_uuid:random().slice(0,32)};
  const ctx={access:{aud:env.AUD,getIdentity:async()=>actor}};
  const rows=new Map(),storage={get:async k=>structuredClone(rows.get(k)),list:async()=>rows,getAlarm:async()=>null,
    delete:async k=>rows.delete(k),put:async(k,v)=>rows.set(k,structuredClone(v))};
  let queue=Promise.resolve();
  storage.transaction=fn=>{const result=queue.then(()=>fn(storage));queue=result.catch(()=>{});return result;};
  env.STORE={idFromName:s=>s,get:()=>({fetch:(url,init)=>new RecoveryIntake({storage},env).fetch(new Request(url,init))})};
  let cookie,sid;
  async function run(path='/',options={},auth=ctx){
    const req=new Request(env.ORIGIN+path,{headers:{cookie:cookie??''},...options});
    const res=await intake.fetch(req,env,auth);
    const value=res.headers.get('Set-Cookie');
    if(value){cookie=value.split(';')[0];sid=cookie.split('=')[1];}
    return res;
  }
  const post=(path,origin=env.ORIGIN)=>run(path,{method:'POST',headers:{origin,cookie,'Content-Type':'application/x-www-form-urlencoded',
    'Content-Length':'69'},body:'csrf='+sid});
  const code=random();
  const calls=[];
  let response=()=>Response.json(fake,{status:201});
  t.mock.method(globalThis,'fetch',async(url,opts)=>{
    calls.push(url);
    assert.equal(url,'https://api.github.com/app-manifests/'+code+'/conversions');
    assert.equal(opts.redirect,'manual');assert.equal(opts.method,'POST');
    assert.equal(opts.headers.Authorization,undefined);return response();
  });
  const prepare=async()=>{
    assert.equal((await run()).status,200);
    assert.equal((await post('/test')).status,200);
    assert.equal(rows.get('sample').data.byteLength,112);
    assert.equal((await post('/verify')).status,200);
    assert.ok(!rows.has('sample'));
  };
  const begin=async()=>{
    await prepare();
    const res=await post('/begin');
    assert.equal(res.status,200);
    const body=await res.text();
    assert.ok(body.includes('https://github.com/organizations/Seven-Angels-Massage/settings/apps/new?state='));
    const manifest=JSON.parse(body.match(/name="manifest" value="([^"]+)"/)[1].replaceAll('&quot;','"'));
    assert.equal(manifest.public,false);assert.equal(manifest.hook_attributes.active,false);
    assert.equal(manifest.request_oauth_on_install,false);assert.deepEqual(manifest.default_events,[]);
    assert.deepEqual(manifest.default_permissions,{metadata:'read',contents:'write'});
    assert.equal(manifest.redirect_url,env.ORIGIN+'/finish');
    return '/finish?code='+code+'&state='+body.match(/state=([a-f0-9]{64})/)[1];
  };
  return {env,run,post,actor,prepare,begin,rows,calls,set:fn=>response=fn};
}
test('fresh storage read, one conversion, encrypted key, public receipt only',async t=>{
  const f=await fixture(t),finish=await f.begin();
  const replies=await Promise.all([f.run(finish),f.run(finish)]);
  assert.deepEqual(replies.map(x=>x.status).sort(),[303,409]);
  assert.equal(f.calls.length,1);
  const vault=f.rows.get('vault');
  assert.deepEqual(Object.keys(vault).sort(),['data','iv','metadata']);
  assert.equal(vault.metadata.pin,pin);
  assert.ok(!Buffer.from(vault.data).includes('PRIVATE KEY'));
  const receipt=await (await f.run()).text();
  assert.ok(receipt.includes(pin)&&receipt.includes(String(fake.id)));
  for(const value of ['PRIVATE KEY',fake.client_secret,fake.webhook_secret])assert.ok(!receipt.includes(value));
  assert.equal((await f.run(finish)).status,403);
  new Uint8Array(vault.data)[0]^=1;
  assert.equal((await f.run()).status,409);
});
test('test mode has no registration and refuses a second trial',async t=>{
  const f=await fixture(t,'test');await f.prepare();
  assert.equal((await f.post('/begin')).status,409);
  assert.equal((await f.post('/test')).status,409);
  assert.equal(f.calls.length,0);
});
test('Access, identity, origin, browser session, expiry and return state are enforced',async t=>{
  const f=await fixture(t);
  assert.equal((await f.run('/',{},{})).status,403);
  f.actor.email='other@example.invalid';assert.equal((await f.run()).status,403);
  f.actor.email=f.env.OWNER;await f.run();
  assert.equal((await f.post('/test','https://elsewhere.invalid')).status,403);
  const path=await f.begin();
  assert.equal((await f.run(path+'&code=duplicate')).status,403);
  assert.equal((await f.run(path.split('&')[0])).status,403);
  assert.equal((await f.run(path.replace(/state=.*/,'state='+random()))).status,409);
  assert.equal((await f.run(path,{headers:{cookie:'__Host-sam-recovery='+random()}})).status,409);
  const original=f.actor.user_uuid;f.actor.user_uuid=random();
  assert.equal((await f.run(path)).status,409);f.actor.user_uuid=original;
  f.rows.get('status').until=Date.now()-1;
  assert.equal((await f.run(path)).status,409);
  f.env.UNTIL=String(Date.now()-1);assert.equal((await f.run()).status,403);
  assert.equal(f.calls.length,0);
});
for(const [name,patch] of Object.entries({owner:{owner:{...fake.owner,id:123}},public:{public:true},wrongName:{name:'other'},
  scopes:{permissions:{...fake.permissions,administration:'write'}},events:{events:['push']},badKey:{pem:'invalid'},
  old:{id:6257558},wrongRepository:{external_url:'https://example.invalid'}})){
  test('held after unexpected '+name,async t=>{
    const f=await fixture(t),finish=await f.begin();f.set(()=>Response.json({...fake,...patch},{status:201}));
    assert.equal((await f.run(finish)).status,409);assert.equal(f.rows.has('vault'),false);
    assert.equal((await f.run(finish)).status,409);assert.equal(f.calls.length,1);
  });
}
for(const [name,fn] of [['redirect',()=>Response.redirect('https://other.invalid')],['lost reply',()=>{throw Error('unused-secret');}]]){
  test('no repeat after '+name,async t=>{
    const f=await fixture(t),finish=await f.begin();f.set(fn);
    const response=await f.run(finish);
    assert.equal(response.status,409);assert.ok(!(await response.text()).includes('unused-secret'));
    assert.equal((await f.run(finish)).status,409);assert.equal(f.calls.length,1);
  });
}
test('changing the wrapping key never clears the trial or authorizes registration',async t=>{
  const f=await fixture(t);
  const start=await f.run();
  assert.match(start.headers.get('Set-Cookie'),/Secure; HttpOnly; SameSite=Lax/);
  assert.equal(start.headers.get('Cache-Control'),'no-store');
  assert.equal((await f.post('/test')).status,200);
  f.env.WRAP=randomBytes(32).toString('base64');
  assert.equal((await f.post('/verify')).status,409);
  assert.equal((await f.post('/begin')).status,409);
  assert.equal(f.rows.get('status').phase,'test');
  assert.equal(f.calls.length,0);
});
test('no preview origin, forged header or cross-audience fallback',async t=>{
  const f=await fixture(t);
  assert.equal((await f.run('/',{headers:{'Cf-Access-Authenticated-User-Email':f.env.OWNER}},{})).status,403);
  assert.equal((await intake.fetch(new Request('https://preview.invalid/'),f.env,{access:{
    aud:f.env.AUD,getIdentity:async()=>f.actor}})).status,403);
  assert.equal((await f.run('/',{},{access:{aud:random(),getIdentity:async()=>f.actor}})).status,403);
  assert.equal(f.calls.length,0);
});
test('lost manifest after passkey can be replaced once only in its original session',async t=>{
  const f=await fixture(t),old=await f.begin();
  assert.match(await (await f.run()).text(),/Replace unsubmitted review/);
  assert.equal((await f.run('/',{headers:{cookie:''}})).status,409);
  const oldUser=f.actor.user_uuid;f.actor.user_uuid=random();
  assert.equal((await f.post('/resume')).status,409);f.actor.user_uuid=oldUser;
  const forms=await Promise.all([f.post('/resume'),f.post('/resume')]);
  assert.deepEqual(forms.map(r=>r.status).sort(),[200,409]);
  const body=await forms.find(r=>r.status===200).text();
  assert.equal((await f.run(old)).status,409);
  assert.equal(f.calls.length,0);
  const state=body.match(/state=([a-f0-9]{64})/)[1];
  assert.equal((await f.run(old.replace(/state=.*/,'state='+state))).status,303);
  assert.equal((await f.post('/resume')).status,403);
  assert.equal(f.calls.length,1);
});
test('no replacement on expired, claimed or untested handoff',async t=>{
  const f=await fixture(t);
  assert.equal((await f.run()).status,200);
  assert.equal((await f.post('/resume')).status,409);
  const old=await f.begin(),status=f.rows.get('status'),until=status.until;
  status.until=0;assert.equal((await f.post('/resume')).status,409);
  status.until=until;f.set(()=>Response.json({},{status:503}));
  assert.equal((await f.run(old)).status,409);
  assert.equal((await f.post('/resume')).status,409);
  assert.equal(f.calls.length,1);
});
