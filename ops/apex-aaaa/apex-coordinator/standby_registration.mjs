// Standalone setup only. No installation, token issuance, bypass or controller binding.
import {Buffer} from 'node:buffer';
import {org,repo,appName,slot,check,hash,nonce,valid,match,appId,canary,verifyCanary,
  sealApp,prove,verifyWrapper} from './standby_envelope.mjs';

const cookie='__Host-sam-standby';
const origin='https://sam-apex-standby-intake.sevenangelsmassage.workers.dev';
const register='https://github.com/organizations/'+org+'/settings/apps/new';
const codeOK=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{16,160}$/.test(s);
const headers={'Content-Type':'text/html; charset=utf-8','Cache-Control':'private, no-store',
  'Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Robots-Tag':'noindex, nofollow',
  'Content-Security-Policy':"default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://github.com"};
function page(body,status=200,sid=''){
  const age=sid?900:0;
  return new Response('<!doctype html><title>SAM standby</title><main>'+body+'</main>',{
    // Form POSTs need a non-opaque Origin. Never forward callback paths or queries.
    status,headers:{...headers,'Referrer-Policy':sid?'strict-origin':'no-referrer',
      'Set-Cookie':cookie+'='+sid+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+age}});
}
const held=()=>page('Setup held. Check the organization and protected storage before proceeding.',409);
const form=(op,label,sid)=>'<form method="post" action="/'+op+'"><input type="hidden" name="csrf" value="'+
  sid+'"><button>'+label+'</button></form>';
const cancel=sid=>form('abort','Close setup without retrying',sid);
function registration(state,sid){
  const manifest={name:appName,url:repo,description:'Standby for ordinary apex recovery only.',
    public:false,redirect_url:origin+'/finish',default_events:[],default_permissions:{contents:'write',metadata:'read'},
    hook_attributes:{url:origin+'/disabled',active:false},request_oauth_on_install:false,setup_on_update:false};
  return page('<h1>'+appName+'</h1><p>Review private registration for '+org+
    '. Contents read/write and Metadata read. Installation requires separate approval. Keep the name unchanged.</p>'+
    '<form method="post" action="'+register+'?state='+state+'"><input type="hidden" name="manifest" value="'+
    JSON.stringify(manifest).replaceAll('"','&quot;')+'"><button>Review at GitHub</button></form>'+cancel(sid),200,sid);
}

const allowed=new Set(['FROM','UNTIL','MODE','ORIGIN','AUD','PRIMARY_AUD','OWNER','OWNER_UUID',
  'PRIMARY_PIN','WRAP_DIGEST','STANDBY_WRAP','STANDBY_STORE','REVIEWED_APP','REVIEWED_PIN',
  'PRIVATE_CONFIRMED','REVIEWED_SLUG']);
function deadline(env){
  check(Object.keys(env).every(name=>allowed.has(name)));
  const from=Number(env.FROM),until=Number(env.UNTIL),now=Date.now();
  check(['prepare','register','verify'].includes(env.MODE)&&Number.isSafeInteger(from)&&
    Number.isSafeInteger(until)&&from<=now&&now<until&&until-from<=900000&&
    env.ORIGIN===origin&&valid(env.AUD)&&valid(env.PRIMARY_AUD)&&env.AUD!==env.PRIMARY_AUD&&
    valid(env.PRIMARY_PIN)&&valid(env.WRAP_DIGEST)&&typeof env.OWNER==='string'&&
    /^[^\s@]+@[^\s@]+$/.test(env.OWNER)&&typeof env.OWNER_UUID==='string'&&
    /^[a-z0-9-]{16,64}$/i.test(env.OWNER_UUID));
  return until;
}
function session(req){
  const all=(req.headers.get('Cookie')??'').split(';').map(v=>v.trim()).filter(v=>v.startsWith(cookie+'='));
  check(all.length===1);
  const sid=all[0].slice(cookie.length+1);
  check(valid(sid));
  return sid;
}
async function bounded(body,limit){
  const reader=body.getReader(),buf=Buffer.alloc(limit);
  let n=0;
  try{
    while(true){
      const {done,value}=await reader.read();
      if(done) return new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,n));
      check(n+value.length<=limit);
      buf.set(value,n);n+=value.length;
    }
  }finally{buf.fill(0);await reader.cancel().catch(()=>{});}
}
export default {async fetch(req,env,ctx){
  try{
    deadline(env);
    const u=new URL(req.url);
    check(u.origin===origin&&req.url.length<1024&&!u.hash&&ctx?.access?.aud===env.AUD);
    const identity=await ctx.access.getIdentity();
    check(typeof identity?.email==='string'&&identity.email.toLowerCase()===env.OWNER&&
      identity.user_uuid===env.OWNER_UUID);
    if(req.method==='GET'&&u.pathname==='/held'&&!u.search)return held();
    const actor=hash(JSON.stringify([env.AUD,identity.user_uuid,env.OWNER]));
    const store=env.STANDBY_STORE.getByName(slot);
    if(req.method==='GET'&&u.pathname==='/'&&!u.search){
      const sid=nonce(),{phase,id,pin}=await store.setup({op:'status',actor});
      if(phase==='sealed'||phase==='verified'){
        check(appId(id)&&valid(pin));
        const receipt='<p>Standby app '+id+' · SHA-256 of SPKI <code>'+pin+'</code></p>'+
          '<p>Credential '+phase+'. Issuance is disabled.</p>';
        return page(receipt+(phase==='sealed'&&env.MODE==='verify'?
          form('verify','Check reviewed standby fingerprint',sid):''),200,
          phase==='sealed'&&env.MODE==='verify'?sid:'');
      }
      if(phase==='fresh'&&env.MODE!=='verify')return page(form('prepare','Check isolated storage',sid),200,sid);
      if(phase==='trial'||phase==='pending'){
        const prior=session(req);
        return page((phase==='trial'?form('begin','Review standby registration',prior):'Registration pending.')+
          cancel(prior),200,prior);
      }
      return held();
    }
    const sid=session(req);
    if(req.method==='GET'&&u.pathname==='/finish'&&env.MODE==='register'){
      const q=u.searchParams;
      check([...q].length===2&&valid(q.get('state'))&&codeOK(q.get('code')));
      await store.setup({op:'finish',actor,sid,state:q.get('state'),code:q.get('code')});
      return new Response(null,{status:303,headers:{...headers,Location:origin+'/',
        'Set-Cookie':cookie+'=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'}});
    }
    check(req.method==='POST'&&!u.search&&['/prepare','/begin','/abort','/verify'].includes(u.pathname)&&
      req.headers.get('Origin')===origin&&req.headers.get('Content-Type')==='application/x-www-form-urlencoded'&&
      await bounded(req.body,69)==='csrf='+sid);
    const op=u.pathname.slice(1);
    const value=await store.setup({op,actor,sid});
    if(op==='prepare')return page(form('begin',env.MODE==='prepare'?'Verify and close trial':'Verify storage and review registration',sid)+cancel(sid),200,sid);
    if(op==='begin'&&env.MODE==='register'&&valid(value))return registration(value,sid);
    if(op==='verify')return page('Fresh challenge verified. Issuance remains disabled.');
    return page('Setup closed. Review any pending GitHub registration separately.');
  }catch{
    // Remove the callback query from the active location on failure as well.
    if(req.url.startsWith(origin+'/finish?'))return new Response(null,{status:303,headers:{
      ...headers,Location:origin+'/held','Set-Cookie':cookie+'=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'}});
    return page('Standby unavailable.',403);
  }
}};

async function convert(code){
  check(codeOK(code));
  const res=await fetch('https://api.github.com/app-manifests/'+code+'/conversions',{
    method:'POST',redirect:'manual',cache:'no-store',signal:AbortSignal.timeout(10000),
    headers:{'User-Agent':'SAM-Standby-Registration',Accept:'application/vnd.github+json','Cache-Control':'no-store'}});
  check(res.status===201&&!res.redirected&&/^application\/json\b/i.test(res.headers.get('Content-Type')??''));
  return JSON.parse(await bounded(res.body,65536));
}

// Private SQLite Durable Object. Only the front Worker has a namespace binding.
const stateKey=slot+'/state', keySlot=slot+'/credential';
async function close(tx,phase){
  await tx.put(stateKey,{phase});
  await tx.deleteAlarm();
}
export async function expire(db){
  await db.transaction(async tx=>{
    const s=await tx.get(stateKey);
    if(!['trial','pending','claimed'].includes(s?.phase))return;
    if(Date.now()<s.until){await tx.setAlarm(s.until);return;}
    await close(tx,s.phase==='trial'?'expired':'held');
  });
}
function sameSession(s,sessionHash,env){
  check(s&&match(s.sessionHash,sessionHash)&&s.until===deadline(env)&&s.mode===env.MODE);
}
export async function setup(db,objectId,env,input){
  const {actor,op,sid,state,code}=input;
  const until=deadline(env);
  check(valid(actor)&&valid(objectId)&&match(actor,hash(JSON.stringify([env.AUD,env.OWNER_UUID,env.OWNER]))));
  if(op==='status'){
    const s=await db.get(stateKey);
    return {phase:s?.phase??'fresh',id:s?.id,pin:s?.pin};
  }
  check(valid(sid));
  const sessionHash=hash(JSON.stringify([actor,sid,objectId,env.FROM,env.WRAP_DIGEST,env.PRIMARY_PIN,env.PRIMARY_AUD]));
  if(op==='verify'){
    const id=Number(env.REVIEWED_APP),pin=env.REVIEWED_PIN;
    check(env.MODE==='verify'&&env.PRIVATE_CONFIRMED==='true'&&appId(id)&&valid(pin)&&
      env.REVIEWED_SLUG==='sam-apex-standby-vault');
    const prior=await db.get(stateKey);
    check(prior?.phase==='sealed'&&prior.id===id&&prior.pin===pin);
    const row=await db.get(keySlot);
    await prove(env,objectId,row,id,pin);
    await db.transaction(async tx=>{
      const s=await tx.get(stateKey),persisted=await tx.get(keySlot);
      check(s?.phase==='sealed'&&s.id===id&&s.pin===pin&&persisted.id===id&&
        persisted.pin===pin&&hash(persisted.iv)===hash(row.iv)&&s.digest===hash(new Uint8Array(persisted.data))&&
        s.digest===hash(new Uint8Array(row.data))&&deadline(env)===until);
      await tx.put(stateKey,{...s,phase:'verified'});
    });
    return 'verified';
  }
  check(env.MODE!=='verify');
  if(op==='prepare'){
    const sample=await canary(env,objectId);
    await db.transaction(async tx=>{
      check((await tx.list({limit:1})).size===0&&await tx.getAlarm()===null&&deadline(env)===until);
      await tx.setAlarm(until);
      await tx.put(stateKey,{phase:'trial',mode:env.MODE,sessionHash,until,sample});
    });
    return 'trial';
  }
  if(op==='abort'){
    await db.transaction(async tx=>{
      const s=await tx.get(stateKey);
      sameSession(s,sessionHash,env);
      check(['trial','pending'].includes(s.phase)&&await tx.get(keySlot)===undefined);
      await close(tx,s.phase==='trial'?'aborted':'held');
    });
    return 'closed';
  }
  if(op==='begin'){
    const trial=await db.get(stateKey);
    sameSession(trial,sessionHash,env);
    check(trial.phase==='trial');
    await verifyCanary(env,objectId,trial.sample);
    const value=nonce();
    await db.transaction(async tx=>{
      const s=await tx.get(stateKey);
      sameSession(s,sessionHash,env);
      check(s.phase==='trial'&&await tx.get(keySlot)===undefined&&await tx.getAlarm()===until);
      if(env.MODE==='prepare')await close(tx,'tested');
      else await tx.put(stateKey,{phase:'pending',mode:env.MODE,sessionHash,until,digest:hash(value)});
    });
    return env.MODE==='register'?value:'tested';
  }
  check(op==='finish'&&env.MODE==='register'&&valid(state)&&codeOK(code));
  await verifyWrapper(env);
  const claim=nonce();
  await db.transaction(async tx=>{
    const s=await tx.get(stateKey);
    sameSession(s,sessionHash,env);
    check(s.phase==='pending'&&match(s.digest,hash(state))&&await tx.get(keySlot)===undefined&&
      await tx.getAlarm()===until);
    // Consume the callback before any network operation. Never retry a lost response.
    await tx.put(stateKey,{phase:'claimed',claim,until});
  });
  try{
    deadline(env);
    const app=await convert(code);
    let row;
    try{row=await sealApp(env,objectId,app);}
    finally{if(app&&typeof app==='object'){delete app.pem;delete app.client_secret;delete app.webhook_secret;}}
    await prove(env,objectId,row,row.id,row.pin);
    const digest=hash(new Uint8Array(row.data));
    await db.transaction(async tx=>{
      const s=await tx.get(stateKey);
      check(s?.phase==='claimed'&&s.claim===claim&&await tx.get(keySlot)===undefined&&deadline(env)===until);
      await tx.put(keySlot,row);
      await tx.put(stateKey,{phase:'sealed',id:row.id,pin:row.pin,digest});
      await tx.deleteAlarm();
    });
    return 'sealed';
  }catch{
    // Never erase a committed key, even if the commit acknowledgement was lost.
    await db.transaction(async tx=>{
      const s=await tx.get(stateKey);
      if(s?.phase==='claimed'&&s.claim===claim)await close(tx,'held');
    });
    throw Error('Standby conversion held');
  }
}
