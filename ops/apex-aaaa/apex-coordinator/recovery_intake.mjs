// Standalone owner-only registration. No token issuer, install, readback of
// credentials, provider bindings, logging, general proxy or signing method.
import {createPrivateKey,createPublicKey} from 'node:crypto';
const appName='SAM Apex Recovery Vault',org='Seven-Angels-Massage',owner=235253333;
const home='https://github.com/'+org+'/sam-apex-recovery';
const register='https://github.com/organizations/'+org+'/settings/apps/new';
const check=ok=>{if(!ok)throw Error('hold');};
const bytes=s=>new TextEncoder().encode(s);
const random=n=>crypto.getRandomValues(new Uint8Array(n));
const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
const hash=async s=>hex(await crypto.subtle.digest('SHA-256',bytes(s)));
const valid=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const cookie='__Host-sam-recovery';
const headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY',
  'X-Robots-Tag':'noindex, nofollow','Content-Type':'text/html; charset=utf-8','X-Content-Type-Options':'nosniff',
  'Content-Security-Policy':"default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://github.com"};
const page=(body,status=200,extra={})=>new Response('<!doctype html><html lang="en"><meta charset="utf-8">'+
  '<meta name="viewport" content="width=device-width,initial-scale=1"><title>SAM • Recovery setup</title>'+
  '<main><h1>SAM · Recovery setup</h1>'+body+'</main></html>',{status,headers:{...headers,'Referrer-Policy':'strict-origin',...extra}});
const stopped=()=>page('<p>Setup paused. Check the GitHub app and storage before trying again.</p>',409);
const setCookie=(v,age)=>({'Set-Cookie':cookie+'='+v+'; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age='+age});
const escape=s=>s.replaceAll('&','&amp;').replaceAll('"','&quot;').replaceAll('<','&lt;').replaceAll('>','&gt;');
function manifest(origin){
  return {name:appName,url:home,description:'Ordinary apex recovery inventory for Seven Angels Massage.',
    public:false,redirect_url:origin+'/finish',default_events:[],default_permissions:{contents:'write',metadata:'read'},
    hook_attributes:{url:origin+'/disabled',active:false},request_oauth_on_install:false,setup_on_update:false};
}
function session(req){
  const found=(req.headers.get('cookie')??'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(cookie+'='));
  check(found.length===1);
  const s=found[0].slice(cookie.length+1);
  check(valid(s));return s;
}
function live(env){
  const left=Number(env.UNTIL)-Date.now();
  check(left>0&&left<=3600000&&['test','register'].includes(env.MODE));
}
export default {async fetch(req,env,ctx){
  try{
    live(env);
    const u=new URL(req.url);
    check(u.origin===env.ORIGIN&&u.protocol==='https:'&&req.url.length<1024&&
      valid(env.AUD)&&ctx?.access?.aud===env.AUD&&typeof ctx.access.getIdentity==='function');
    const identity=await ctx.access.getIdentity();
    check(typeof identity.email==='string'&&identity.email.toLowerCase()===env.OWNER&&
      typeof identity.user_uuid==='string'&&/^[a-z0-9-]{16,64}$/i.test(identity.user_uuid));
    const actor=await hash(identity.user_uuid+'\n'+env.OWNER+'\n'+env.AUD);
    const data={actor};
    if(req.method==='GET'&&u.pathname==='/'&&!u.search){
      data.op='home';
      try{data.sid=session(req);}catch{data.sid=null;}
    }
    else if(req.method==='GET'&&u.pathname==='/finish'&&env.MODE==='register'){
      const q=u.searchParams;
      check([...q].length===2&&valid(q.get('state'))&&/^[A-Za-z0-9_-]{16,160}$/.test(q.get('code')??''));
      Object.assign(data,{op:'finish',state:q.get('state'),code:q.get('code'),sid:session(req)});
    }else{
      check(req.method==='POST'&&['/test','/verify','/begin','/resume'].includes(u.pathname)&&!u.search&&
        req.headers.get('Origin')===env.ORIGIN&&req.headers.get('Content-Type')==='application/x-www-form-urlencoded'&&
        Number(req.headers.get('Content-Length'))===69);
      const sid=session(req);
      check(await req.text()==='csrf='+sid);
      Object.assign(data,{op:u.pathname.slice(1),sid});
    }
    // Pass only validated fields through the private Durable Object binding.
    const store=env.STORE.get(env.STORE.idFromName('recovery-intake-v1'));
    return await store.fetch('https://private.invalid/',{method:'POST',body:JSON.stringify(data)});
  }catch{return new Response('Unavailable',{status:403,headers});}
}};
async function protect(env,label,metadata,plaintext){
  let raw;
  try{
    raw=Uint8Array.from(atob(env.WRAP),c=>c.charCodeAt(0));
    check(raw.length===32);
    const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
    const iv=random(12),additionalData=bytes(JSON.stringify([label,env.ORIGIN,env.AUD,metadata]));
    const data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData},key,plaintext);
    return {iv,data,metadata};
  }finally{raw?.fill(0);plaintext.fill(0);}
}
async function reopen(env,label,row){
  const raw=Uint8Array.from(atob(env.WRAP),c=>c.charCodeAt(0));
  try{
    const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
    const additionalData=bytes(JSON.stringify([label,env.ORIGIN,env.AUD,row.metadata]));
    return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:row.iv,additionalData},key,row.data));
  }finally{raw.fill(0);}
}
async function fingerprint(pem){
  const k=createPrivateKey({key:pem,format:'pem'});
  check(k.asymmetricKeyType==='rsa'&&k.asymmetricKeyDetails.modulusLength>=2048&&k.asymmetricKeyDetails.publicExponent===65537n);
  const der=createPublicKey(k).export({format:'der',type:'spki'});
  return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256',der))));
}
async function exchange(code){
  const res=await fetch('https://api.github.com/app-manifests/'+code+'/conversions',{method:'POST',redirect:'manual',
    signal:AbortSignal.timeout(10000),headers:{'User-Agent':'SAM-Recovery-Registration',
      'Accept':'application/vnd.github+json','Cache-Control':'no-store'}});
  check(res.status===201&&!res.redirected&&/^application\/json\b/i.test(res.headers.get('content-type')??''));
  const app=await res.json(),p=app.permissions;
  check(app.owner?.id===owner&&app.owner.login===org&&app.owner.type==='Organization'&&
    Number.isSafeInteger(app.id)&&app.id>0&&app.id!==6257558&&app.name===appName&&
    app.slug==='sam-apex-recovery-vault'&&app.html_url==='https://github.com/apps/'+app.slug&&
    app.external_url===home&&app.public!==true&&Array.isArray(app.events)&&!app.events.length&&
    p?.contents==='write'&&p.metadata==='read'&&Object.keys(p).length===2&&
    typeof app.pem==='string'&&app.pem.length<=8192&&
    /^-----BEGIN RSA PRIVATE KEY-----\r?\n[A-Za-z0-9+\/=\r\n]+-----END RSA PRIVATE KEY-----\r?\n?$/.test(app.pem));
  return {id:app.id,pem:bytes(app.pem)};
}
const form=(action,label,sid)=>'<form method="post" action="/'+action+'"><input type="hidden" name="csrf" value="'+sid+'"><button>'+label+'</button></form>';
const ready=(sid,env)=>page('<p>Encrypted storage check passed. No app has been installed.</p>'+
  (env.MODE==='register'?form('begin','Review private GitHub app',sid):'<p>Test complete.</p>'),200,setCookie(sid,1200));
export class RecoveryIntake {
  constructor(state,env){this.db=state.storage;this.env=env;}
  async fetch(req){
    try{
      const env=this.env,db=this.db;
      live(env);
      const {op,actor,sid,state,code}=await req.json();
      check(valid(actor));
      const status=await db.get('status');
      if(op==='home'){
        if(status?.phase==='sealed'){
          const row=await db.get('vault'),plain=await reopen(env,'vault',row);
          try{
            check(row.metadata.id===status.id&&row.metadata.owner===owner&&row.metadata.pin===status.pin&&
              await fingerprint(plain)===status.pin);
            return page('<p>Key received and verified in encrypted storage. No repository access has been granted.</p>'+
              '<p>App ID '+status.id+'</p><p>Public fingerprint <code>'+escape(status.pin)+'</code></p>');
          }finally{plain.fill(0);}
        }
        if(status?.phase==='pending'){
          // Reauthentication at GitHub can discard the manifest POST. Only
          // the original browser may explicitly invalidate it once.
          check(env.MODE==='register'&&valid(sid)&&status.sessionHash===await hash(actor+sid)&&
            !status.resumed&&Date.now()<status.until&&await db.get('vault')===undefined);
          return page('<p>Only continue if GitHub lost the form before you created the app.</p>'+
            form('resume','Replace unsubmitted review',sid));
        }
        if(status?.phase==='ready')return ready(hex(random(32)),env);
        check(status===undefined||status.phase==='test');
        const id=hex(random(32));
        return page('<p>Test encrypted storage with random data. This step creates no GitHub app.</p>'+
          form(status?'verify':'test',status?'Verify and clear the test':'Run storage test',id),200,setCookie(id,1200));
      }
      check(valid(sid));
      if(op==='test'){
        const sample=random(96),sum=hex(await crypto.subtle.digest('SHA-256',sample));
        const sealed=await protect(env,'trial',{sum},sample);
        await db.transaction(async tx=>{
          check((await tx.list({limit:1})).size===0&&await tx.getAlarm()===null);
          await tx.put('sample',sealed);await tx.put('status',{phase:'test'});
        });
        return page('<p>Test data saved.</p>'+form('verify','Verify and clear the test',sid));
      }
      if(op==='verify'){
        check(status?.phase==='test');
        const row=await db.get('sample'),sample=await reopen(env,'trial',row);
        try{check(hex(await crypto.subtle.digest('SHA-256',sample))===row.metadata.sum);}finally{sample.fill(0);}
        await db.transaction(async tx=>{
          check((await tx.get('status'))?.phase==='test'&&await tx.delete('sample'));
          await tx.put('status',{phase:'ready'});
        });
        return ready(sid,env);
      }
      check(env.MODE==='register');
      const sessionHash=await hash(actor+sid);
      if(op==='begin'||op==='resume'){
        const value=hex(random(32)),digest=await hash(value),until=Math.min(Date.now()+900000,Number(env.UNTIL));
        await db.transaction(async tx=>{
          const prior=await tx.get('status');
          check(await tx.get('vault')===undefined);
          if(op==='resume')check(prior?.phase==='pending'&&!prior.resumed&&
            prior.sessionHash===sessionHash&&Date.now()<prior.until);
          else check(prior?.phase==='ready');
          await tx.put('status',{phase:'pending',digest,sessionHash,until,resumed:op==='resume'});
        });
        return page('<h2>'+appName+'</h2><p>Private app for '+org+'. GitHub will send the key directly to this service.</p>'+
          '<p>Requested permissions are Contents read and write and Metadata read. Installation is a separate decision. Leave the app name unchanged.</p>'+
          '<form method="post" action="'+register+'?state='+value+'"><input type="hidden" name="manifest" value="'+
          escape(JSON.stringify(manifest(env.ORIGIN)))+'"><button>Continue to GitHub</button></form>',200,setCookie(sid,1200));
      }
      check(op==='finish'&&valid(state)&&/^[A-Za-z0-9_-]{16,160}$/.test(code));
      const digest=await hash(state);
      await db.transaction(async tx=>{
        const pending=await tx.get('status');
        check(pending?.phase==='pending'&&pending.sessionHash===sessionHash&&pending.digest===digest&&
          Date.now()<pending.until&&await tx.get('vault')===undefined);
        await tx.put('status',{phase:'claimed'});
      });
      const app=await exchange(code);
      try{
        const pin=await fingerprint(app.pem);
        const row=await protect(env,'vault',{id:app.id,owner,pin},app.pem);
        await db.transaction(async tx=>{
          check((await tx.get('status'))?.phase==='claimed'&&await tx.get('vault')===undefined);
          await tx.put('vault',row);await tx.put('status',{phase:'sealed',id:app.id,pin});
        });
        return new Response(null,{status:303,headers:{...headers,Location:env.ORIGIN+'/',...setCookie('',0)}});
      }finally{app.pem.fill(0);}
    }catch{return stopped();}
  }
}
