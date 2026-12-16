// Private signer-side library. Never import into a controller, witness, broker
// or browser. One trusted deployment owns ONE role. No default network client,
// public listener, token store, provider grants or browser-selected action.
import {operatorSigner} from './operator_signer.mjs';
import {accountContext,sha256,snapshot} from './operator_handoff.mjs';
import {domain,exact} from './native_inventory.mjs';

const auth={
  github:{role:'approval',login:'https://github.com/login/oauth/authorize',
    exchange:'https://github.com/login/oauth/access_token',profile:'https://api.github.com/user'},
  google:{role:'verification',login:'https://accounts.google.com/o/oauth2/v2/auth',
    exchange:'https://oauth2.googleapis.com/token',profile:'https://openidconnect.googleapis.com/v1/userinfo'}
};
const check=ok=>{if(!ok)throw Error('account approval held');};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s)&&!/^0+$/.test(s);
const random=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),n=>n.toString(16).padStart(2,'0')).join('');
const pkce=async value=>btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest(
  'SHA-256',new TextEncoder().encode(value))))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const roles=['actions','northflank'];

// Construct only from separately reviewed deployment settings. This commitment
// is not a secret. Never put email addresses, user tokens or names in a ledger.
export async function accountBinding({provider,owner,clientId,origin,objectId,pin}){
  check(Object.hasOwn(auth,provider)&&typeof owner==='string'&&
    (provider==='github'?/^[1-9][0-9]{0,15}$/:/^[A-Za-z0-9._-]{1,255}$/).test(owner)&&
    typeof clientId==='string'&&/^[A-Za-z0-9._-]{4,256}$/.test(clientId)&&
    typeof origin==='string'&&origin.startsWith('https://')&&new URL(origin).origin===origin&&
    hex(objectId)&&hex(pin));
  return sha256(snapshot({provider,owner,clientId,origin,objectId,pin,domain,purpose:'sam-apex-admin-v1'}));
}

// Direct server-side code exchange and authenticated profile lookup. The
// browser cannot supply a token, identity claim, alternative endpoint or key.
// Google identity comes from userinfo, never an unverified ID token.
async function identify(cfg,code,verifier,redirect,send){
  const {provider,clientId,clientSecret,owner}=cfg,p=auth[provider];
  const request=async (url,init)=>{
    const r=await send(url,{...init,redirect:'error',credentials:'omit',cache:'no-store',
      signal:AbortSignal.timeout(6000)});
    check(r.status===200&&!r.redirected&&/^application\/json\b/i.test(r.headers.get('content-type')));
    return r.json();
  };
  const token=await request(p.exchange,{method:'POST',headers:{Accept:'application/json'},
    body:new URLSearchParams({grant_type:'authorization_code',code,code_verifier:verifier,
      client_id:clientId,client_secret:clientSecret,redirect_uri:redirect})});
  check(!token.error&&!token.refresh_token&&typeof token.access_token==='string'&&
    /^[\x21-\x7e]{1,8192}$/.test(token.access_token)&&/^bearer$/i.test(token.token_type)&&
    token.scope===(provider==='github'?'':'openid'));
  const user=await request(p.profile,{method:'GET',headers:{Accept:'application/json',
    'User-Agent':'SAM-Apex-Identity',Authorization:'Bearer '+token.access_token}});
  if(provider==='github')check(user.type==='User'&&Number.isSafeInteger(user.id)&&String(user.id)===owner);
  else check(user.sub===owner);
}

// One server-side instance per short session. The host binds it to an opaque
// private browser cookie. Replacing a process drops the pending ceremony.
// The independent evidence reader returns the exact reviewed body from a
// trusted source, or throws. Never implement it as a client body echo.
export async function beginApproval(settings,{handle,send,review,clock=Date.now}){
  const cfg=structuredClone(settings),{provider,clientId,clientSecret,origin,pin,bindings}=cfg;
  const context=accountContext(bindings);
  check(context.objectId===cfg.objectId&&await accountBinding(cfg)===context[provider]&&typeof clientSecret==='string'&&
    clientSecret.length>=16&&typeof review==='function'&&typeof send==='function');
  const p=auth[provider],sign=await operatorSigner(p.role,handle,pin);
  const redirect=origin+'/callback/'+provider,state=random(),session=random(),verifier=random();
  const params=new URLSearchParams({client_id:clientId,redirect_uri:redirect,state,response_type:'code',
    code_challenge:await pkce(verifier),code_challenge_method:'S256'});
  if(provider==='google'){params.set('scope','openid');params.set('access_type','online');}
  else params.set('allow_signup','false');
  let stage='login',last=clock(),issued=last,csrf,digest,body,stamp;
  function time(){
    const now=clock();
    check(Number.isSafeInteger(now)&&now>=last&&now-issued<300000);
    last=now;
    return now;
  }
  // Consume synchronously before any await, including errors or racing callbacks.
  function take(expected,cookie){
    const current=stage;stage='spent';
    check(expected===current&&cookie===session);
    time();
  }
  const fresh=()=>{const now=time();check(now>=stamp&&now-stamp<=30000);};
  return Object.freeze({
    // session is server-only transport metadata. Never include in a redirect.
    session,authorize:p.login+'?'+params,
    async callback(cookie,reply){
      take('login',cookie);
      check(exact(reply,['state','code'])&&reply.state===state&&typeof reply.code==='string'&&
        /^[\x21-\x7e]{1,2048}$/.test(reply.code));
      try{await identify(cfg,reply.code,verifier,redirect,send);}catch{check(false);}
      time();stage='authenticated';
    },
    async preview(cookie){
      take('authenticated',cookie);
      body=await review();
      check(typeof body==='string'&&body.length<=96*1024);
      const b=JSON.parse(body);
      check(JSON.stringify(b)===body&&b.version===1&&b.scope==='apex-a-aaaa-only'&&
        Number.isSafeInteger(b.stamp)&&typeof b.nonce==='string'&&/^[0-9a-f]{32}$/.test(b.nonce)&&
        (b.op==='enroll-actions'?b.from==='actions'&&b.to==='actions'&&hex(b.manifestDigest):
          ['freeze','recover','activate'].includes(b.op)&&roles.includes(b.from)&&roles.includes(b.to)&&
          b.from!==b.to&&Number.isSafeInteger(b.epoch)&&b.epoch>=0&&hex(b.stateDigest)));
      stamp=b.stamp;digest=await sha256(body);csrf=random();fresh();stage='reviewed';
      return {domain,scope:b.scope,op:b.op,from:b.from,to:b.to,epoch:b.epoch??0,
        revision:context.revision,objectId:cfg.objectId,role:p.role,digest,csrf,
        expires:Math.min(issued+300000,stamp+30000)};
    },
    async confirm(cookie,request){
      take('reviewed',cookie);
      check(exact(request,['method','origin','csrf','digest','decision'])&&request.method==='POST'&&
        request.origin===origin&&request.csrf===csrf&&request.digest===digest&&request.decision==='approve');
      fresh();check(await review()===body);fresh();
      const signature=await sign(body,context);
      fresh();
      return {role:p.role,digest,signature};
    }
  });
}
