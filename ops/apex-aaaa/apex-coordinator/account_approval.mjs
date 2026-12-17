// Cloudflare Access supplies the human identity. A distinct service verifies
// evidence with its own key. No OAuth clients, DNS tokens or fallback login.
import {operatorSigner} from './operator_signer.mjs';
import {actionsMaintenance,accountContext,sha256,snapshot,signedBytes} from './operator_handoff.mjs';
import {domain,exact} from './native_inventory.mjs';
const check=ok=>{if(!ok)throw Error('account approval held');};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s)&&!/^0+$/.test(s);
const raw=s=>Uint8Array.from(s.match(/../g),x=>parseInt(x,16));
const roles=['actions','northflank'];
const purpose='sam-apex-access-v1';
const random=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),n=>n.toString(16).padStart(2,'0')).join('');

export async function accessBinding({origin,audience,email,user,policy,pin,objectId}){
  check(typeof origin==='string'&&origin.startsWith('https://')&&new URL(origin).origin===origin&&
    [audience,policy,pin,objectId].every(hex)&&typeof email==='string'&&email===email.toLowerCase()&&
    /^[^@\s]+@[^@\s]+$/.test(email)&&typeof user==='string'&&/^[a-z0-9-]{16,64}$/i.test(user));
  return sha256(snapshot({purpose,domain,origin,audience,email,user,policy,pin,objectId}));
}
export async function evidenceBinding({pin,approvalPin,source,objectId}){
  check([pin,approvalPin,source,objectId].every(hex)&&pin!==approvalPin);
  return sha256(snapshot({purpose,domain,pin,approvalPin,source,objectId}));
}

// Consume freshly authenticated control-plane reads from a separate trusted
// observer. Never pass in client JSON or provision admin credentials here.
// This narrow profile requires a single worker, user and email-PIN IdP plus
// independent MFA. It deliberately rejects global, inherited or bypass rules.
export async function accessPolicy({organization,app,rules,provider,worker,at}){
  const org=organization?.mfa_config,mfa=app?.mfa_config;
  check(Number.isSafeInteger(at)&&hex(app?.aud)&&typeof worker==='string'&&/^[a-f0-9]{32}$/.test(worker)&&
    app.type==='self_hosted'&&app.destinations?.length===1&&app.destinations[0].type==='worker'&&
    app.destinations[0].worker_id===worker&&!app.allow_authenticate_via_warp&&!app.options_preflight_bypass&&
    !app.service_auth_401_redirect&&!app.allow_iframe&&app.session_duration==='30m'&&
    provider?.type==='onetimepin'&&typeof provider.id==='string'&&provider.id.length>0&&
    app.allowed_idps?.length===1&&app.allowed_idps[0]===provider.id);
  check(Array.isArray(rules)&&rules.length===1&&app.policies?.length===1);
  const rule=rules[0],email=rule.include?.[0]?.email?.email;
  check(typeof rule.id==='string'&&rule.id.length>0&&app.policies[0].id===rule.id&&
    rule.decision==='allow'&&rule.include?.length===1&&exact(rule.include[0],['email'])&&
    typeof email==='string'&&/^[^@\s]+@[^@\s]+$/.test(email)&&!rule.require?.length&&
    !rule.exclude?.length&&!rule.mfa_config&&!rule.session_duration);
  const methods=mfa?.allowed_authenticators;
  check(!org?.mfa_disabled&&!org?.amr_matching_session_duration&&!mfa?.mfa_disabled&&
    Array.isArray(methods)&&methods.length>0&&Array.isArray(org?.allowed_authenticators)&&
    methods.every(x=>['totp','security_key','biometrics'].includes(x)&&org.allowed_authenticators.includes(x))&&
    ['0m','5m'].includes(mfa.session_duration));
  const audience=app.aud;
  const digest=await sha256(snapshot({audience,worker,email:email.toLowerCase(),rule:rule.id,
    idp:provider.id,methods:[...methods].sort(),duration:mfa.session_duration,session:app.session_duration}));
  return {audience,email:email.toLowerCase(),digest,at};
}

// Only the runtime-supplied ctx.access and a trusted policy observer count.
// The observer independently confirms the approved policy is still enforced.
// Neither a request header nor an earlier email-only trial can satisfy this.
async function authenticate(cfg,ctx,observe,clock){
  const access=ctx?.access;
  check(access?.aud===cfg.audience&&typeof access.getIdentity==='function');
  const identity=await access.getIdentity();
  check(identity?.email?.toLowerCase()===cfg.email&&identity.user_uuid===cfg.user);
  const policy=await accessPolicy(await observe()),now=clock();
  check(policy.audience===cfg.audience&&policy.email===cfg.email&&policy.digest===cfg.policy&&
    now>=policy.at&&now-policy.at<=30000);
}
function action(body,now){
  check(typeof body==='string'&&new TextEncoder().encode(body).length<=96*1024);
  const b=JSON.parse(body);
  check(JSON.stringify(b)===body&&b.version===1&&b.scope==='apex-a-aaaa-only'&&
    Number.isSafeInteger(b.stamp)&&Number.isSafeInteger(now)&&now>=b.stamp&&now-b.stamp<=30000&&
    typeof b.nonce==='string'&&/^[0-9a-f]{32}$/.test(b.nonce)&&
    (!Object.hasOwn(b,'purpose')||actionsMaintenance(b))&&
    (b.op==='enroll-actions'?b.from==='actions'&&b.to==='actions'&&hex(b.manifestDigest):
      ['freeze','recover','activate'].includes(b.op)&&roles.includes(b.from)&&roles.includes(b.to)&&
      (b.from!==b.to||actionsMaintenance(b))&&Number.isSafeInteger(b.epoch)&&b.epoch>=0&&hex(b.stateDigest)));
  return b;
}

// Single-use owner session. Route all requests for a session to one instance.
export async function beginApproval(settings,{handle,review,observe,clock=Date.now}){
  const cfg=structuredClone(settings),context=accountContext(cfg.bindings);
  check(cfg.objectId===context.objectId&&await accessBinding(cfg)===context.access&&
    typeof review==='function'&&typeof observe==='function');
  const sign=await operatorSigner('approval',handle,cfg.pin);
  const session=random(),csrf=random(),issued=clock();
  let last=issued,body,digest,stage='start';
  function time(){
    const now=clock();
    check(Number.isSafeInteger(now)&&now>=last&&now-issued<300000);
    last=now;
    return now;
  }
  async function take(expected,ctx){
    const current=stage;stage='spent';
    check(current===expected);
    await authenticate(cfg,ctx,observe,time);
    time();
  }
  return Object.freeze({
    session,
    async start(ctx){await take('start',ctx);stage='authenticated';},
    async preview(ctx){
      await take('authenticated',ctx);
      body=await review();
      const b=action(body,time());
      digest=await sha256(body);stage='reviewed';
      return {domain,scope:b.scope,op:b.op,from:b.from,to:b.to,epoch:b.epoch??0,
        revision:context.revision,objectId:cfg.objectId,digest,csrf,expires:b.stamp+30000};
    },
    async confirm(ctx,request){
      await take('reviewed',ctx);
      check(exact(request,['method','origin','csrf','digest','decision'])&&request.method==='POST'&&
        request.origin===cfg.origin&&request.csrf===csrf&&request.digest===digest&&request.decision==='approve');
      action(body,time());check(await review()===body);action(body,time());
      const signature=await sign(body,context);
      action(body,time());
      return {role:'approval',digest,signature};
    }
  });
}

// Separate private service. Independently obtain and validate live evidence
// using the pinned source. Do not accept an action body from the caller.
export async function evidenceVerifier(settings,{handle,review,clock=Date.now}){
  const cfg=structuredClone(settings),context=accountContext(cfg.bindings);
  check(context.objectId===cfg.objectId&&await evidenceBinding(cfg)===context.evidence&&typeof review==='function');
  const sign=await operatorSigner('verification',handle,cfg.pin);
  const owner=await crypto.subtle.importKey('raw',raw(cfg.approvalPin),'Ed25519',false,['verify']);
  let used=false;
  return async proof=>{
    check(!used);used=true;
    const before=clock(),p=structuredClone(proof);
    check(Number.isSafeInteger(before)&&exact(p,['role','digest','signature'])&&p.role==='approval'&&
      hex(p.digest)&&typeof p.signature==='string'&&/^[a-f0-9]{128}$/.test(p.signature));
    check(await crypto.subtle.verify('Ed25519',owner,raw(p.signature),
      new TextEncoder().encode(signedBytes('approval',p.digest,context))));
    const result=await review(),body=result?.body;
    check(result?.source===cfg.source&&result.accepted===true&&await sha256(body)===p.digest);
    const now=clock();check(now>=before);action(body,now);
    const signature=await sign(body,context);
    const end=clock();check(end>=now);action(body,end);
    return {role:'verification',digest:p.digest,signature};
  };
}
