import {reviewedPin} from './recovery_binding.mjs';
// Private installation inputs only. These checks prove consistency of the
// bytes, never scope, revocation, independent administrators or live reachability.
import {identifyStore} from './provider_binding.mjs';
import {check,digest,exact,same} from './native_inventory.mjs';
import {sha256,accountContext,operatorPolicy} from './operator_handoff.mjs';
import {endpoints} from './native_schedule.mjs';
import {witnessProfile} from './private_witness.mjs';
import {observerChannel} from './observer_channel.mjs';
import {isolatedRecoveryGrant,recoveryBinding} from './recovery_binding.mjs';
export {operatorPolicy};
const stages=['cloudflare','desec','recovery'];
const valid=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)&&!/^0+$/.test(s);
const enc=new TextEncoder();

export function pinnedRoles(env){
  return {approval:env.APEX_OPERATOR_APPROVAL_PUBLIC_KEY,verification:env.APEX_OPERATOR_VERIFIER_PUBLIC_KEY,
    broker:env.APEX_REQUEST_PUBLIC_KEY,observer:env.APEX_OBSERVER_PUBLIC_KEY,audit:env.APEX_AUDIT_PUBLIC_KEY};
}
export function validGrants(grants,profile){
  const ids=[...Object.values(grants),...Object.values(profile.roles),...Object.values(profile.access)];
  return exact(grants,stages)&&ids.every(valid)&&new Set(ids).size===ids.length;
}

async function observerKey(env,roles){
  const data=env.APEX_REQUEST_SIGNING_PKCS8;
  check(typeof data==='string'&&data.length<=256&&/^[A-Za-z0-9+/]+=*$/.test(data));
  const raw=Uint8Array.from(atob(data),c=>c.charCodeAt(0));
  try{
    const key=await crypto.subtle.importKey('pkcs8',raw,'Ed25519',false,['sign']);
    const pin=Uint8Array.from(roles.broker.match(/../g),x=>parseInt(x,16));
    const verifier=await crypto.subtle.importKey('raw',pin,'Ed25519',false,['verify']);
    const challenge=enc.encode('sam-apex-key-test-v1\n'+crypto.randomUUID());
    check(await crypto.subtle.verify('Ed25519',verifier,await crypto.subtle.sign('Ed25519',key,challenge),challenge));
    return key;
  }finally{raw.fill(0);}
}

export async function prepareCustody(env){
  const roles=pinnedRoles(env);
  const {chat,hb}=endpoints({chat:env.APEX_PRIVATE_CHAT,heartbeat:env.APEX_PRIVATE_HEARTBEAT});
  const isolated=Object.hasOwn(env,'APEX_PROVIDER_SERVICE');
  const secrets={actions:env.APEX_ADMISSION_ACTIONS_KEY,northflank:env.APEX_ADMISSION_NORTHFLANK_KEY,
    wake:env.APEX_ACTIONS_WAKE_KEY,issues:env.APEX_PRIVATE_ISSUE_READER,
    ...(isolated?{}:{cloudflare:env.APEX_PRIVATE_CLOUDFLARE,desec:env.APEX_PRIVATE_DESEC})};
  const raw=Object.values(secrets);
  check(Object.values(roles).every(valid)&&['actions','northflank','wake'].every(k=>valid(secrets[k]))&&
    raw.every(v=>typeof v==='string'&&v.length>=16&&!/\s/.test(v)&&!Object.values(roles).includes(v))&&
    new Set(raw).size===raw.length&&!raw.includes(env.APEX_REQUEST_SIGNING_PKCS8));
  recoveryBinding(env);
  const pin=env.APEX_RECOVERY_KEY_PIN;
  check(!raw.includes(pin)&&!Object.values(roles).includes(pin));
  const grants=isolated?await identifyStore(env):{recovery:await isolatedRecoveryGrant(env)},access={chat:await sha256(chat.href),heartbeat:await sha256(hb)};
  for(const [k,value] of Object.entries(secrets))(stages.includes(k)?grants:access)[k]=await sha256(value);
  // Public pins only. Never install either new private key on the broker.
  check(['SAM_WITNESS_PKCS8','SAM_OBSERVER_PKCS8','SAM_WIF_PKCS8'].every(k=>env[k]===undefined));
  // Include the optional ordinary capability in the operator-reviewed profile.
  if(env.APEX_ORDINARY_ADMISSION==='enabled'){
    check(isolated);
    access.ordinary=await digest({policy:'sam-ordinary-claims-v2',enrollment:reviewedPin('enrollment'),rollback:reviewedPin('rollback')});
  }
  if(env.APEX_WITNESS_PROFILE!==undefined){
    const config=JSON.parse(env.APEX_WITNESS_PROFILE);
    check(config.observer===roles.observer&&!Object.values(roles).includes(config.witness));
    access.witness=await witnessProfile(config);
    access.witnessKey=config.witness;
  }
  const accounts=accountContext(env);
  check(accounts.objectId===env.APEX_PRIVATE_BROKER.idFromName('sam-apex-private-v1').toString());
  check([accounts.access,accounts.evidence].every(x=>!Object.values(roles).includes(x)&&!raw.includes(x)));
  const custody={version:4,operatorPolicy,accounts,roles,access,revision:env.APEX_REVIEWED_REVISION};
  check(typeof custody.revision==='string'&&/^[0-9a-f]{40}$/.test(custody.revision)&&validGrants(grants,custody));
  return {grants,custody};
}

export async function boundObserver(env,roles,scope){
  const receiver=env.APEX_PRIVATE_OBSERVER;
  const binding=scope?{observe:(message,charge)=>scope(message,(context,ready,confirm)=>
    receiver.observe(message,charge,context,ready,confirm))}:receiver;
  return observerChannel({key:await observerKey(env,roles),binding,
    pin:roles.observer,brokerPin:roles.broker,auditPin:roles.audit});
}

// Called by the installer before its single transaction, never by a controller.
export async function reviewCustody(env,manifest){
  const {grants,custody}=await prepareCustody(env);
  check(same(custody,manifest.custody)&&same(grants,manifest.grants)&&
    validGrants(manifest.oldGrants,custody)&&env.APEX_PRIVATE_ADMISSION==='disabled');
  check(await recoveryBinding(env).identify()===grants.recovery);
  await boundObserver(env,custody.roles);
  if(custody.access.witness){
    const nonce=Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('');
    const sig=await env.APEX_PRIVATE_OBSERVER.attest(nonce);
    const raw=s=>Uint8Array.from(s.match(/../g),x=>parseInt(x,16));
    const verifier=await crypto.subtle.importKey('raw',raw(custody.roles.observer),'Ed25519',false,['verify']);
    check(typeof sig==='string'&&/^[a-f0-9]{128}$/.test(sig)&&await crypto.subtle.verify('Ed25519',verifier,
      raw(sig),enc.encode('sam-apex-observer-profile-v1\n'+nonce+'\n'+custody.access.witness)));
  }
  return digest(custody);
}
