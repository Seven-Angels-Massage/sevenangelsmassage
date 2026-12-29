// Construct locally, once per review, with one read-only role store. Never
// expose these constructors as RPC methods or accept bindings in a request.
import {wrappedOwnerSession,wrappedVerificationSession} from './wrapped_custody.mjs';
import {check,exact} from './native_inventory.mjs';

function validate(host,callbacks){
  check(exact(host,['storage','kek','settings','review',...callbacks])&&
    exact(host.storage,['get'])&&typeof host.storage.get==='function'&&
    host.kek instanceof CryptoKey&&host.kek.usages.length===1&&host.kek.usages[0]==='unwrapKey'&&
    ['review',...callbacks].every(k=>typeof host[k]==='function'));
  check(exact(host.settings.bindings,['APEX_OPERATOR_OBJECT_ID','APEX_REVIEWED_REVISION',
    'APEX_OPERATOR_ACCESS_BINDING','APEX_OPERATOR_EVIDENCE_BINDING']));
}

// The trusted Access adapter supplies the actual runtime context on each call.
export async function approvalHost(host){
  validate(host,['observe','deliver']);
  check(exact(host.settings,['origin','email','user','audience','objectId','policy','pin','bindings']));
  const {storage,settings,kek,review,observe,deliver}=host;
  const fetch=await wrappedOwnerSession(storage,settings,{kek,review,observe,deliver});
  return Object.freeze({fetch});
}

// No HTTP handler. Only the private coordinator submits a proof. The
// evidence source is fixed at construction and never supplied in that proof.
export async function verificationHost(host){
  validate(host,[]);
  check(exact(host.settings,['pin','approvalPin','source','objectId','bindings']));
  const {storage,settings,kek,review}=host;
  const verify=await wrappedVerificationSession(storage,settings,{kek,review});
  return Object.freeze({verify});
}
