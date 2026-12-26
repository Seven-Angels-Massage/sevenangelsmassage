// Broker-side contract. The app signing key and tokens never enter this service.
import {check,digest} from './native_inventory.mjs';
export const app=6264634,installation=194116681,repository=1499844047,owner=235253333;
export const name='Seven-Angels-Massage/sam-apex-recovery',path='ordinary-apex-state.json';
export async function recoveryGrant(keyPin){
  check(typeof keyPin==='string'&&/^[0-9a-f]{64}$/.test(keyPin)&&!/^0+$/.test(keyPin));
  return digest({version:1,app,installation,repository,owner,name,path,branch:'main',keyPin});
}
export function recoveryBinding(env){
  const rpc=env.APEX_RECOVERY_SERVICE;
  check(env.APEX_PRIVATE_RECOVERY===undefined&&env.SAM_RECOVERY_PKCS8===undefined&&
    ['identify','read',env.APEX_ORDINARY_ADMISSION==='enabled'?'replaceClaim':'replace'].every(k=>typeof rpc?.[k]==='function'));
  // RPC stubs can synthesize method proxies. Bind an explicit local allowlist.
  if(env.APEX_ORDINARY_ADMISSION==='enabled')return Object.freeze({
    identify:()=>rpc.identify(),read:grant=>rpc.read(grant),replaceClaim:msg=>rpc.replaceClaim(msg),
    terminal:query=>rpc.terminal(query)
  });
  return rpc;
}

// Installer-selected public identities. No controller field may select the role.
const reviewed=Object.freeze({
  enrollment:Object.freeze({app,installation,
    pin:'32ea6ba360d3234eed232dee8fb7fe618b92fa3771127921aa6cacbeb276fea2'}),
  rollback:Object.freeze({app:6278197,installation:194448156,
    pin:'550325acb30250b4e596e581b782a918a5de83dd96153d233d3ac1bde1018f23'})
});
export function reviewedIdentity(role,keyPin){
  check(typeof role==='string'&&Object.hasOwn(reviewed,role));
  const identity=reviewed[role];
  check(keyPin===identity.pin);
  return identity;
}
export async function reviewedRecoveryGrant(role,keyPin){
  const identity=reviewedIdentity(role,keyPin);
  return digest({version:1,app:identity.app,installation:identity.installation,
    repository,owner,name,path,branch:'main',keyPin});
}
export function enrollmentGrant(){
  return reviewedRecoveryGrant('enrollment',reviewed.enrollment.pin);
}
export function isolatedRecoveryGrant(env){
  const role=env.APEX_RECOVERY_ROLE,pin=env.APEX_RECOVERY_KEY_PIN;
  // Unlabelled fixtures and the original issuer stay primary only.
  if(role===undefined){
    check(pin!==reviewed.rollback.pin);
    return recoveryGrant(pin);
  }
  check(env.APEX_PRIVATE_ADMISSION==='disabled');
  return reviewedRecoveryGrant(role,pin);
}

// Both public role pins form one reviewed capability. The active role is
// independently fixed by the signed grant tuple and the scoped handoff.
export function reviewedPin(role){
  check(typeof role==='string'&&Object.hasOwn(reviewed,role));
  return reviewed[role].pin;
}
