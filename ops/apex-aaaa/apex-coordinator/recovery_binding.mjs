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
    ['identify','read','replace'].every(k=>typeof rpc?.[k]==='function'));
  return rpc;
}

// Installer-selected public identities. No controller field may select the role.
const reviewed=Object.freeze({
  enrollment:Object.freeze({app,installation,
    pin:'32ea6ba360d3234eed232dee8fb7fe618b92fa3771127921aa6cacbeb276fea2'}),
  rollback:Object.freeze({app:6278197,installation:194448156,
    pin:'550325acb30250b4e596e581b782a918a5de83dd96153d233d3ac1bde1018f23'})
});
export async function reviewedRecoveryGrant(role,keyPin){
  check(typeof role==='string'&&Object.hasOwn(reviewed,role));
  const identity=reviewed[role];
  check(keyPin===identity.pin);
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
