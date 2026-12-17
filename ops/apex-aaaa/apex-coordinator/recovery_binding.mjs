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
