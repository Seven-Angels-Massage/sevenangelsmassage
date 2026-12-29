// Offline review of the private service edges only. No credentials, API
// requests, deployments, implicit provider fallback or controller activation.
import {check,exact,same,digest} from './native_inventory.mjs';
import {reviewedPin,reviewedRecoveryGrant} from './recovery_binding.mjs';

const broker='sam-apex-private-broker';
const destinations=Object.freeze({
  enrollment:['sam-apex-enrollment-custody','sam-apex-recovery-intake'],
  rollback:['sam-apex-rollback-custody','sam-apex-standby-intake']
});
export function disabledTopology(role,revision,observer){
  const pin=reviewedPin(role);
  check(typeof revision==='string'&&/^[0-9a-f]{40}$/.test(revision)&&!/^0+$/.test(revision));
  check(typeof observer==='string'&&/^sam-apex-[a-z0-9-]+$/.test(observer)&&
    ![broker,...Object.values(destinations).flat()].includes(observer));
  const [provider,vault]=destinations[role];
  const host=(script,services,settings)=>({script,services,settings,workersDev:false,previews:false,
    routes:[],domains:[],schedules:[]});
  const permit={MANAGED_PERMIT:{service:broker,entrypoint:'ManagedPermit'}};
  return {revision,role,broker:host(broker,{
    APEX_PROVIDER_SERVICE:{service:provider},APEX_RECOVERY_SERVICE:{service:vault},
    APEX_PRIVATE_OBSERVER:{service:observer}
  },{APEX_PRIVATE_ADMISSION:'disabled',APEX_ORDINARY_ADMISSION:'enabled',APEX_RECOVERY_ROLE:role,
    APEX_RECOVERY_KEY_PIN:pin,APEX_REVIEWED_REVISION:revision}),
    provider:host(provider,{...permit},{ROLE:role,ADMISSION:'managed-and-ordinary'}),
    vault:host(vault,structuredClone(permit),{ROLE:role,ADMISSION:'claim-only'})};
}

// Compare a normalized inventory with the operator-selected role, reviewed
// revision and observer. This is a preflight, never a grant or routing proof.
export async function reviewTopology(snapshot,expected){
  check(exact(expected,['role','revision','observer']));
  const {role,revision,observer}=expected;
  const approved=disabledTopology(role,revision,observer);
  check(same(snapshot,approved));
  return {admission:'disabled',role,grant:await reviewedRecoveryGrant(role,reviewedPin(role)),
    fingerprint:await digest(approved)};
}
